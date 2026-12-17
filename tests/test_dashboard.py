"""Dashboard supervisor and HTTP fixtures. No traffic or switches are started."""

import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import time
from unittest import TestCase
from unittest.mock import Mock, patch

from lab.dashboard import DashboardServer, Handler, LiveView, RunManager, Tail, PORTS, validate_run


class DashboardTests(TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.directory = self.root / "fixture"
        self.directory.mkdir()
        self.view = LiveView(self.directory, self.root / "console.log")
        self.seq = 0

    def tearDown(self):
        self.tmp.cleanup()

    def event(self, kind, **data):
        self.view.event(dict(event_seq=self.seq, event_ns=self.seq*10**9, kind=kind, data=data))
        self.seq += 1

    def test_tail_partial_lines_and_delayed_file_creation(self):
        path = self.root / "later.jsonl"
        tail = Tail(path)
        self.assertEqual(tail.read(), [])
        path.write_bytes(b'{"a":')
        self.assertEqual(tail.read(), [])
        with path.open("ab") as f:
            f.write(b'1}\n{"b":2}\n')
        self.assertEqual(tail.read(), ['{"a":1}', '{"b":2}'])
        self.assertEqual(tail.read(), [])
        path.write_bytes(b'')
        with self.assertRaises(ValueError):
            tail.read()

    def test_missing_invalid_and_mixed_cycle_measurements_are_not_zero(self):
        self.assertEqual(self.view.rates()["pps"], None)
        for dpid, port in PORTS:
            self.event("features", dpid=dpid, port_no=port, connection_epoch=1, cycle_id=1,
                       dp_valid=True, cp_valid=True, dp_rx_pps=0, dp_rx_bps=0, cp_packet_in_pps=0)
        self.assertEqual(self.view.rates()["pps"], 0)
        self.view.features[1, 1]["dp_valid"] = False
        self.assertIsNone(self.view.rates()["pps"])
        self.assertEqual(self.view.rates()["packet_ins"], 0)
        self.view.features[1, 1]["cycle_id"] = 2
        self.assertIsNone(self.view.rates()["packet_ins"])

    def test_reconnect_and_old_epoch_cannot_release_hold_or_supply_rates(self):
        self.event("datapath_state", dpid=1, connection_epoch=2, state="connected")
        self.event("features", dpid=1, port_no=1, connection_epoch=1, cycle_id=2,
                   dp_valid=True, dp_rx_pps=90)
        self.assertNotIn((1, 1), self.view.features)
        self.event("mitigation_recovery", dpid=1, connection_epoch=1, status="confirmed_empty")
        self.assertTrue(self.view.snapshot(True, True)["ports"][0]["held"])
        self.event("mitigation_recovery", dpid=1, connection_epoch=2, status="confirmed_empty")
        self.assertFalse(self.view.snapshot(True, True)["ports"][0]["held"])

    def test_unknown_and_error_keep_holds_until_confirmed_removal(self):
        for status in ("sent", "verified", "timeout", "error"):
            self.event("mitigation", action_id="action", dpid=1, port_no=1, status=status)
            self.assertTrue(self.view.snapshot(True, True)["ports"][0]["held"])
        self.event("mitigation", action_id="action", dpid=1, port_no=1, status="absent")
        self.assertFalse(self.view.snapshot(True, True)["ports"][0]["held"])

    def test_surviving_inventory_targets_only_recorded_ports(self):
        self.event("datapath_state", dpid=1, connection_epoch=2, state="connected")
        self.event("mitigation_recovery", dpid=1, connection_epoch=2, status="surviving_rules", rules=[[1, 123]])
        self.event("mitigation_recovery", dpid=1, connection_epoch=2, status="check_failed")
        rows = self.view.snapshot(True, True)["ports"]
        self.assertTrue(rows[0]["held"])
        self.assertFalse(rows[1]["held"])

    def test_probe_counts_are_unique_and_require_matching_sends(self):
        (self.directory / "h1.jsonl").write_text('{"seq":1}\n{"seq":1}\n')
        (self.directory / "receive.jsonl").write_text(
            '{"source":"10.0.0.1","seq":1}\n{"source":"10.0.0.1","seq":1}\n'
            '{"source":"10.0.0.1","seq":2}\n')
        self.view.poll()
        self.assertEqual(self.view.snapshot(True, True)["probes"]["h1"], dict(sent=1, received=1))

    def test_parse_failure_and_heartbeat_loss_are_visible(self):
        (self.directory / "controller.jsonl").write_text('bad json\n')
        self.view.poll()
        self.assertTrue(self.view.warnings)
        self.view.last_heartbeat = time.monotonic()-10
        self.assertTrue(self.view.snapshot(True, True)["stale"])

    def test_start_uses_fixed_argv_and_prevents_duplicates(self):
        manager = RunManager(self.root)
        process = Mock()
        process.poll.return_value = None
        with patch("lab.dashboard.preflight"), patch("lab.dashboard.subprocess.Popen", return_value=process) as spawn:
            with patch("lab.dashboard.threading.Thread"):
                manager.start(True)
                with self.assertRaises(RuntimeError):
                    manager.start(False)
                args = spawn.call_args[0][0]
                self.assertIn("lab.dashboard_worker", args)
                self.assertEqual(args[-1], "--enabled")
                self.assertNotIn("shell", spawn.call_args[1])
                manager.stop()
                manager.stop()
                process.terminate.assert_called_once()
        with self.assertRaises(ValueError):
            manager.start("true")

    def test_clean_exit_still_requires_strict_evidence_validation(self):
        manager = RunManager(self.root)
        run = dict(view=self.view, status="running", stopped=False, directory=str(self.directory),
                   run_id="fixture", error=None)
        process = Mock(returncode=0)
        process.poll.return_value = 0
        with patch("lab.dashboard.validate_run", side_effect=RuntimeError("incomplete evidence")):
            manager._monitor(run, process)
        self.assertEqual(run["status"], "failed")
        self.assertIn("incomplete evidence", run["error"])

    def test_stopped_and_nonzero_runs_are_never_accepted(self):
        for stopped, code, expected in ((True, 0, "stopped"), (False, 1, "failed")):
            manager = RunManager(self.root)
            run = dict(view=self.view, status="running", stopped=stopped, directory=str(self.directory))
            process = Mock(returncode=code)
            process.poll.return_value = code
            with patch("lab.dashboard.validate_run") as validator:
                manager._monitor(run, process)
                validator.assert_not_called()
            self.assertEqual(run["status"], expected)

    def test_validator_rejects_missing_and_incomplete_evidence(self):
        from lab.verify_telemetry import load_complete_evidence
        with self.assertRaises(RuntimeError):
            load_complete_evidence(self.directory)
        (self.directory / "manifest.json").write_text(json.dumps(dict(status="incomplete")))
        with self.assertRaises(ValueError):
            validate_run(self.directory)


class DashboardHTTPTests(TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.manager = RunManager(Path(self.tmp.name), view_only=True)
        self.server = DashboardServer(("127.0.0.1", 0), Handler)
        self.server.manager = self.manager
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def request(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        data = response.read()
        code = response.status
        connection.close()
        return code, data

    def test_static_and_read_only_api(self):
        for path in ("/", "/app.js", "/style.css", "/api/state"):
            self.assertEqual(self.request("GET", path)[0], 200)
        self.assertTrue(json.loads(self.request("GET", "/api/state")[1])["view_only"])
        self.assertEqual(self.request("GET", "/../controller/ryu_app.py")[0], 404)
        self.assertEqual(self.request("GET", "/api/state?run=unknown")[0], 404)

    def test_cross_origin_host_and_missing_token_controls_rejected(self):
        self.assertEqual(self.request("POST", "/api/start", '{}')[0], 403)
        self.assertEqual(self.request("GET", "/", Host="untrusted.example")[0], 403)
        code, _ = self.request("POST", "/api/start", '{}', Origin="http://evil.example",
                               **{"X-SDN-Token": self.manager.token})
        self.assertEqual(code, 403)

    def test_allowlisted_payload_only_and_preview_cannot_start(self):
        headers = {"Origin": "http://127.0.0.1:"+str(self.server.server_port),
                   "X-SDN-Token": self.manager.token, "Content-Type": "application/json"}
        self.assertEqual(self.request("POST", "/api/start", '{"command":"anything"}', **headers)[0], 400)
        self.assertEqual(self.request("POST", "/api/start", '{"defense_enabled":true}', **headers)[0], 409)
