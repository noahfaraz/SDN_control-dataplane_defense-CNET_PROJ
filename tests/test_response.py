"""OpenFlow adapter fixtures. No switches or traffic generators are started."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as NSpace
from unittest import TestCase
from unittest.mock import Mock, patch
import io
import json
import sys

from ryu.app.simple_switch_13 import SimpleSwitch13
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER
from ryu.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as parser

from controller.defense import HOST_PORTS, UnifiedDefense
from controller.evidence import EvidenceWriter
from controller.mitigation import Mitigation
from controller.ryu_app import ControllerConfig, MitigationConfig, UnifiedSecuritySwitch13
from controller.telemetry import COOKIE_MASK, MITIGATION_COOKIE, NS, RequestToken, TelemetryCollector, TelemetryConfig
from test_defense import THRESHOLDS, batch


class Datapath:
    id = 1
    ofproto = ofp
    ofproto_parser = parser

    def __init__(self):
        self.messages = []
        self.xid = 0x20

    def set_xid(self, msg):
        self.xid += 1
        msg.set_xid(self.xid)
        return self.xid

    def send_msg(self, msg):
        if msg.xid is None:
            self.set_xid(msg)
        msg.serialize()
        self.messages.append(msg)
        return True


def app_fixture(enabled):
    app = object.__new__(UnifiedSecuritySwitch13)
    config = TelemetryConfig()
    app.config = ControllerConfig("sdn-v1", enabled, tuple(HOST_PORTS), config,
                                  THRESHOLDS, MitigationConfig(), mac_capacity_per_switch=2,
                                  raw_reply_rows_per_part=1)
    app.collector = TelemetryCollector(config, tuple(HOST_PORTS))
    app.detector = UnifiedDefense(THRESHOLDS, config, tuple(HOST_PORTS))
    app.mitigator = Mitigation(app) if enabled else None
    app.datapaths = {1: Datapath()}
    app.epochs = {1: 1}
    app.collector.reset_datapath(1, 1)
    app.capacities = {}
    app.requests = {}
    app.current_decisions = {}
    app.next_cookie = 0
    app.mac_to_port = {}
    app.omitted_reply_rows = 0
    app.evidence = NSpace(loss=0, failed=False)
    app.event_totals = dict.fromkeys(
        ("packet_ins", "suppressed_packet_ins", "malformed_packet_ins", "mac_evictions",
         "openflow_errors", "ignored_replies", "replies", "connections", "disconnections",
         "unscoped_packet_ins"), 0)
    app._emit = Mock()
    return app


def tick(app, cycle, **changes):
    row = batch(cycle, {(1, 1): changes})
    with patch("controller.ryu_app.monotonic_ns", return_value=row.window_end_ns):
        app._process_batch(row, row.window_end_ns)


def event(dp, **fields):
    return NSpace(msg=NSpace(datapath=dp, **fields))


class ResponseTest(TestCase):
    def setUp(self):
        self.app = app_fixture(True)
        self.dp = self.app.datapaths[1]

    def start_action(self):
        tick(self.app, 0, dp_rx_pps=10)
        tick(self.app, 1, dp_rx_pps=10)
        self.mod, self.barrier = self.dp.messages
        return self.mod

    def barrier_ack(self, now=2 * NS + 100):
        with patch("controller.ryu_app.monotonic_ns", return_value=now):
            self.app._barrier_reply_handler(event(self.dp, xid=self.barrier.xid))
        return self.dp.messages[-1]

    def verify(self, request, rows, more=False, now=2 * NS + 200):
        with patch("controller.ryu_app.monotonic_ns", return_value=now):
            self.app._flow_stats_reply_handler(
                event(self.dp, xid=request.xid, body=rows, flags=ofp.OFPMPF_REPLY_MORE if more else 0))

    def statuses(self, app=None):
        return [call.args[2]["status"] for call in (app or self.app)._emit.call_args_list
                if call.args[0] == "mitigation"]

    def test_d13_exact_flowmod_duplicate_and_multipart_verification(self):
        mod = self.start_action()
        self.assertEqual((mod.table_id, mod.priority, mod.idle_timeout, mod.hard_timeout), (0, 100, 0, 5))
        self.assertEqual(dict(mod.match.items()), {"in_port": 1})
        self.assertEqual(mod.instructions, [])
        self.assertEqual(mod.flags, ofp.OFPFF_SEND_FLOW_REM)
        request = self.barrier_ack()
        self.assertEqual((request.cookie, request.cookie_mask), (mod.cookie, (1 << 64) - 1))
        self.barrier_ack()
        self.verify(request, [mod], more=True)
        self.assertEqual(self.statuses(), ["sent", "barrier_ack"])
        self.verify(request, [])
        self.assertEqual(self.statuses(), ["sent", "barrier_ack", "verified"])
        tick(self.app, 2, dp_rx_pps=10)
        self.assertEqual(len(self.dp.messages), 3)

    def test_d14_error_barrier_without_rule_wrong_rule_and_timeout(self):
        for outcome in ("flowmod_error", "empty", "wrong", "timeout"):
            with self.subTest(outcome=outcome):
                self.setUp()
                mod = self.start_action()
                if outcome == "flowmod_error":
                    self.app._error_handler(event(self.dp, xid=mod.xid, type=1, code=2))
                    self.barrier_ack()
                    self.assertEqual(len(self.dp.messages), 2)
                elif outcome == "timeout":
                    self.barrier_ack(now=4 * NS)
                    self.assertEqual(len(self.dp.messages), 2)
                else:
                    request = self.barrier_ack()
                    if outcome == "wrong":
                        mod.hard_timeout = 1
                    self.verify(request, [mod] if outcome == "wrong" else [])
                self.assertNotIn("verified", self.statuses())
                self.assertIn("timeout" if outcome == "timeout" else "error", self.statuses())
                self.assertIn((1, 1), self.app.mitigator.actions)

    def test_d14_reconnect_requires_fresh_absence(self):
        mod = self.start_action()
        old = self.dp
        with patch("controller.ryu_app.monotonic_ns", return_value=7 * NS):
            self.app._state_change_handler(NSpace(datapath=old, state=DEAD_DISPATCHER))
        replacement = Datapath()
        with patch("controller.ryu_app.monotonic_ns", return_value=7 * NS):
            self.app._state_change_handler(NSpace(datapath=replacement, state=MAIN_DISPATCHER))
        self.barrier_ack()
        self.assertEqual(replacement.messages, [])
        self.recovery_check(replacement, 8 * NS, [mod])
        self.assertIn(1, self.app.mitigator.unreconciled)
        self.assertIn((1, 1), self.app.mitigator.actions)
        self.recovery_check(replacement, 11 * NS, [])
        self.assertNotIn(1, self.app.mitigator.unreconciled)
        self.assertNotIn((1, 1), self.app.mitigator.actions)
        self.assertEqual(self.statuses(), ["sent", "disconnected", "absent"])

    def recovery_check(self, datapath, now, rows, more=False):
        self.app.mitigator.poll_recovery(datapath, now)
        barrier = datapath.messages[-1]
        self.assertIsInstance(barrier, parser.OFPBarrierRequest)
        with patch("controller.ryu_app.monotonic_ns", return_value=now + 1):
            self.app._barrier_reply_handler(event(datapath, xid=barrier.xid))
        request = datapath.messages[-1]
        self.assertIsInstance(request, parser.OFPFlowStatsRequest)
        self.assertEqual((request.cookie, request.cookie_mask), (MITIGATION_COOKIE, COOKIE_MASK))
        with patch("controller.ryu_app.monotonic_ns", return_value=now + 2):
            self.app._flow_stats_reply_handler(event(datapath, xid=request.xid, body=rows,
                                                    flags=ofp.OFPMPF_REPLY_MORE if more else 0))
        return request

    def test_d15_expiry_confirmation_and_post_removal_windows(self):
        mod = self.start_action()
        request = self.barrier_ack()
        self.verify(request, [mod])
        for cycle in range(2, 7):
            tick(self.app, cycle, dp_rx_pps=10)
        self.assertEqual(self.statuses()[-1], "verified")
        self.app.mitigator.tick(7 * NS + 201)
        self.assertEqual(self.statuses()[-1], "timeout")
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 1)))
        self.assertIn((1, 1), self.app.mitigator.actions)
        with patch("controller.ryu_app.monotonic_ns", return_value=7 * NS + 202):
            self.app._flow_removed_handler(event(self.dp, match=mod.match, cookie=mod.cookie,
                                                 table_id=0, priority=100, reason=ofp.OFPRR_HARD_TIMEOUT))
        self.assertEqual(self.statuses()[-1], "removed")
        tick(self.app, 7, dp_rx_pps=10)
        tick(self.app, 8, dp_rx_pps=10)
        tick(self.app, 9, dp_valid=False, alignment_valid=False, dp_rx_pps=None, dp_rx_bps=None)
        tick(self.app, 10, dp_rx_pps=10)
        self.assertEqual(self.statuses()[-1], "removed")
        tick(self.app, 11, dp_rx_pps=10)
        self.assertEqual(self.statuses()[-1], "sent")
        self.assertNotEqual(self.dp.messages[-2].cookie, mod.cookie)

    def packet_in(self, port, source=1):
        data = bytes.fromhex("0200000000040200000000") + bytes([source]) + bytes.fromhex("0806")
        return event(self.dp, match={"in_port": port}, data=data)

    def test_d18_decision_parity_and_benign_collateral(self):
        off = app_fixture(False)
        self.start_action()
        for cycle in range(2):
            tick(off, cycle, dp_rx_pps=10)
        self.assertEqual(off.datapaths[1].messages, [])
        self.assertEqual([c.args[2] for c in off._emit.call_args_list if c.args[0] == "decision"],
                         [c.args[2] for c in self.app._emit.call_args_list if c.args[0] == "decision"])
        req = self.barrier_ack()
        self.verify(req, [self.mod])
        with patch.object(SimpleSwitch13, "_packet_in_handler") as inherited:
            self.app._packet_in_handler(self.packet_in(1))
            sibling = self.packet_in(2)
            self.app._packet_in_handler(sibling)
            inherited.assert_called_once_with(sibling)
        self.assertEqual(self.app.event_totals["packet_ins"], 2)
        self.assertEqual(self.app.event_totals["suppressed_packet_ins"], 1)

    def test_d16_mac_eviction_and_bounded_raw_reply(self):
        def learn(parent, ev):
            parent.mac_to_port[1][ev.msg.data[6:12].hex(":")] = ev.msg.match["in_port"]
        with patch.object(SimpleSwitch13, "_packet_in_handler", learn):
            for source in (1, 2, 1, 3):
                self.app._packet_in_handler(self.packet_in(2, source))
        self.assertEqual(list(self.app.mac_to_port[1]), ["02:00:00:00:00:01", "02:00:00:00:00:03"])
        self.assertEqual(self.app.event_totals["mac_evictions"], 1)
        self.app.collector.begin_cycle(0, 0)
        token = RequestToken(1, 1, 20, "flow", 0, 1)
        self.app.collector.register_request(token)
        self.app.requests[(1, 20, "flow")] = token
        rows = [NSpace(table_id=0, cookie=i, priority=10, match={}, packet_count=1,
                       byte_count=8, duration_sec=1, duration_nsec=0) for i in range(3)]
        with patch("controller.ryu_app.monotonic_ns", return_value=2):
            self.app._flow_stats_reply_handler(event(self.dp, xid=20, flags=0, body=rows))
        reply = self.app._emit.call_args.args[2]
        self.assertEqual((reply["row_count"], reply["omitted_rows"], len(reply["rows"])), (3, 2, 1))
        self.assertEqual(len(self.app.collector.completed_flow_rows(token)), 3)


    def test_d17_resource_missingness_and_global_packet_in_scope(self):
        lab = str(Path(__file__).resolve().parents[1] / "lab")
        with patch.object(sys, "path", [lab, *sys.path]):
            from verify_telemetry import resource_at_window_end
        samples = [{"resource_sample_ns": NS, "controller_cpu_pct": 0},
                   {"resource_sample_ns": 2 * NS, "controller_cpu_pct": 1}]
        self.assertEqual(resource_at_window_end(samples, NS), samples[0])
        self.assertEqual(resource_at_window_end(samples, 2 * NS - 1),
                         {"resource_sample_ns": None, "controller_cpu_pct": None})
        self.app.collector.begin_cycle(0, 0)
        self.app.collector.register_request(RequestToken(1, 1, 42, "flow", 0, 1))
        with patch.object(SimpleSwitch13, "_packet_in_handler"), patch(
                "controller.ryu_app.monotonic_ns", return_value=2):
            self.app._packet_in_handler(self.packet_in(1))
            self.app._packet_in_handler(self.packet_in(3))
        snapshot = self.app.collector.finish_cycle(0, NS)
        self.assertEqual(self.app.event_totals["packet_ins"], 2)
        self.assertEqual(self.app.event_totals["unscoped_packet_ins"], 1)
        self.assertEqual(sum(row.packet_in_count for row in snapshot.ports if row.cp_valid), 1)


    def test_recovery_ignores_stale_epoch_and_checks_delayed_removal(self):
        mod = self.start_action()
        replacement = Datapath()
        with patch("controller.ryu_app.monotonic_ns", return_value=7 * NS):
            self.app._state_change_handler(NSpace(datapath=replacement, state=MAIN_DISPATCHER))
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 1)))
        request = self.recovery_check(replacement, 8 * NS, [mod], more=True)
        stale = event(self.dp, xid=request.xid, body=[], flags=0)
        with patch("controller.ryu_app.monotonic_ns", return_value=8 * NS + 3):
            self.app._flow_stats_reply_handler(stale)
            self.app._flow_stats_reply_handler(event(replacement, xid=request.xid, body=[], flags=0))
        removal = dict(match=mod.match, cookie=mod.cookie, table_id=0, priority=100, reason=1)
        self.app._flow_removed_handler(event(self.dp, **removal))
        self.assertIn((1, mod.cookie), self.app.mitigator.survivors[1])
        self.app._flow_removed_handler(event(replacement, **removal))
        self.assertNotIn((1, mod.cookie), self.app.mitigator.survivors[1])
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 1)))
        self.assertFalse(self.app.mitigator.blocks_forwarding((1, 2)))
        self.assertIn(1, self.app.mitigator.unreconciled)
        self.recovery_check(replacement, 11 * NS, [])
        self.assertFalse(self.app.mitigator.blocks_forwarding((1, 1)))
        self.assertFalse(any(isinstance(m, parser.OFPFlowMod) for m in replacement.messages))

    def test_failed_recovery_is_bounded_and_retains_holds(self):
        from controller.mitigation import RECOVERY_ATTEMPTS
        mod = self.start_action()
        replacement = Datapath()
        with patch("controller.ryu_app.monotonic_ns", return_value=7 * NS):
            self.app._state_change_handler(NSpace(datapath=replacement, state=MAIN_DISPATCHER))
        # An incomplete inventory, then a timed-out barrier, then two switch errors.
        request = self.recovery_check(replacement, 8 * NS, [mod], more=True)
        self.app.mitigator.poll_recovery(replacement, 11 * NS)
        with patch("controller.ryu_app.monotonic_ns", return_value=11 * NS + 1):
            self.app._flow_stats_reply_handler(event(replacement, xid=request.xid, body=[], flags=0))
        for seconds in (14, 17):
            self.app.mitigator.poll_recovery(replacement, seconds * NS)
            with patch("controller.ryu_app.monotonic_ns", return_value=seconds * NS + 1):
                self.app._error_handler(event(replacement, xid=replacement.messages[-1].xid, type=1, code=2))
        before = len(replacement.messages)
        self.app.mitigator.poll_recovery(replacement, 25 * NS)
        self.assertEqual(len(replacement.messages), before)
        recovery = self.app.mitigator.recoveries[1]
        self.assertEqual(recovery.attempts, RECOVERY_ATTEMPTS)
        self.assertTrue(recovery.exhausted)
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 1)))
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 2)))
        self.assertIn("unresolved", [c.args[2]["status"] for c in self.app._emit.call_args_list
                                     if c.args[0] == "mitigation_recovery"])

    def test_error_recovery_holds_packet_in_until_empty_inventory(self):
        mod = self.start_action()
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 1)))
        self.app._error_handler(event(self.dp, xid=mod.xid, type=1, code=2))
        tick(self.app, 2, dp_rx_pps=10)
        self.assertEqual(len(self.dp.messages), 2)
        with patch.object(SimpleSwitch13, "_packet_in_handler") as inherited:
            self.app._packet_in_handler(self.packet_in(1))
            inherited.assert_not_called()
            self.recovery_check(self.dp, 4 * NS, [])
            recovered = self.packet_in(1)
            self.app._packet_in_handler(recovered)
            inherited.assert_called_once_with(recovered)
        self.assertNotIn((1, 1), self.app.mitigator.actions)
        self.assertIn((1, 1), self.app.mitigator.observations)

    def test_ambiguous_recovery_inventory_keeps_holds_without_deleting(self):
        mod = self.start_action()
        replacement = Datapath()
        with patch("controller.ryu_app.monotonic_ns", return_value=7 * NS):
            self.app._state_change_handler(NSpace(datapath=replacement, state=MAIN_DISPATCHER))
        mod.hard_timeout = 0
        self.recovery_check(replacement, 8 * NS, [mod])
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 1)))
        self.assertTrue(self.app.mitigator.blocks_forwarding((1, 2)))
        self.assertNotIn(1, self.app.mitigator.survivors)
        self.assertTrue(all(not isinstance(m, parser.OFPFlowMod) for m in replacement.messages))

    def test_observation_rejects_straddling_windows_and_resets_on_gap_and_reconnect(self):
        mod = self.start_action()
        self.verify(self.barrier_ack(), [mod])
        with patch("controller.ryu_app.monotonic_ns", return_value=2 * NS + 300):
            self.app._flow_removed_handler(event(self.dp, match=mod.match, cookie=mod.cookie,
                                                 table_id=0, priority=100, reason=1))
        tick(self.app, 2, dp_rx_pps=10)
        tick(self.app, 3, dp_rx_pps=10)
        self.assertTrue(self.app.current_decisions[(1, 1)].dp_alarm)
        obs = self.app.mitigator.observations[(1, 1)]
        self.assertEqual(obs.dp_highs, 1)
        tick(self.app, 5, dp_rx_pps=10)
        self.assertEqual(obs.dp_highs, 1)
        tick(self.app, 6, dp_valid=False, dp_rx_pps=None, dp_rx_bps=None, alignment_valid=False)
        self.assertEqual(obs.dp_highs, 0)
        self.assertNotIn((1, 1), self.app.mitigator.actions)
        replacement = Datapath()
        with patch("controller.ryu_app.monotonic_ns", return_value=7 * NS):
            self.app._state_change_handler(NSpace(datapath=replacement, state=MAIN_DISPATCHER))
        self.assertNotIn((1, 1), self.app.mitigator.observations)
        self.recovery_check(replacement, 8 * NS, [])
        self.assertGreater(self.app.mitigator.observations[(1, 1)].since, 8 * NS)


class EvidenceTest(TestCase):
    def test_d16_drain_queue_overflow_and_recorded_truncation(self):
        with TemporaryDirectory() as tmp:
            writer = EvidenceWriter(Path(tmp), 1, 128)
            writer.emit({"event_seq": 0})
            writer.emit({"event_seq": 1})
            writer.start()
            writer.close(2, 3)
            self.assertEqual((Path(tmp) / "controller.jsonl").read_text(), '{"event_seq":0}\n')
            self.assertEqual(json.loads(writer.status_path.read_text()),
                             dict(next_event_seq=2, written_events=1, lost_events=1,
                                  omitted_reply_rows=3, writer_failed=False, complete=False))

    def test_d16_writer_io_failure_reports_pending_records(self):
        with TemporaryDirectory() as tmp:
            writer = EvidenceWriter(Path(tmp), 4, 128)
            writer.stream.close()
            stream = Mock(spec=io.BufferedWriter)
            stream.write.side_effect = OSError("fixture write failure")
            stream.fileno.side_effect = OSError("fixture flush failure")
            writer.stream = stream
            writer.emit({"event_seq": 0})
            writer.emit({"event_seq": 1})
            writer.start()
            writer.close(2, 0)
            status = json.loads(writer.status_path.read_text())
            self.assertEqual((status["written_events"], status["lost_events"]), (0, 2))
            self.assertTrue(status["writer_failed"])
            self.assertFalse(status["complete"])
