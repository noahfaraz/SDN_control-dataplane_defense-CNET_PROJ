"""Controller evidence publication and artifact acceptance regressions."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from ryu.lib import hub

from controller.evidence import EvidenceWriter

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "lab"), *sys.path]):
    from verify_telemetry import load_complete_evidence, verify_and_export


class EvidenceHardeningTest(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def _record(self, seq):
        return dict(schema_version="sdn-v1", run_id=self.directory.name, clock_id="boot",
                    emitter="controller", event_seq=seq, event_ns=seq, kind="decision", data={})

    def _writer(self):
        writer = EvidenceWriter(self.directory, 4, 4096)
        writer.emit(self._record(0))
        return writer

    def test_ryu_sigterm_during_flush_drains_and_finalizes(self):
        repository = Path(__file__).resolve().parents[1]
        config = self.directory / "config.json"
        config.write_text(json.dumps({
            "schema_version": "sdn-v1", "defense_enabled": False,
            "eligible_ports": [[1, 1], [1, 2], [2, 1], [2, 2]],
            "telemetry": {"poll_interval_s": 0.1, "reply_timeout_s": 0.05},
        }), encoding="utf-8")
        # Inject a real process signal while the writer greenlet owns the thread.
        # This reliably exercises the race without depending on filesystem speed.
        script = """
import os
import signal
import sys
from controller.evidence import EvidenceWriter
from ryu.cmd import manager

original_start = EvidenceWriter.start

class SignalOnFlush:
    def __init__(self, stream):
        self.stream = stream
        self.fired = False

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def flush(self):
        if not self.fired:
            self.fired = True
            print("SIGTERM delivered inside flush", file=sys.stderr, flush=True)
            os.kill(os.getpid(), signal.SIGTERM)
        self.stream.flush()

def start_with_signal(writer):
    writer.stream = SignalOnFlush(writer.stream)
    original_start(writer)

EvidenceWriter.start = start_with_signal
manager.main(["--ofp-listen-host", "127.0.0.1", "--ofp-tcp-listen-port", "0", sys.argv[1]])
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(repository / "controller" / "ryu_app.py")],
            cwd=repository, env=dict(os.environ, SDN_CONTROLLER_CONFIG=str(config),
                                     SDN_OUTPUT_DIR=str(self.directory), SDN_RUN_ID=self.directory.name),
            capture_output=True, text=True, timeout=5,
        )
        self.assertIn("SIGTERM delivered inside flush", result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("hub: uncaught exception", result.stderr)
        records = load_complete_evidence(self.directory)
        self.assertGreater(len(records), 1)
        self.assertEqual(sum(record["kind"] == "heartbeat" for record in records), 1)
        self.assertEqual(records[-1]["kind"], "heartbeat")

    def test_cooperative_shutdown_timeout_marks_evidence_incomplete(self):
        writer = self._writer()
        writer.worker = hub.spawn(hub.sleep, 60)
        writer.close(1, 0, timeout=0.01)
        status = json.loads(writer.status_path.read_text())
        self.assertIs(status["complete"], False)
        self.assertIs(status["writer_failed"], True)
        self.assertEqual(status["lost_events"], 1)
        with self.assertRaisesRegex(RuntimeError, "Incomplete controller evidence"):
            load_complete_evidence(self.directory)

    def test_publication_failure_raises_even_with_valid_jsonl(self):
        writer = self._writer()
        writer.start()
        writer.status_path.with_suffix(".tmp").touch()
        with self.assertRaises(FileExistsError):
            writer.close(1, 0)
        self.assertTrue(writer.failed)
        self.assertTrue((self.directory / "controller.jsonl").exists())
        self.assertFalse(writer.status_path.exists())
        with self.assertRaisesRegex(RuntimeError, "Could not validate controller evidence"):
            load_complete_evidence(self.directory)

    def test_directory_fsync_failure_invalidates_published_status(self):
        writer = self._writer()
        writer.start()
        fsync = os.fsync

        def fail_directory(fd):
            if writer.status_path.exists():
                self.assertIs(json.loads(writer.status_path.read_text())["complete"], True)
                raise OSError("directory fsync fixture")
            return fsync(fd)

        with patch("controller.evidence.os.fsync", side_effect=fail_directory):
            with self.assertRaisesRegex(OSError, "directory fsync fixture"):
                writer.close(1, 0)
        self.assertTrue(writer.failed)
        self.assertFalse(writer.status_path.exists())
        with self.assertRaisesRegex(RuntimeError, "Could not validate controller evidence"):
            load_complete_evidence(self.directory)

    def test_status_validation_precedes_export(self):
        writer = self._writer()
        writer.start()
        writer.close(1, 0)
        self.assertEqual(load_complete_evidence(self.directory), [self._record(0)])
        good = json.loads(writer.status_path.read_text())
        for invalid in ({"complete": False}, {"complete": "true"}, {"written_events": True},
                        {"lost_events": 1}, {"omitted_reply_rows": 1}, {"writer_failed": True},
                        {"next_event_seq": 2}, {"extra": 1}):
            with self.subTest(invalid=invalid):
                writer.status_path.write_text(json.dumps(dict(good, **invalid)))
                with self.assertRaisesRegex(RuntimeError, "controller evidence"):
                    verify_and_export(self.directory, [], False)
        writer.status_path.write_text("{")
        with self.assertRaisesRegex(RuntimeError, "Could not validate controller evidence"):
            verify_and_export(self.directory, [], False)
        writer.status_path.unlink()
        with self.assertRaisesRegex(RuntimeError, "Could not validate controller evidence"):
            verify_and_export(self.directory, [], False)
        self.assertFalse((self.directory / "benign_telemetry.csv").exists())
        self.assertFalse((self.directory / "resource.jsonl").exists())

    def test_jsonl_checks_count_sequences_identity_and_omissions(self):
        writer = self._writer()
        writer.emit(self._record(1))
        writer.start()
        writer.close(2, 0)
        path = self.directory / "controller.jsonl"
        first, second = self._record(0), self._record(1)
        changes = (
            ([first], True),
            ([first, second, self._record(2)], True),
            ([first, dict(second, event_seq=0)], True),
            ([first, dict(second, event_seq=2)], True),
            ([first, dict(second, event_seq=True)], True),
            ([first, dict(second, run_id="wrong")], True),
            ([first, dict(second, kind="flow_reply",
                          data=dict(row_count=1, omitted_rows=1, rows=[]))], True),
            ([first, second], False),
        )
        for rows, complete_last_line in changes:
            with self.subTest(rows=rows, complete_last_line=complete_last_line):
                path.write_text("\n".join(map(json.dumps, rows)) + ("\n" if complete_last_line else ""))
                with self.assertRaises(RuntimeError):
                    verify_and_export(self.directory, [], False)
                self.assertFalse((self.directory / "benign_telemetry.csv").exists())
