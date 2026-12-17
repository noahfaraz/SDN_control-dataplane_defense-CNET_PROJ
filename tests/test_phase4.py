"""Phase 4 validation and offline scenario regressions."""

from dataclasses import asdict
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lab.calibrate import replay, summarize
from lab.dataset import PORTS, five_second_windows, load_windows
from test_defense import batch


RATES = dict(dp_high_pps=10, dp_low_pps=5, dp_high_bps=1000,
             dp_low_bps=500, cp_high_pps=10, cp_low_pps=5)


def fixture(cycle, dpid, port):
    value = asdict(next(r for r in batch(cycle).ports if (r.dpid, r.port_no) == (dpid, port)))
    value.update(label="benign", run_id="fixture", scenario="A0", provenance="synthetic",
                 topology_id="fixture", rx_packets_delta=10, rx_bytes_delta=150,
                 packet_in_count=2, dp_start_ns=cycle * 10**9, dp_end_ns=(cycle + 1) * 10**9)
    return value


class Phase4Test(unittest.TestCase):
    def test_five_cycle_export_preserves_reset_and_partial_bins(self):
        rows = [fixture(cycle, 1, 1) for cycle in range(11)]
        rows[1].update(dp_valid=False, quality_flags=["counter_reset"])
        first, second, tail = five_second_windows(rows)
        self.assertIsNone(first["dp_rx_pps"])
        self.assertEqual(first["quality_flags"], ["counter_reset"])
        self.assertEqual(first["cp_packet_in_pps"], 2)
        self.assertEqual(second["dp_rx_pps"], 10)
        self.assertEqual(second["dp_rx_bps"], 1200)
        self.assertFalse(tail["complete"])
        self.assertIsNone(tail["cp_packet_in_pps"])

    def test_offline_cp_and_joint_replay_keep_labels_independent(self):
        for joint in (False, True):
            rows = [fixture(cycle, *port) for cycle in range(2) for port in sorted(PORTS)]
            for row in rows:
                row.update(dp_rx_pps=0, dp_rx_bps=0, cp_packet_in_pps=0)
                if (row["dpid"], row["port_no"]) == (2, 1):
                    row["cp_packet_in_pps"] = 30
                if joint and (row["dpid"], row["port_no"]) == (1, 1):
                    row["dp_rx_pps"] = 30
            _, decision = list(replay(rows, RATES))[-1]
            self.assertTrue(decision.cp_alarm)
            self.assertIs(decision.joint_alarm, joint)
            self.assertEqual(decision.prediction, "both" if joint else "control")
            self.assertEqual(summarize(rows, RATES, {})["cp_alarm"], 1)
            for row in rows:
                row["label"] = "unknown"
            self.assertEqual(list(replay(rows, RATES))[-1][1], decision)

    def test_final_status_and_duplicate_validation(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            manifest = dict(scenario="A0", clock_id="boot", observation_start_ns=0,
                            observation_stop_ns=10**9, experiment_id="fixture",
                            run_id=directory.name, seed=0, purpose="calibration")
            with self.assertRaises(RuntimeError):
                load_windows(directory, manifest)
            rows = [dict(cycle_id=0, dpid=1, port_no=1)] * 2
            events = [dict(schema_version="sdn-v1", run_id=directory.name, clock_id="boot",
                           emitter="controller", event_seq=i, event_ns=0, kind="features", data=row)
                      for i, row in enumerate(rows)]
            (directory / "controller.jsonl").write_text(
                "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
            (directory / "controller-evidence-status.json").write_text(
                json.dumps(dict(complete=True, writer_failed=False, lost_events=0,
                                omitted_reply_rows=0, written_events=2, next_event_seq=2)),
                encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Duplicate features identity"):
                load_windows(directory, manifest)
