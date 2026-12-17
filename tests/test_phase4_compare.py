"""Regression tests for pressure replay, overlap, missingness and provenance."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lab.compare import (FEATURE_NAMES, THRESHOLDS, checked, compare_run, load_independent,
                         overlaps, summary, synthetic, write_report)


class ComparisonTest(unittest.TestCase):
    def test_cp_latch_clear_and_missing_for_each_threshold(self):
        windows, config = synthetic("A2")
        for name in THRESHOLDS:
            rows, events = compare_run(windows, config, name)
            cp = [row for row in rows if (row["dpid"], row["in_port"]) == (2, 2)]
            self.assertEqual([row["detector_cp_alarm"] for row in cp],
                             [False, False, True, True, True, False, None, False])
            self.assertIsNone(cp[6]["cp_packet_in_rate"])
            self.assertEqual(cp[6]["cp_coverage"], 0)
            self.assertEqual([(e["event"], e["timestamp_ns"]) for e in events],
                             [("latched", 3_000_000_000), ("cleared", 6_000_000_000)])
            self.assertNotIn("precision", summary(rows, events)["cp"])

    def test_joint_latches_only_for_aligned_current_evidence(self):
        windows, config = synthetic("A3")
        rows, events = compare_run(windows, config, "original")
        self.assertTrue(any(row["detector_joint_alarm"] for row in rows))
        joint = [e["event"] for e in events if e["plane"] == "joint"]
        self.assertEqual(joint, ["latched", "cleared"])
        for row in windows:
            if (row["dpid"], row["port_no"]) == (1, 1):
                row["alignment_valid"] = False
        rows, _ = compare_run(windows, config, "original")
        self.assertFalse(any(row["detector_joint_alarm"] for row in rows))

    def test_overlap_rejects_unrelated_clock_run_and_nonoverlap(self):
        rows, _ = synthetic("A3")
        dp = next(r for r in rows if (r["cycle_id"], r["dpid"], r["port_no"]) == (2, 1, 1))
        cp = next(r for r in rows if (r["cycle_id"], r["dpid"], r["port_no"]) == (2, 2, 2))
        self.assertEqual(overlaps([dp], [cp])[0]["dp_interval_ns"], [2_000_000_000, 3_000_000_000])
        for change in ({"clock_id": "other"}, {"run_id": "other"},
                       {"window_start_ns": dp["dp_end_ns"]}):
            self.assertEqual(overlaps([dp], [dict(cp, **change)]), [])

    def test_bare_trace_without_provenance_and_duplicate_rows_are_rejected(self):
        rows, _ = synthetic("A2")
        with self.assertRaises(ValueError):
            checked(rows + rows[:1])
        with TemporaryDirectory() as directory:
            path = Path(directory) / "trace.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "run_id"):
                load_independent(path)

    def test_import_preserves_labels_and_source_but_detector_input_does_not(self):
        rows, config = synthetic("A2")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "normalized.json"
            source = dict(run_id="import-fixture", scenario_id="A2", purpose="calibration", clock_id="test",
                          source="test trace", label_source="test annotations", telemetry=config,
                          windows=[dict(features={key: row[key] for key in FEATURE_NAMES},
                                        dp_ground_truth=False, cp_ground_truth=None) for row in rows])
            path.write_text(json.dumps(source), encoding="utf-8")
            imported, config = load_independent(path)
            output, _ = compare_run(imported, config, "wide")
            self.assertEqual(output[0]["evidence_type"], "independent_trace")
            self.assertEqual(output[0]["source_provenance"]["label_source"], "test annotations")
            self.assertIsNone(output[0]["cp_ground_truth"])

    def test_report_keeps_fixture_rows_and_unmeasured_outcomes_explicit(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report"
            write_report(path, [synthetic("A2"), synthetic("A3")])
            report = json.loads((path / "summary.json").read_text())
            self.assertEqual(len(report["comparisons"]), 4)
            self.assertEqual(report["defense_enabled"]["mitigation"], "NOT MEASURED")
            self.assertTrue(all(row["evidence_type"] == "synthetic" for row in report["comparisons"]))
            self.assertTrue((path / "comparison.csv").is_file())
            self.assertTrue((path / "report.md").is_file())
