"""Regression checks for the synthetic fixture replay and its scoring."""

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from controller.telemetry import TelemetryConfig
from lab.replay_synthetic import episode, load_bundle, replay, run


BUNDLE = Path(__file__).resolve().parents[1] / "results/synthetic-a2-a3"


class SyntheticReplayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as directory:
            cls.summary = run(BUNDLE, Path(directory) / "replay")
        cls.runs = {(row["run_id"], row["threshold_configuration"]): row
                    for row in cls.summary["comparisons"]}

    def result(self, name, threshold="original"):
        return self.runs["synthetic-" + name, threshold]

    def test_distinguishes_overlap_boundary_and_disjoint_alarms(self):
        for threshold in ("original", "wide"):
            at_limit = self.result("a3-overlap-500ms", threshold)
            below_limit = self.result("a3-overlap-499ms", threshold)
            disjoint = self.result("a3-disjoint", threshold)
            self.assertEqual(at_limit["episodes"]["joint"]["status"], "detected")
            self.assertEqual(below_limit["episodes"]["joint"]["status"], "indeterminate")
            self.assertEqual(below_limit["network_timeline"]["joint"]["alarm_cycles"], [])
            self.assertEqual(disjoint["episodes"]["joint"]["status"], "not_applicable")
            self.assertEqual(disjoint["windows"]["joint"]["fp"], 0)
            self.assertEqual(disjoint["network_timeline"]["joint"]["alarm_cycles"], [])

    def test_does_not_credit_pre_onset_alarm_or_count_omissions_as_negatives(self):
        case = self.result("a2-gap-reconnect")
        self.assertEqual(case["network_timeline"]["cp"]["alarm_cycles"], [3, 4])
        self.assertEqual(case["windows"]["cp"]["fp"], 1)
        self.assertEqual(case["windows"]["cp"]["missing_batch"], 4)
        self.assertEqual(case["windows"]["network_any"]["missing_batch"], 1)
        self.assertEqual(case["episodes"]["cp"]["status"], "indeterminate")
        self.assertEqual(case["episodes"]["cp"]["latency_status"], "right_censored")
        self.assertIsNone(case["episodes"]["cp"]["detection_latency_s"])

    def test_counts_joint_cycles_once_and_preserves_unknowns(self):
        confirmed = self.result("a3-off")["windows"]["joint"]
        self.assertEqual((confirmed["expected"], confirmed["scored"], confirmed["tp"]), (18, 15, 6))
        unavailable = self.result("a3-liveness-gap")["windows"]["joint"]
        self.assertEqual(unavailable["unsupported_positive"], 4)
        self.assertGreater(unavailable["unknown_positive"], 0)

    def test_observes_threshold_difference_and_matched_parity(self):
        self.assertEqual(self.result("a2-thresholds")["episodes"]["cp"]["first_cycle_id"], 6)
        self.assertEqual(self.result("a2-thresholds", "wide")["episodes"]["cp"]["first_cycle_id"], 9)
        self.assertEqual(self.result("a2-off")["network_timeline"]["cp"]["observed_clear_cycles"], [12])
        self.assertEqual(self.result("a3-bytes-only")["episodes"]["joint"]["status"], "detected")
        self.assertEqual(self.result("a3-bytes-only", "wide")["episodes"]["joint"]["status"], "missed")
        self.assertEqual(len(self.summary["pre_intervention_parity"]), 4)
        self.assertTrue(all(r["identical"] and r["compared_decisions"] == 5
                            for r in self.summary["pre_intervention_parity"]))

    def test_replay_does_not_consume_label_or_treatment_fields(self):
        manifest, _, evidence = load_bundle(BUNDLE)
        source = evidence[0][1]
        modified = deepcopy(source)
        for row in modified:
            row["truth"] = None
            row["defense_enabled"] = True
        rates, telemetry = manifest["thresholds"]["original"], TelemetryConfig(**manifest["telemetry"])
        self.assertEqual(list(replay(source, rates, telemetry)), list(replay(modified, rates, telemetry)))

    def test_episode_excludes_decisions_at_the_stop_even_with_positive_window(self):
        run_meta = dict(observation_start_ns=0, observation_end_ns=5_000_000_000, omitted_cycles=[])
        bounds = 1_000_000_000, 3_010_000_000
        observed = [(1, 2_010_000_000, False), (2, 3_010_000_000, True)]
        result = episode(run_meta, bounds, observed, 10_000_000)
        self.assertEqual(result["status"], "missed")
        self.assertIsNone(result["detection_latency_s"])
        self.assertEqual(result["last_usable_decision_ns"], 2_010_000_000)
