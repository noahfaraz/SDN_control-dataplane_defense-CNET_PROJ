"""Regression checks for the offline detector component comparisons."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from controller.telemetry import TelemetryConfig
from lab.ablate_sdn import policy_decisions, run
from lab.replay_synthetic import load_bundle


ROOT = Path(__file__).resolve().parents[1] / "results"


class AblationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        bundle = ROOT / "synthetic-a2-a3"
        with TemporaryDirectory() as tmp:
            outcome = run(bundle, Path(tmp) / "ablation")
        cls.cases = {(item["run_id"], item["threshold_configuration"], item["policy"]): item
                     for item in outcome["comparisons"]}
        cls.manifest, _, entries = load_bundle(bundle)
        cls.rows = next(rows for meta, rows, _ in entries if meta["run_id"] == "synthetic-a3-off")

    def case(self, name, policy, rates="original"):
        return self.cases["synthetic-"+name, rates, policy]

    def test_masking_preserves_enabled_plane_and_removes_joint_attribution(self):
        telemetry = TelemetryConfig(**self.manifest["telemetry"])
        rates = self.manifest["thresholds"]["original"]
        base = policy_decisions(self.rows, rates, telemetry, "unified")
        for plane, other in (("dp", "cp"), ("cp", "dp")):
            compared = policy_decisions(self.rows, rates, telemetry, plane+"_only")
            self.assertEqual([getattr(d, plane+"_alarm") for d in base],
                             [getattr(d, plane+"_alarm") for d in compared])
            self.assertTrue(all(getattr(d, other+"_alarm") is None and not d.joint_evidence
                                for d in compared))
            self.assertNotIn("joint", self.case("a3-off", plane+"_only")["episodes"])
        self.assertTrue(all(p["dp_valid"] and p["cp_valid"] for row in self.rows for p in row["batch"]["ports"]))

    def test_overlap_change_qualifies_short_overlap_without_creating_disjoint_alarm(self):
        for rates in ("original", "wide"):
            native = self.case("a3-overlap-499ms", "unified", rates)
            relaxed = self.case("a3-overlap-499ms", "overlap_1ns", rates)
            self.assertEqual(native["episodes"]["joint"]["status"], "indeterminate")
            self.assertEqual(relaxed["episodes"]["joint"]["status"], "detected")
            self.assertEqual(native["requested_port_windows"], relaxed["requested_port_windows"])
            disjoint = self.case("a3-disjoint", "overlap_1ns", rates)
            self.assertEqual(disjoint["joint_alarm_cycles"], [])
            self.assertEqual(disjoint["episodes"]["joint"]["status"], "not_applicable")

    def test_ablation_does_not_replay_post_response_synthetic_inputs(self):
        self.assertEqual(len(self.cases), 72)
        ids = {run for run, _, _ in self.cases}
        self.assertEqual(len(ids), 9)
        self.assertNotIn("synthetic-a3-on", ids)
        self.assertNotIn("synthetic-a3-partial-response", ids)
