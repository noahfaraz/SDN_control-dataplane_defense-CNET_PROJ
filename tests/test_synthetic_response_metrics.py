"""Verify conclusions derived from the frozen synthetic response evidence."""

from collections import defaultdict
from copy import deepcopy
from pathlib import Path
import unittest

from controller.telemetry import NS
from lab.evaluate_synthetic_response import (actions_from, analyze, bin_event, evaluate_run, load_detections,
                                             rule_inventories, snapshot_cost)
from lab.replay_synthetic import load_bundle


ROOT = Path(__file__).resolve().parents[1] / "results"
BUNDLE = ROOT / "synthetic-a2-a3"
REPLAY = ROOT / "synthetic-a2-a3-replay/summary.json"


class SyntheticResponseMetricsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        summary = analyze(BUNDLE, REPLAY)
        cls.cases = {item["run_id"]: item for item in summary["runs"]}
        cls.pairs = {item["pair_id"]: item for item in summary["paired_costs"]}
        cls.manifest, digest, evidence = load_bundle(BUNDLE)
        cls.examples = {r["run_id"]: (r, rows, ev) for r, rows, ev in evidence}
        cls.detection, _ = load_detections(REPLAY, digest, cls.manifest["thresholds"], evidence)

    def case(self, name):
        return self.cases["synthetic-" + name]

    def test_verified_attribution_requires_rule_after_barrier_and_rising_counters(self):
        run = self.case("a2-on")
        action, = run["actions"]
        self.assertEqual(action["barrier_delay_s"], 0.010)
        self.assertEqual(action["verification_delay_s"], 0.040)
        self.assertEqual(action["dispatch_delay_s"], {"original": 0.015, "wide": 0.015})
        cp = run["containment"]["cp"]
        self.assertEqual(cp["physical"]["cycles"], [5, 6, 7])
        self.assertEqual(cp["physical"]["latency_s"], 5.015)
        self.assertEqual(cp["attributed"]["cycles"], [6, 7, 8])
        self.assertEqual(cp["attributed"]["latency_s"], 6.015)
        self.assertEqual(cp["attributed"]["after_detection_s"]["original"], 4.005)
        off = self.case("a2-off")["containment"]["cp"]
        self.assertEqual(off["physical"]["status"], "right_censored")
        self.assertIsNone(off["physical"]["latency_s"])
        self.assertEqual(off["attributed"]["status"], "not_applicable")

    def test_joint_containment_requires_the_same_bins_and_latest_evidence(self):
        joint = self.case("a3-on")["containment"]["joint"]
        self.assertEqual(joint["attributed"]["cycles"], [6, 7, 8])
        self.assertEqual(joint["attributed"]["confirmation_ns"], 10_025_000_000)
        self.assertEqual(joint["attributed"]["latency_s"], 5.775)
        self.assertEqual(self.case("a3-disjoint")["containment"]["joint"]["physical"]["status"], "not_applicable")
        partial = self.case("a3-partial-response")
        self.assertEqual(partial["containment"]["dp"]["attributed"]["status"], "confirmed")
        self.assertEqual(partial["containment"]["joint"]["attributed"]["status"], "right_censored")
        action = next(a for a in partial["actions"] if a["plane"] == "cp")
        self.assertEqual(action["verification_status"], "failed")
        self.assertIsNone(action["verification_delay_s"])
        self.assertTrue(action["hold_open_at_observation_end"])
        self.assertEqual(partial["recovery"]["status"], "right_censored")

    def test_low_rates_with_underrun_or_missing_liveness_do_not_count(self):
        underrun = self.case("a3-offer-underrun")["containment"]
        self.assertEqual(underrun["joint"]["physical"]["status"], "right_censored")
        cp = next(w for w in underrun["cp"]["windows"] if w["cycle_id"] == 6)
        self.assertEqual(cp["rate"], 2)
        self.assertEqual(cp["physical_exclusion"], "offered_load_below_minimum")
        gap = self.case("a3-liveness-gap")
        self.assertEqual(gap["containment"]["joint"]["physical"]["status"], "right_censored")
        cp = next(w for w in gap["containment"]["cp"]["windows"] if w["cycle_id"] == 6)
        self.assertIsNone(cp["rate"])
        self.assertEqual(cp["physical_exclusion"], "missing_liveness_or_measurement")

    def test_recovery_waits_for_confirmed_absence_and_last_probe_deadline(self):
        run = self.case("a3-on")
        dp = next(a for a in run["actions"] if a["plane"] == "dp")
        self.assertEqual(dp["uncertain_from_ns"], 11_070_000_000)
        self.assertEqual(dp["absence_confirmed_ns"], 12_150_000_000)
        self.assertEqual(dp["hold_release_ns"], 12_150_000_000)
        self.assertEqual(run["recovery"]["cycles"], [12, 13, 14])
        self.assertEqual(run["recovery"]["confirmation_ns"], 16_650_000_000)
        self.assertAlmostEqual(run["recovery"]["latency_s"], 5.65)
        self.assertEqual(self.case("a3-off")["recovery"]["cycles"], [10, 11, 12])

    def test_probe_faults_stay_in_the_scheduled_denominator(self):
        recovery = self.case("a3-partial-response")["stages"]["recovery"]["probes"]
        h1 = recovery["streams"]["h1"]
        self.assertEqual((h1["scheduled"], h1["sent"], h1["received"], h1["timely"]), (16, 15, 15, 14))
        self.assertEqual((h1["missed_sends"], h1["late_only"], h1["duplicates"]), (1, 1, 1))
        self.assertEqual(h1["delivery_ratio"], 14/16)
        self.assertFalse(h1["survives"])
        for name, expected in (("a2-off", 3), ("a2-on", 2), ("a3-off", 3), ("a3-on", 1)):
            pressure = self.case(name)["stages"]["pressure"]["probes"]
            self.assertEqual((pressure["survived"], pressure["scheduled_streams"]), (expected, 3))

    def test_stage_costs_are_weighted_once_and_do_not_bridge_gaps(self):
        a3 = self.case("a3-on")["stages"]["pressure"]
        off = self.case("a3-off")["stages"]["pressure"]
        for switch in ("s1", "s2"):
            self.assertEqual(a3["switches"][switch]["table_active_count"]["sampled_peak"], 8)
            self.assertEqual(off["switches"][switch]["table_active_count"]["sampled_peak"], 7)
            self.assertEqual(a3["switches"][switch]["mitigation_flow_count"]["sampled_peak"], 1)
            self.assertEqual(a3["switches"][switch]["table_active_count"]["samples"], 7)
        pressure = self.pairs["a3-matched"]["stages"]["pressure"]
        self.assertAlmostEqual(pressure["cpu_overhead_pp"]["difference"], 30/7)
        self.assertAlmostEqual(pressure["rss_overhead_bytes"]["difference"], 1_572_864/7)
        whole = self.case("a3-liveness-gap")["stages"]["whole_run"]
        self.assertEqual(whole["controller_cpu_pct"]["covered_s"], 15)
        self.assertEqual(whole["controller_rss_bytes"]["covered_s"], 15)
        points = [(0, 2, 1), (NS, 4, 1), (3*NS, 20, 1), (4*NS, 10, 2)]
        result = snapshot_cost(points, NS//2, 4*NS, 1.5*NS)
        self.assertEqual((result["covered_s"], result["mean"], result["sampled_peak"]), (0.5, 2, 20))

    def test_barrier_with_inexact_reply_cannot_verify_or_unlock_the_rule(self):
        rid = "synthetic-a2-on"
        run, rows, original = self.examples[rid]
        events = deepcopy(original)
        next(e for e in events if e["kind"] == "rule_verification")["data"]["rules"][0]["priority"] = 10
        by_kind = defaultdict(list)
        for event in events:
            by_kind[event["kind"]].append(event)
        inventories = rule_inventories(rows, by_kind["rule_inventory"])
        loads = {load["plane"]: load for load in run["workload_truth"]}
        action, = actions_from(by_kind, inventories, loads, self.detection[rid], 5, run["observation_end_ns"])
        self.assertIsNotNone(action["barrier_ns"])
        self.assertIsNone(action["verified_ns"])
        self.assertEqual(action["absence_source"], "complete_inventory")
        self.assertTrue(action["hold_open_at_observation_end"])
        self.assertTrue(action["premature_hold_release_ns"])

    def test_malformed_bin_is_rejected_instead_of_reporting_a_low_rate(self):
        bad = dict(kind="cp_handler_window", event_ns=2*NS, data=dict(start_ns=NS, end_ns=2*NS))
        with self.assertRaisesRegex(ValueError, "Bad window support"):
            bin_event(bad, NS//2, 2*NS)

    def test_stale_removal_leaves_hold_open_until_current_epoch_inventory(self):
        rid = "synthetic-a2-on"
        run, rows, recorded = self.examples[rid]
        by_kind = defaultdict(list)
        for event in recorded:
            by_kind[event["kind"]].append(event)
        by_kind["datapath_state"] = [
            dict(event_ns=10*NS, data=dict(dpid=2, state="disconnected", connection_epoch=1)),
            dict(event_ns=10*NS+1, data=dict(dpid=2, state="connected", connection_epoch=2)),
        ]
        inventories = rule_inventories(rows, by_kind["rule_inventory"])
        loads = {load["plane"]: load for load in run["workload_truth"]}
        action, = actions_from(by_kind, inventories, loads, self.detection[rid], 5, run["observation_end_ns"])
        self.assertEqual(action["verification_status"], "verified")
        self.assertEqual(action["uncertain_from_ns"], 10*NS)
        self.assertIsNone(action["absence_confirmed_ns"])
        self.assertTrue(action["hold_open_at_observation_end"])

    def test_low_rates_can_confirm_without_establishing_defense_attribution(self):
        rid = "synthetic-a2-on"
        run, rows, original = self.examples[rid]
        events = deepcopy(original)
        for event in events:
            if event["kind"] == "rule_inventory":
                for rule in event["data"]["rules"] or []:
                    rule["packet_count"] = 1
        result = evaluate_run(run, rows, events, self.manifest, self.detection[rid])["containment"]["cp"]
        self.assertEqual(result["physical"]["status"], "confirmed")
        self.assertEqual(result["attributed"]["status"], "right_censored")
