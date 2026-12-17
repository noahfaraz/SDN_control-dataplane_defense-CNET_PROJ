"""Evaluation checks for observed episodes and evidence roles."""

from unittest import TestCase

from lab.compare import compare_run, synthetic
from lab.evaluate import episodes, table_counts, threshold_rows


def row(cycle, alarm, epoch=1):
    return dict(scored=True, cycle_id=cycle, decision_ns=(cycle+1)*10**9,
                detector_dp_alarm=alarm, dpid=1, in_port=1, connection_epoch=epoch)


class EvaluationTest(TestCase):
    def test_episode_duration_and_missing_window_censoring(self):
        result = episodes([row(0, False), row(1, True), row(2, True), row(3, None),
                           row(4, True), row(5, False)], "dp")
        self.assertEqual(len(result), 2)
        self.assertTrue(result[0]["onset_observed"])
        self.assertEqual(result[0]["outcome"], "right_censored")
        self.assertEqual(result[0]["duration_lower_bound_s"], 1)
        self.assertFalse(result[1]["onset_observed"])
        self.assertEqual(result[1]["outcome"], "observed_clear")

    def test_reconnect_does_not_create_a_measured_clear(self):
        result = episodes([row(0, False), row(1, True), row(2, False, epoch=2)], "dp")
        self.assertEqual(result[0]["outcome"], "right_censored")

    def test_joint_denominator_counts_network_cycles_once(self):
        rows, cfg = synthetic("A3")
        scored, _ = compare_run(rows, cfg, "wide")
        results = {item["plane"]: item for item in threshold_rows(scored)}
        self.assertEqual(results["joint"]["windows"], 8)
        self.assertEqual(results["joint"]["alarm_windows"], 1)
        self.assertEqual(results["joint"]["benign_usable_windows"], 0)
        self.assertEqual(results["dp"]["windows"], 32)

    def test_wide_a1_has_in_sample_role(self):
        rows, cfg = synthetic("A2")
        scored, _ = compare_run(rows, cfg, "wide")
        for item in scored:
            item.update(run_id="a1-check", evidence_type="live")
        self.assertTrue(all(row["calibration_role"] == "in_sample_benign"
                            for row in threshold_rows(scored)))

    def test_table_counts_respect_independent_sample_times_and_validity(self):
        sample = dict(table_valid=True, flow_valid=True, sample_ns=10, flow_sample_ns=20,
                      table_active_count=3, mitigation_flow_count=1)
        invalid = dict(sample, table_valid=False, flow_sample_ns=15, mitigation_flow_count=0)
        result = table_counts([sample, invalid], 10, 20)
        self.assertEqual(result["table_active_count"], dict(samples=1, minimum=3, maximum=3))
        self.assertEqual(result["mitigation_flow_count"], dict(samples=1, minimum=0, maximum=0))
        empty = table_counts([sample], 21, 30)
        self.assertEqual(empty["table_active_count"], dict(samples=0, minimum=None, maximum=None))
