"""Deterministic feature fixtures. Rates are test values, not calibration."""

from dataclasses import replace
import unittest

from controller.defense import HOST_PORTS, ThresholdConfig, UnifiedDefense
from controller.telemetry import FeatureWindow, NS, TelemetryBatch, TelemetryConfig

THRESHOLDS = ThresholdConfig(10, 3, 100, 30, 8, 2)


def batch(cycle, overrides=None):
    start, end = cycle * NS, (cycle + 1) * NS
    overrides = overrides or {}
    rows = []
    for dpid, port in sorted(HOST_PORTS):
        row = FeatureWindow(
            cycle_id=cycle, connection_epoch=1, dpid=dpid, port_no=port,
            window_start_ns=start, window_end_ns=end, dp_start_ns=start, dp_end_ns=end,
            rx_packets_delta=0, rx_bytes_delta=0, dp_rx_pps=0, dp_rx_bytes_per_s=0, dp_rx_bps=0,
            packet_in_count=0, cp_packet_in_pps=0, flow_start_ns=None, flow_end_ns=None,
            active_flow_count=None, source_sample_count=0, source_mac_counts=(), source_entropy_bits=None,
            dp_valid=True, cp_valid=True, flow_valid=False, source_valid=False, alignment_valid=True,
            quality_flags=(), average_packets_per_flow=None, average_bytes_per_flow=None,
        )
        rows.append(replace(row, **overrides.get((dpid, port), {})))
    return TelemetryBatch(cycle, start, end, tuple(rows), ())


class DetectorTest(unittest.TestCase):
    def setUp(self):
        self.detector = UnifiedDefense(THRESHOLDS, TelemetryConfig(), tuple(HOST_PORTS))

    def evaluate(self, sample):
        return self.detector.evaluate(sample, sample.window_end_ns)

    def test_d10_invalid_batches_do_not_mutate_streaks(self):
        first = batch(0, {(1, 1): dict(dp_rx_pps=10)})
        self.assertFalse(self.evaluate(first).dp_alarm)
        second = batch(1, {(1, 1): dict(dp_rx_pps=10)})
        row, *rest = second.ports
        invalid = [
            first, replace(second, ports=(row, row, *rest)), replace(second, ports=tuple(rest)),
            replace(second, ports=(replace(row, cycle_id=2), *rest)),
            replace(second, ports=(replace(row, connection_epoch=0), *rest)),
            replace(second, ports=(replace(row, dp_rx_pps=float("nan")), *rest)),
            replace(second, ports=(replace(row, cp_packet_in_pps=-1), *rest)),
            replace(second, ports=(replace(row, dp_start_ns=second.window_end_ns), *rest)),
        ]
        for sample in invalid:
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                self.evaluate(sample)
        self.assertTrue(self.evaluate(second).dp_alarm)

    def test_d10_gap_and_reconnect(self):
        high = {(1, 1): dict(dp_rx_pps=10), (2, 1): dict(cp_packet_in_pps=8)}
        self.assertFalse(self.evaluate(batch(0, high)).dp_alarm)
        self.assertFalse(self.evaluate(batch(2, high)).dp_alarm)
        self.assertTrue(self.evaluate(batch(3, high)).dp_alarm)
        epoch = dict(high)
        epoch[(1, 1)] = dict(dp_rx_pps=10, connection_epoch=2)
        epoch[(1, 2)] = dict(connection_epoch=2)
        result = self.evaluate(batch(4, epoch))
        self.assertFalse(result.dp_alarm)
        self.assertTrue(result.cp_alarm)

    def test_d11_cross_switch_overlap_exact_boundary_and_stale_latch(self):
        for i, overlap in enumerate((NS, NS // 2, NS // 2 - 1)):
            end = i * NS + overlap
            high = {(1, 1): dict(dp_rx_bps=100, dp_start_ns=end - NS if i else 0, dp_end_ns=end),
                    (2, 2): dict(cp_packet_in_pps=8)}
            result = self.evaluate(batch(i, high))
            if i == 1:
                self.assertTrue(result.joint_alarm)
                self.assertEqual(result.prediction, "both")
                pair, = result.joint_evidence
                self.assertEqual((pair.dp_port, pair.cp_port), ((1, 1), (2, 2)))
                self.assertEqual(pair.overlap_end_ns - pair.overlap_start_ns, NS // 2)
                self.assertEqual(result.containment_ports, ((1, 1), (2, 2)))
            if i == 2:
                self.assertIsNone(result.joint_alarm)
                self.assertIn("joint_misaligned", result.quality_flags)
        stale = self.evaluate(batch(3, {(2, 2): dict(cp_packet_in_pps=8)}))
        self.assertTrue(stale.dp_alarm)
        self.assertTrue(stale.cp_alarm)
        self.assertIsNone(stale.joint_alarm)

    def test_d12_threshold_equality_and_hysteresis(self):
        for cycle, (pps, bps, cp, dp_alarm, cp_alarm) in enumerate((
            (9, 99, 7, False, False),
            (10, 0, 8, False, False),
            (0, 100, 8, True, True),
            (3, 30, 2, True, True),
            (3, 31, 3, True, True),
            (3, 30, 2, True, True),
            (3, 30, 2, True, True),
            (3, 30, 2, False, False),
        )):
            result = self.evaluate(batch(cycle, {(1, 1): dict(dp_rx_pps=pps, dp_rx_bps=bps, cp_packet_in_pps=cp)}))
            self.assertEqual((result.dp_alarm, result.cp_alarm), (dp_alarm, cp_alarm))

    def test_invalid_plane_is_unknown_and_breaks_streak(self):
        high = {(1, 1): dict(dp_rx_pps=10, cp_packet_in_pps=8)}
        self.evaluate(batch(0, high))
        invalid = {(1, 1): dict(dp_valid=False, alignment_valid=False,
                               dp_rx_pps=None, dp_rx_bps=None, cp_packet_in_pps=8)}
        result = self.evaluate(batch(1, invalid))
        self.assertIsNone(result.dp_alarm)
        self.assertTrue(result.cp_alarm)
        self.assertFalse(self.evaluate(batch(2, high)).dp_alarm)
        self.assertTrue(self.evaluate(batch(3, high)).dp_alarm)
