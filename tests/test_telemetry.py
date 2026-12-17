import unittest

from controller.telemetry import (
    FlowCounters, LEARNED_COOKIE, NS, PortCounters, RequestToken,
    TelemetryCollector, TelemetryConfig,
)


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.collector = TelemetryCollector(TelemetryConfig(source_mac_cap=2), ((1, 1),))
        self.collector.reset_datapath(1, 1)

    def sample(self, cycle, count, *, epoch=1, missing=False, multipart=False, late=False,
               flow_cookie=1, sources=()):
        collector = self.collector
        start = cycle * NS
        collector.begin_cycle(cycle, start)
        port = RequestToken(epoch, 1, 1, "port", cycle, start)
        flow = RequestToken(epoch, 1, 2, "flow", cycle, start)
        collector.register_request(port)
        collector.register_request(flow)
        if not missing:
            collector.record_port_stats(
                port, start + (900_000_000 if late else 1000),
                [PortCounters(1, count, 100 * count, 0, 0, start)], multipart,
            )
        collector.record_flow_stats(
            flow, start + 1000,
            [FlowCounters(0, LEARNED_COOKIE | flow_cookie, 10, 1, None, None,
                          count, 100 * count, start)], False,
        )
        for source in sources:
            collector.record_packet_in(1, 1, start + 100, source)
        return collector.finish_cycle(cycle, start + NS).ports[0]

    def test_rates_flow_averages_and_entropy(self):
        first = self.sample(0, 12)
        self.assertIsNone(first.dp_rx_pps)
        row = self.sample(1, 112, sources=("a", "a", "b", "b"))
        self.assertEqual((row.dp_rx_pps, row.dp_rx_bytes_per_s, row.dp_rx_bps), (100, 10000, 80000))
        self.assertEqual((row.active_flow_count, row.average_packets_per_flow, row.average_bytes_per_flow),
                         (1, 100, 10000))
        self.assertEqual((row.packet_in_count, row.cp_packet_in_pps, row.source_entropy_bits), (4, 4, 1))
        idle = self.sample(2, 112, sources=("a", "b", "c"))
        self.assertEqual(idle.active_flow_count, 0)
        self.assertIsNone(idle.average_packets_per_flow)
        self.assertIsNone(idle.source_entropy_bits)
        self.assertIn("source_cap", idle.quality_flags)
        self.assertEqual(idle.packet_in_count, 3)

    def test_reset_and_rule_replacement(self):
        self.sample(0, 120)
        row = self.sample(1, 12)
        self.assertIn("counter_reset", row.quality_flags)
        self.assertIsNone(row.dp_rx_pps)
        row = self.sample(2, 22, flow_cookie=2)
        self.assertEqual(row.dp_rx_pps, 10)
        self.assertIn("flow_set_changed", row.quality_flags)
        self.assertIsNone(row.active_flow_count)

    def test_missing_incomplete_late_and_reconnect(self):
        self.sample(0, 10)
        self.assertIn("multipart_incomplete", self.sample(1, 20, multipart=True).quality_flags)
        self.assertIn("first_sample", self.sample(2, 30).quality_flags)
        self.assertIn("stale_reply", self.sample(3, 40, late=True).quality_flags)
        self.assertIn("reply_timeout", self.sample(4, 50, missing=True).quality_flags)
        self.collector.reset_datapath(1, 2)
        row = self.sample(5, 1000, epoch=2)
        self.assertEqual(row.connection_epoch, 2)
        self.assertIsNone(row.dp_rx_pps)
        self.assertIn("first_sample", row.quality_flags)
        self.assertEqual(self.sample(6, 1011, epoch=2).dp_rx_pps, 11)
        with self.assertRaises(ValueError):
            self.collector.finish_cycle(6, 7 * NS)

    def test_old_epoch_and_duplicate_final_reply_are_ignored(self):
        c = self.collector
        c.reset_datapath(1, 2)
        c.begin_cycle(0, 0)
        new = RequestToken(2, 1, 9, "port", 0, 0)
        old = RequestToken(1, 1, 9, "port", 0, 0)
        c.register_request(new)
        c.record_port_stats(old, 1000, [PortCounters(1, 1000, 1000, 0, 0, 0)], False)
        c.record_port_stats(new, 1000, [PortCounters(1, 2, 200, 0, 0, 0)], False)
        c.record_port_stats(new, 1000, [PortCounters(1, 1000, 1000, 0, 0, 0)], False)
        c.finish_cycle(0, NS)
        self.assertEqual(self.sample(1, 12, epoch=2).dp_rx_pps, 10)
