"""OpenFlow-independent telemetry for one polling cycle at a time."""

from collections import Counter
from dataclasses import dataclass, field
import math
from typing import Optional, Sequence, Tuple


PortKey = Tuple[int, int]
SourceCount = Tuple[str, int]
QualityFlags = Tuple[str, ...]
TABLE_ID = 0
MISS_COOKIE = 0xA000000000000000
LEARNED_COOKIE = 0xA100000000000000
MITIGATION_COOKIE = 0xD100000000000000
COOKIE_MASK = 0xFFFF000000000000
NS = 1_000_000_000


@dataclass(frozen=True)
class TelemetryConfig:
    poll_interval_s: float = 1.0
    reply_timeout_s: float = 0.8
    max_interval_s: float = 1.5
    max_alignment_skew_s: float = 0.8
    source_mac_cap: int = 4096
    max_flow_rows: int = 100000

    def __post_init__(self):
        for value in (self.poll_interval_s, self.reply_timeout_s,
                      self.max_interval_s, self.max_alignment_skew_s):
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise ValueError("Telemetry timing values must be finite and positive")
        if not self.reply_timeout_s < self.poll_interval_s <= self.max_interval_s:
            raise ValueError("Require reply_timeout_s < poll_interval_s <= max_interval_s")
        for cap in (self.source_mac_cap, self.max_flow_rows):
            if type(cap) is not int or cap < 1:
                raise ValueError("Telemetry caps must be positive integers")


@dataclass(frozen=True)
class RequestToken:
    connection_epoch: int
    dpid: int
    xid: int
    kind: str
    cycle_id: int
    sent_ns: int


@dataclass(frozen=True)
class PortCounters:
    port_no: int
    rx_packets: Optional[int]
    rx_bytes: Optional[int]
    tx_packets: Optional[int]
    tx_bytes: Optional[int]
    duration_ns: Optional[int]


@dataclass(frozen=True)
class FlowCounters:
    table_id: int
    cookie: int
    priority: int
    in_port: Optional[int]
    eth_src: Optional[str]
    eth_dst: Optional[str]
    packet_count: Optional[int]
    byte_count: Optional[int]
    duration_ns: Optional[int]


@dataclass(frozen=True)
class TableCounters:
    table_id: int
    active_count: Optional[int]


@dataclass(frozen=True)
class FeatureWindow:
    cycle_id: int
    connection_epoch: int
    dpid: int
    port_no: int
    window_start_ns: int
    window_end_ns: int
    dp_start_ns: Optional[int]
    dp_end_ns: Optional[int]
    rx_packets_delta: Optional[int]
    rx_bytes_delta: Optional[int]
    dp_rx_pps: Optional[float]
    dp_rx_bytes_per_s: Optional[float]
    dp_rx_bps: Optional[float]
    packet_in_count: Optional[int]
    cp_packet_in_pps: Optional[float]
    flow_start_ns: Optional[int]
    flow_end_ns: Optional[int]
    active_flow_count: Optional[int]
    source_sample_count: int
    source_mac_counts: Tuple[SourceCount, ...]
    source_entropy_bits: Optional[float]
    dp_valid: bool
    cp_valid: bool
    flow_valid: bool
    source_valid: bool
    alignment_valid: bool
    quality_flags: QualityFlags
    average_packets_per_flow: Optional[float]
    average_bytes_per_flow: Optional[float]


@dataclass(frozen=True)
class TableSample:
    cycle_id: int
    connection_epoch: int
    dpid: int
    table_id: int
    sample_ns: Optional[int]
    table_active_count: Optional[int]
    flow_sample_ns: Optional[int]
    learned_flow_count: Optional[int]
    mitigation_flow_count: Optional[int]
    table_valid: bool
    flow_valid: bool
    quality_flags: QualityFlags


@dataclass(frozen=True)
class TelemetryBatch:
    cycle_id: int
    window_start_ns: int
    window_end_ns: int
    ports: Tuple[FeatureWindow, ...]
    tables: Tuple[TableSample, ...]


@dataclass
class _Reply:
    token: RequestToken
    rows: list = field(default_factory=list)
    received_ns: Optional[int] = None
    issue: Optional[str] = None


@dataclass
class _PacketIns:
    count: int = 0
    parseable: int = 0
    sources: Counter = field(default_factory=Counter)
    capped: bool = False


class TelemetryCollector:
    def __init__(self, config: TelemetryConfig, eligible_ports: Tuple[PortKey, ...]) -> None:
        self.config = config
        self.eligible_ports = tuple(sorted(eligible_ports))
        self._eligible = set(eligible_ports)
        if len(self._eligible) != len(self.eligible_ports):
            raise ValueError("Duplicate eligible port")
        self._last_cycle = -1
        self._start_ns = None
        self._epochs = {}
        self._previous = {}
        self._replies = {}
        self._packet_ins = {}
        self._changed = set()

    def begin_cycle(self, cycle_id: int, start_ns: int) -> None:
        if self._start_ns is not None or cycle_id <= self._last_cycle:
            raise ValueError("Expected a new polling cycle")
        self._last_cycle = cycle_id
        self._start_ns = start_ns

    def reset_datapath(self, dpid: int, connection_epoch: int) -> None:
        self._epochs[dpid] = connection_epoch
        if self._start_ns is not None:
            self._changed.add(dpid)
        for key in tuple(self._previous):
            if key[0] == dpid:
                del self._previous[key]
        for key in tuple(self._replies):
            if key[0] == dpid:
                del self._replies[key]
        for key in tuple(self._packet_ins):
            if key[0] == dpid:
                del self._packet_ins[key]

    def register_request(self, token: RequestToken) -> None:
        key = (token.dpid, token.kind)
        if (self._start_ns is None or token.sent_ns < self._start_ns
                or token.cycle_id != self._last_cycle
                or token.kind not in {"port", "flow", "table"}
                or token.connection_epoch != self._epochs.get(token.dpid)
                or key in self._replies):
            raise ValueError("Invalid or duplicate statistics request")
        self._replies[key] = _Reply(token)

    def record_packet_in(self, dpid: int, in_port: int, observed_ns: int,
                         src_mac: Optional[str]) -> None:
        key = (dpid, in_port)
        if (self._start_ns is None or observed_ns < self._start_ns
                or dpid not in self._epochs or key not in self._eligible):
            return
        sample = self._packet_ins.setdefault(key, _PacketIns())
        sample.count += 1
        if src_mac is None:
            return
        sample.parseable += 1
        if src_mac in sample.sources or len(sample.sources) < self.config.source_mac_cap:
            sample.sources[src_mac] += 1
        else:
            sample.capped = True

    def record_port_stats(self, token: RequestToken, received_ns: int,
                          rows: Sequence[PortCounters], more: bool) -> None:
        self._record("port", token, received_ns, rows, more)

    def record_flow_stats(self, token: RequestToken, received_ns: int,
                          rows: Sequence[FlowCounters], more: bool) -> None:
        self._record("flow", token, received_ns, rows, more)

    def completed_flow_rows(self, token: RequestToken) -> Optional[Sequence[FlowCounters]]:
        """Return a complete accepted snapshot for same-handler inspection."""
        reply = self._replies.get((token.dpid, "flow"))
        if reply is None or reply.token != token or reply.issue or reply.received_ns is None:
            return None
        return reply.rows

    def record_table_stats(self, token: RequestToken, received_ns: int,
                           rows: Sequence[TableCounters], more: bool) -> None:
        self._record("table", token, received_ns, rows, more)

    def _record(self, kind, token, received_ns, rows, more):
        reply = self._replies.get((token.dpid, kind))
        if reply is None or reply.token != token or reply.received_ns is not None or reply.issue:
            return
        if received_ns < token.sent_ns or received_ns - token.sent_ns > self.config.reply_timeout_s * NS:
            reply.issue = "stale_reply"
        elif kind == "flow" and len(reply.rows) + len(rows) > self.config.max_flow_rows:
            reply.issue = "flow_cap"
        elif kind != "flow" and len(reply.rows) + len(rows) > 65536:
            reply.issue = "parse_error"
        else:
            reply.rows.extend(rows)
            if not more:
                reply.received_ns = received_ns

    def _sample(self, dpid, kind):
        reply = self._replies.get((dpid, kind))
        if reply is None:
            return None, (), "missing_reply"
        if reply.issue:
            return None, (), reply.issue
        if reply.received_ns is None:
            return None, (), "multipart_incomplete" if reply.rows else "reply_timeout"
        return (reply.token.sent_ns + reply.received_ns) // 2, reply.rows, None

    def _interval_issue(self, previous, sampled_ns):
        if previous is None:
            return "first_sample"
        if not 0 < sampled_ns - previous[0] <= self.config.max_interval_s * NS:
            return "interval_invalid"
        return None

    def _port_delta(self, key, sampled_ns, row):
        baseline_key = (*key, "port")
        previous = self._previous.pop(baseline_key, None)
        if sampled_ns is None or row is None:
            return None, None, None, None
        counters = (row.rx_packets, row.rx_bytes, row.duration_ns)
        if None in counters:
            return None, None, None, "unsupported_counter"
        self._previous[baseline_key] = (sampled_ns, counters)
        issue = self._interval_issue(previous, sampled_ns)
        if issue:
            return None, None, None, issue
        old_ns, old = previous
        if any(new < before for new, before in zip(counters, old)):
            return None, None, None, "counter_reset"
        return old_ns, counters[0] - old[0], counters[1] - old[1], None

    def _flow_delta(self, key, sampled_ns, rows):
        baseline_key = (*key, "flow")
        previous = self._previous.pop(baseline_key, None)
        if sampled_ns is None:
            return None, None, None, None, None
        current = {row.cookie: (row.packet_count, row.byte_count, row.duration_ns) for row in rows}
        if len(current) != len(rows):
            return None, None, None, None, "parse_error"
        if any(None in counters for counters in current.values()):
            return None, None, None, None, "unsupported_counter"
        self._previous[baseline_key] = (sampled_ns, current)
        issue = self._interval_issue(previous, sampled_ns)
        if issue:
            return None, None, None, None, issue
        old_ns, old = previous
        if current.keys() != old.keys():
            return None, None, None, None, "flow_set_changed"
        active = packets = byte_count = 0
        for cookie, (new_packets, new_bytes, duration) in current.items():
            prior_packets, prior_bytes, prior_duration = old[cookie]
            if (new_packets < prior_packets or new_bytes < prior_bytes
                    or duration < prior_duration):
                return None, None, None, None, "counter_reset"
            if new_packets > prior_packets:
                active += 1
                packets += new_packets - prior_packets
                byte_count += new_bytes - prior_bytes
        return old_ns, active, packets / active if active else None, byte_count / active if active else None, None

    def _feature(self, key, end_ns, port_sample, flow_sample, connected):
        start_ns = self._start_ns
        dpid, port_no = key
        dp_end, port, dp_issue = port_sample
        flow_end, learned, flow_issue = flow_sample
        dp_start, packets, byte_count, reset_issue = self._port_delta(key, dp_end, port)
        flow_start, active, avg_packets, avg_bytes, change_issue = self._flow_delta(key, flow_end, learned)
        flags = {flag for flag in (dp_issue, flow_issue, reset_issue, change_issue) if flag}
        cp_valid = connected and dpid not in self._changed and end_ns - start_ns <= self.config.max_interval_s * NS
        if not connected or dpid in self._changed:
            flags.add("disconnected")
        if end_ns - start_ns > self.config.max_interval_s * NS:
            flags.add("interval_invalid")
        dp_valid = dp_start is not None
        alignment = (cp_valid and dp_valid
                     and abs(dp_start - start_ns) <= self.config.max_alignment_skew_s * NS
                     and abs(dp_end - end_ns) <= self.config.max_alignment_skew_s * NS)
        if cp_valid and dp_valid and not alignment:
            flags.add("misaligned")
        sample = self._packet_ins.get(key, _PacketIns())
        if sample.capped:
            flags.add("source_cap")
        if not sample.parseable:
            flags.add("source_empty")
        if sample.parseable != sample.count:
            flags.add("parse_error")
        source_valid = cp_valid and sample.parseable > 0 and sample.count == sample.parseable and not sample.capped
        entropy = None
        if source_valid:
            probabilities = [count / sample.parseable for count in sample.sources.values()]
            entropy = max(0.0, -sum(p * math.log2(p) for p in probabilities))
        elapsed = (dp_end - dp_start) / NS if dp_valid else None
        byte_rate = byte_count / elapsed if dp_valid else None
        return FeatureWindow(
            cycle_id=self._last_cycle, connection_epoch=self._epochs.get(dpid, 0),
            dpid=dpid, port_no=port_no, window_start_ns=start_ns, window_end_ns=end_ns,
            dp_start_ns=dp_start, dp_end_ns=dp_end, rx_packets_delta=packets,
            rx_bytes_delta=byte_count, dp_rx_pps=packets / elapsed if dp_valid else None,
            dp_rx_bytes_per_s=byte_rate, dp_rx_bps=8 * byte_rate if dp_valid else None,
            packet_in_count=sample.count if cp_valid else None,
            cp_packet_in_pps=sample.count * NS / (end_ns - start_ns) if cp_valid else None,
            flow_start_ns=flow_start, flow_end_ns=flow_end, active_flow_count=active,
            source_sample_count=sample.parseable, source_mac_counts=tuple(sorted(sample.sources.items())),
            source_entropy_bits=entropy, dp_valid=dp_valid, cp_valid=cp_valid,
            flow_valid=active is not None, source_valid=source_valid, alignment_valid=alignment,
            quality_flags=tuple(sorted(flags)), average_packets_per_flow=avg_packets,
            average_bytes_per_flow=avg_bytes,
        )

    def finish_cycle(self, cycle_id: int, end_ns: int) -> TelemetryBatch:
        if self._start_ns is None or cycle_id != self._last_cycle or end_ns <= self._start_ns:
            raise ValueError("Expected the open cycle and a later end timestamp")
        ports, tables = [], []
        for dpid in sorted({dpid for dpid, _ in self.eligible_ports}):
            port_ns, port_rows, port_issue = self._sample(dpid, "port")
            flow_ns, flow_rows, flow_issue = self._sample(dpid, "flow")
            table_ns, table_rows, table_issue = self._sample(dpid, "table")
            connected = any((dpid, kind) in self._replies for kind in ("port", "flow", "table"))
            learned = [r for r in flow_rows if r.table_id == TABLE_ID and r.cookie & COOKIE_MASK == LEARNED_COOKIE]
            mitigation = [r for r in flow_rows if r.table_id == TABLE_ID and r.cookie & COOKIE_MASK == MITIGATION_COOKIE]
            counts = [r.active_count for r in table_rows if r.table_id == TABLE_ID]
            table_count = counts[0] if len(counts) == 1 else None
            if table_ns is not None and table_count is None:
                table_issue = "unsupported_counter"
            tables.append(TableSample(
                cycle_id, self._epochs.get(dpid, 0), dpid, TABLE_ID, table_ns,
                table_count, flow_ns, len(learned) if flow_ns is not None else None,
                len(mitigation) if flow_ns is not None else None, table_count is not None,
                flow_ns is not None, tuple(sorted({f for f in (table_issue, flow_issue) if f})),
            ))
            port_by_no = {row.port_no: row for row in port_rows}
            for key in self.eligible_ports:
                if key[0] != dpid:
                    continue
                row = port_by_no.get(key[1])
                ports.append(self._feature(
                    key, end_ns, (port_ns, row, port_issue or ("missing_reply" if row is None else None)),
                    (flow_ns, [r for r in learned if r.in_port == key[1]], flow_issue), connected,
                ))
        result = TelemetryBatch(cycle_id, self._start_ns, end_ns, tuple(ports), tuple(tables))
        self._start_ns = None
        self._packet_ins.clear()
        self._replies.clear()
        self._changed.clear()
        return result
