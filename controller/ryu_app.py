"""Ryu 4.34 learning switch with OpenFlow 1.3 telemetry."""

from collections import OrderedDict
from dataclasses import asdict, dataclass
import json
import logging
import os
import signal
import struct
from pathlib import Path
from time import monotonic, monotonic_ns
from typing import Any, Optional, Sequence, Tuple

from ryu.app import simple_switch_13
from ryu.controller import ofp_event
from ryu.controller.controller import Datapath
from ryu.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from controller.defense import Decision, HOST_PORTS, ThresholdConfig, UnifiedDefense
from controller.evidence import EvidenceWriter
from controller.mitigation import Mitigation
from controller.telemetry import (
    FlowCounters, LEARNED_COOKIE, MISS_COOKIE, NS, PortCounters, PortKey,
    RequestToken, TABLE_ID, TableCounters, TelemetryBatch, TelemetryCollector, TelemetryConfig,
)


@dataclass(frozen=True)
class TableCapacity:
    dpid: int
    max_entries: int
    evidence: str


@dataclass(frozen=True)
class MitigationConfig:
    hard_timeout_s: int = 5
    observation_s: float = 3.0
    verify_timeout_s: float = 2.0

    def __post_init__(self):
        if type(self.hard_timeout_s) is not int or not 1 <= self.hard_timeout_s <= 60:
            raise ValueError("Invalid mitigation hard timeout")
        if any(type(v) not in (int, float) or not 0 < v < float("inf")
               for v in (self.observation_s, self.verify_timeout_s)):
            raise ValueError("Expected positive finite mitigation timing")
        if self.verify_timeout_s >= self.hard_timeout_s:
            raise ValueError("Verification must precede hard expiry")


@dataclass(frozen=True)
class ControllerConfig:
    schema_version: str
    defense_enabled: bool
    eligible_ports: Tuple[PortKey, ...]
    telemetry: TelemetryConfig
    thresholds: Optional[ThresholdConfig] = None
    mitigation: Optional[MitigationConfig] = None
    learning_idle_timeout_s: int = 10
    learning_hard_timeout_s: int = 30
    log_queue_capacity: int = 10000
    table_capacities: Tuple[TableCapacity, ...] = ()
    mac_capacity_per_switch: int = 4096
    raw_reply_rows_per_part: int = 256
    log_queue_bytes: int = 8 * 1024 * 1024
    legacy_instrumentation: bool = False

    def __post_init__(self):
        if self.schema_version != "sdn-v1" or type(self.defense_enabled) is not bool:
            raise ValueError("Expected sdn-v1 and a boolean defense_enabled")
        if (len(self.eligible_ports) != 4
                or set(self.eligible_ports) != HOST_PORTS):
            raise ValueError("Expected the four fixed host-facing ports")
        if (type(self.learning_idle_timeout_s) is not int
                or type(self.learning_hard_timeout_s) is not int
                or not 0 < self.learning_idle_timeout_s <= self.learning_hard_timeout_s <= 65535):
            raise ValueError("Invalid learning timeouts")
        if type(self.log_queue_capacity) is not int or self.log_queue_capacity <= 0:
            raise ValueError("log_queue_capacity must be a positive integer")
        if type(self.legacy_instrumentation) is not bool:
            raise ValueError("Expected a boolean legacy_instrumentation")
        if (self.thresholds is None) != (self.mitigation is None):
            raise ValueError("Configure thresholds and mitigation together")
        if self.thresholds is not None:
            if self.legacy_instrumentation:
                raise ValueError("Legacy instrumentation and Phase 3 config are exclusive")
            if self.mitigation.observation_s < self.thresholds.trigger_windows * self.telemetry.poll_interval_s:
                raise ValueError("Observation must allow the trigger window count")
        if self.defense_enabled and self.thresholds is None:
            raise ValueError("Defense requires explicit thresholds and mitigation configuration")
        for limit in (self.mac_capacity_per_switch, self.raw_reply_rows_per_part, self.log_queue_bytes):
            if type(limit) is not int or limit <= 0:
                raise ValueError("Controller bounds must be positive integers")
        if self.raw_reply_rows_per_part > 4096:
            raise ValueError("Raw reply evidence is capped at 4096 rows per fragment")
        seen = set()
        for cap in self.table_capacities:
            if (type(cap.dpid) is not int or cap.dpid not in (1, 2) or cap.dpid in seen
                    or type(cap.max_entries) is not int or cap.max_entries <= 0
                    or not isinstance(cap.evidence, str) or not cap.evidence.strip()):
                raise ValueError("Capacity requires a unique switch, positive limit and evidence")
            seen.add(cap.dpid)


def load_controller_config(path: str) -> ControllerConfig:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    raw["eligible_ports"] = tuple(tuple(port) for port in raw["eligible_ports"])
    raw["telemetry"] = TelemetryConfig(**raw["telemetry"])
    raw["table_capacities"] = tuple(TableCapacity(**row) for row in raw.get("table_capacities", ()))
    for field, cls in (("thresholds", ThresholdConfig), ("mitigation", MitigationConfig)):
        if field in raw:
            raw[field] = cls(**raw[field])
    return ControllerConfig(**raw)


def _counter(value, bits=64):
    return value if type(value) is int and 0 <= value < (1 << bits) - 1 else None


def _duration(row):
    seconds = _counter(row.duration_sec, 32)
    nanos = _counter(row.duration_nsec, 32)
    if seconds is None or nanos is None or nanos >= NS:
        return None
    return seconds * NS + nanos


def _port(row):
    return PortCounters(row.port_no, _counter(row.rx_packets), _counter(row.rx_bytes),
                        _counter(row.tx_packets), _counter(row.tx_bytes), _duration(row))


def _flow(row):
    return FlowCounters(row.table_id, row.cookie, row.priority, row.match.get("in_port"),
                        row.match.get("eth_src"), row.match.get("eth_dst"),
                        _counter(row.packet_count), _counter(row.byte_count), _duration(row))


class UnifiedSecuritySwitch13(simple_switch_13.SimpleSwitch13):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.config = load_controller_config(os.environ["SDN_CONTROLLER_CONFIG"])
        self.collector = TelemetryCollector(self.config.telemetry, self.config.eligible_ports)
        self.datapaths = {}
        self.epochs = {}
        self.requests = {}
        self.next_cookie = 0
        self.event_seq = 0
        self.omitted_reply_rows = 0
        self.detector = (UnifiedDefense(self.config.thresholds, self.config.telemetry, self.config.eligible_ports)
                         if self.config.thresholds is not None else None)
        self.mitigator = Mitigation(self) if self.config.defense_enabled else None
        self.current_decisions = {}
        self.previous_sigterm = None
        self.shutdown_requested = False
        self.shutdown_watcher = None
        self.event_totals = dict.fromkeys((
            "connections", "disconnections", "packet_ins", "malformed_packet_ins",
            "requests", "replies", "ignored_replies", "openflow_errors",
            "mac_evictions", "suppressed_packet_ins", "unscoped_packet_ins",
        ), 0)
        self.capacities = {cap.dpid: cap for cap in self.config.table_capacities}
        self.run_id = os.environ["SDN_RUN_ID"]
        self.clock_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.evidence = EvidenceWriter(Path(os.environ["SDN_OUTPUT_DIR"]),
                                       self.config.log_queue_capacity, self.config.log_queue_bytes)
        self.logger.setLevel(logging.WARNING)
        self.poller = None

    def start(self):
        service = super().start()
        self.evidence.start()
        # A Python signal handler can run in any greenlet on the main thread.
        # Deliver the interrupt only to the manager, which owns app shutdown.
        self.previous_sigterm = signal.signal(signal.SIGTERM, self._request_shutdown)
        self.shutdown_watcher = hub.spawn(self._watch_shutdown, hub.getcurrent())
        self.poller = hub.spawn(self._poll)
        return service

    def _request_shutdown(self, _signum, _frame):
        self.shutdown_requested = True

    def _watch_shutdown(self, manager):
        while not self.shutdown_requested:
            hub.sleep(0.05)
        # The watcher is suspended in throw() while the manager closes the app.
        self.shutdown_watcher = None
        manager.throw(KeyboardInterrupt)

    def close(self):
        if self.shutdown_watcher is not None:
            hub.kill(self.shutdown_watcher)
        if self.poller is not None:
            hub.kill(self.poller)
        try:
            self.evidence.close(self.event_seq, self.omitted_reply_rows)
        finally:
            if self.previous_sigterm is not None:
                signal.signal(signal.SIGTERM, self.previous_sigterm)
            super().close()

    def _emit(self, kind, stamp, data):
        record = dict(schema_version=self.config.schema_version, run_id=self.run_id,
                      clock_id=self.clock_id, emitter="controller", event_seq=self.event_seq,
                      event_ns=stamp, kind=kind, data=data)
        self.event_seq += 1
        self.evidence.emit(record)

    def _allocate_cookie(self, prefix):
        self.next_cookie += 1
        if self.next_cookie >= 1 << 48:
            raise OverflowError("Controller cookie space exhausted")
        return prefix | self.next_cookie

    def add_flow(self, datapath: Datapath, priority: int, match: ofproto_v1_3_parser.OFPMatch,
                 actions: Sequence[Any], buffer_id: Optional[int] = None) -> None:
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        if priority:
            priority, cookie = 10, self._allocate_cookie(LEARNED_COOKIE)
            idle, hard = self.config.learning_idle_timeout_s, self.config.learning_hard_timeout_s
        else:
            cookie, idle, hard = MISS_COOKIE, 0, 0
        instruction = parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath, table_id=TABLE_ID, cookie=cookie, priority=priority,
            idle_timeout=idle, hard_timeout=hard, match=match, instructions=[instruction],
            buffer_id=buffer_id if buffer_id is not None else ofp.OFP_NO_BUFFER,
        ))

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev: ofp_event.EventOFPStateChange) -> None:
        dp = ev.datapath
        dpid = dp.id
        if dpid not in (1, 2):
            return
        if ev.state == MAIN_DISPATCHER:
            if self.datapaths.get(dpid) is dp:
                return
            self.datapaths[dpid] = dp
            self.epochs[dpid] = self.epochs.get(dpid, 0) + 1
            kind, counter = "connected", "connections"
        elif self.datapaths.get(dpid) is dp:
            del self.datapaths[dpid]
            kind, counter = "disconnected", "disconnections"
        else:
            return
        self.event_totals[counter] += 1
        self.mac_to_port.pop(dpid, None)
        for port in self.config.eligible_ports:
            if port[0] == dpid and self.detector is not None:
                self.detector.reset_port(*port)
        if self.mitigator is not None:
            self.mitigator.connection_changed(dpid, monotonic_ns())
        self.collector.reset_datapath(dpid, self.epochs[dpid])
        self.requests = {key: token for key, token in self.requests.items() if key[0] != dpid}
        self._emit("datapath_state", monotonic_ns(),
                   dict(state=kind, dpid=dpid, connection_epoch=self.epochs[dpid]))

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev: ofp_event.EventOFPPacketIn) -> None:
        msg = ev.msg
        dpid = msg.datapath.id
        if self.datapaths.get(dpid) is not msg.datapath:
            return
        stamp = monotonic_ns()
        port = msg.match.get("in_port")
        source = ":".join(f"{octet:02x}" for octet in msg.data[6:12]) if len(msg.data) >= 14 else None
        self.event_totals["packet_ins"] += 1
        if (dpid, port) not in HOST_PORTS:
            self.event_totals["unscoped_packet_ins"] += 1
        if port is not None:
            self.collector.record_packet_in(dpid, port, stamp, source)
        if port is None or source is None:
            self.event_totals["malformed_packet_ins"] += 1
            return
        if self.mitigator is not None and self.mitigator.blocks_forwarding((dpid, port)):
            self.event_totals["suppressed_packet_ins"] += 1
            return
        learned = self.mac_to_port.setdefault(dpid, OrderedDict())
        try:
            super()._packet_in_handler(ev)
        except (IndexError, ValueError, struct.error):
            self.event_totals["malformed_packet_ins"] += 1
        if source in learned:
            learned.move_to_end(source)
        if len(learned) > self.config.mac_capacity_per_switch:
            learned.popitem(last=False)
            self.event_totals["mac_evictions"] += 1

    def _request_stats(self, datapath: Datapath, cycle_id: int, now_ns: int) -> None:
        parser = datapath.ofproto_parser
        messages = (
            ("port", parser.OFPPortStatsRequest(datapath, 0, datapath.ofproto.OFPP_ANY)),
            ("flow", parser.OFPFlowStatsRequest(datapath, table_id=TABLE_ID)),
            ("table", parser.OFPTableStatsRequest(datapath)),
        )
        for kind, msg in messages:
            if self.datapaths.get(datapath.id) is not datapath:
                return
            xid = datapath.set_xid(msg)
            token = RequestToken(self.epochs[datapath.id], datapath.id, xid,
                                 kind, cycle_id, max(now_ns, monotonic_ns()))
            self.collector.register_request(token)
            self.requests[(datapath.id, xid, kind)] = token
            self.event_totals["requests"] += 1
            self._emit("request", token.sent_ns, asdict(token))
            datapath.send_msg(msg)

    def _reply(self, msg, kind, normalize, record):
        stamp = monotonic_ns()
        key = (msg.datapath.id, msg.xid, kind)
        token = self.requests.get(key)
        if token is None or self.datapaths.get(msg.datapath.id) is not msg.datapath:
            self.event_totals["ignored_replies"] += 1
            return
        more = bool(msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE)
        limit = self.config.raw_reply_rows_per_part
        rows = [normalize(row) for row in msg.body]
        record(token, stamp, rows, more)
        self.event_totals["replies"] += 1
        omitted = max(0, len(rows) - limit)
        self.omitted_reply_rows += omitted
        self._emit(kind + "_reply", stamp, dict(token=asdict(token), received_ns=stamp, more=more,
                                               row_count=len(rows), omitted_rows=omitted,
                                               rows=[asdict(row) for row in rows[:limit]]))
        if not more:
            self.requests.pop(key, None)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev: ofp_event.EventOFPPortStatsReply) -> None:
        self._reply(ev.msg, "port", _port, self.collector.record_port_stats)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev: ofp_event.EventOFPFlowStatsReply) -> None:
        if self.mitigator is not None:
            now = monotonic_ns()
            if self.mitigator.recovery_reply(ev.msg, now) or self.mitigator.verification(ev.msg, now):
                return
        self._reply(ev.msg, "flow", _flow, self.collector.record_flow_stats)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply_handler(self, ev: ofp_event.EventOFPBarrierReply) -> None:
        if self.mitigator is not None:
            self.mitigator.barrier(ev.msg, monotonic_ns())

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_removed_handler(self, ev: ofp_event.EventOFPFlowRemoved) -> None:
        if self.mitigator is not None:
            self.mitigator.flow_removed(ev.msg, monotonic_ns())

    @set_ev_cls(ofp_event.EventOFPTableStatsReply, MAIN_DISPATCHER)
    def _table_stats_reply_handler(self, ev: ofp_event.EventOFPTableStatsReply) -> None:
        self._reply(ev.msg, "table", lambda row: TableCounters(row.table_id, _counter(row.active_count, 32)),
                    self.collector.record_table_stats)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def _error_handler(self, ev: ofp_event.EventOFPErrorMsg) -> None:
        msg = ev.msg
        if self.mitigator is not None:
            self.mitigator.error(msg, monotonic_ns())
        self.event_totals["openflow_errors"] += 1
        self._emit("openflow_error", monotonic_ns(), dict(dpid=msg.datapath.id, xid=msg.xid,
                                                         type=msg.type, code=msg.code))

    def _apply_mitigation(self, decision: Decision, now_ns: int) -> Optional[str]:
        key = (decision.dpid, decision.port_no)
        datapath = self.datapaths.get(decision.dpid)
        if (not self.config.defense_enabled or self.mitigator is None or datapath is None
                or key not in self.config.eligible_ports or not decision.should_contain
                or decision.connection_epoch != self.epochs.get(decision.dpid)
                or self.current_decisions.get(key) is not decision or now_ns < decision.decision_ns):
            return None
        return self.mitigator.apply(key, datapath, decision, now_ns)

    def _process_batch(self, batch: TelemetryBatch, now_ns: int) -> None:
        for row in batch.ports:
            self._emit("features", now_ns, asdict(row))
        for row in batch.tables:
            data = asdict(row)
            capacity = self.capacities.get(row.dpid)
            count = row.table_active_count
            data.update(table_capacity_entries=capacity.max_entries if capacity else None,
                        table_capacity_evidence=capacity.evidence if capacity else None,
                        table_occupancy_pct=(100 * count / capacity.max_entries
                                             if capacity and count is not None
                                             and count <= capacity.max_entries else None))
            self._emit("table_sample", now_ns, data)
        if self.detector is not None:
            unified = self.detector.evaluate(batch, now_ns)
            self._emit("decision", now_ns, asdict(unified))
            self.current_decisions = {(row.dpid, row.port_no): row for row in unified.ports}
            if self.mitigator is not None:
                self.mitigator.tick(now_ns)
                for row in batch.ports:
                    self.mitigator.observe(row, self.current_decisions[(row.dpid, row.port_no)])
                for key in unified.containment_ports:
                    self._apply_mitigation(self.current_decisions[key], monotonic_ns())
        if self.config.legacy_instrumentation:
            self._emit("defense_instrumentation", now_ns,
                       dict(cycle_id=batch.cycle_id, valid_dp_ports=sum(row.dp_valid for row in batch.ports),
                            valid_cp_ports=sum(row.cp_valid for row in batch.ports)))
        self._emit("heartbeat", now_ns, dict(event_ns=now_ns, last_cycle_id=batch.cycle_id,
                                            connected_dpids=sorted(self.datapaths),
                                            log_loss_count=self.evidence.loss,
                                            evidence_writer_failed=self.evidence.failed,
                                            omitted_reply_rows=self.omitted_reply_rows,
                                            event_totals=dict(self.event_totals)))

    def _poll(self):
        cycle = 0
        while True:
            deadline = monotonic() + self.config.telemetry.poll_interval_s
            start = monotonic_ns()
            self.collector.begin_cycle(cycle, start)
            # Leave enough time for the reply while reducing DP/CP window skew.
            poll = self.config.telemetry.poll_interval_s
            lead = self.config.telemetry.reply_timeout_s
            hub.sleep(min(poll / 2, poll - lead))
            for dp in tuple(self.datapaths.values()):
                if self.datapaths.get(dp.id) is not dp:
                    continue
                if self.mitigator is not None:
                    self.mitigator.poll_recovery(dp, monotonic_ns())
                self._request_stats(dp, cycle, start)
            hub.sleep(max(0.0, deadline - monotonic()))
            end = monotonic_ns()
            self.requests.clear()
            self._process_batch(self.collector.finish_cycle(cycle, end), end)
            cycle += 1
