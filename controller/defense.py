"""Pure batch-level threshold detector. All timestamps are monotonic ns."""

from dataclasses import dataclass
from typing import Optional, Tuple

from controller.telemetry import NS, PortKey, QualityFlags, TelemetryBatch, TelemetryConfig

HOST_PORTS = frozenset({(1, 1), (1, 2), (2, 1), (2, 2)})


def _rate(value):
    return type(value) in (int, float) and 0 <= value < float('inf')


def _uint(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class ThresholdConfig:
    dp_high_pps: float
    dp_low_pps: float
    dp_high_bps: float
    dp_low_bps: float
    cp_high_pps: float
    cp_low_pps: float
    trigger_windows: int = 2
    clear_windows: int = 3
    joint_min_overlap_s: float = 0.5

    def __post_init__(self):
        for low, high in ((self.dp_low_pps, self.dp_high_pps),
                          (self.dp_low_bps, self.dp_high_bps),
                          (self.cp_low_pps, self.cp_high_pps)):
            if not (_rate(low) and _rate(high) and low < high):
                raise ValueError("Expected finite thresholds with 0 <= low < high")
        if any(not _uint(n) or n == 0 for n in (self.trigger_windows, self.clear_windows)):
            raise ValueError("Window counts must be positive integers")
        if not _rate(self.joint_min_overlap_s) or self.joint_min_overlap_s == 0:
            raise ValueError("Expected positive joint overlap")


@dataclass(frozen=True)
class Decision:
    cycle_id: int
    connection_epoch: int
    dpid: int
    port_no: int
    decision_ns: int
    dp_high: Optional[bool]
    cp_high: Optional[bool]
    dp_alarm: Optional[bool]
    cp_alarm: Optional[bool]
    prediction: str
    should_contain: bool
    quality_flags: QualityFlags


@dataclass(frozen=True, order=True)
class JointEvidence:
    dp_port: PortKey
    cp_port: PortKey
    overlap_start_ns: int
    overlap_end_ns: int


@dataclass(frozen=True)
class UnifiedDecision:
    cycle_id: int
    decision_ns: int
    ports: Tuple[Decision, ...]
    dp_alarm: Optional[bool]
    cp_alarm: Optional[bool]
    joint_alarm: Optional[bool]
    prediction: str
    joint_evidence: Tuple[JointEvidence, ...]
    containment_ports: Tuple[PortKey, ...]
    quality_flags: QualityFlags


@dataclass
class _Latch:
    alarm: bool = False
    highs: int = 0
    lows: int = 0

    def update(self, high, low, config):
        self.highs = min(config.trigger_windows, self.highs + 1) if high else 0
        self.lows = min(config.clear_windows, self.lows + 1) if low else 0
        if self.highs == config.trigger_windows:
            self.alarm = True
        elif self.lows == config.clear_windows:
            self.alarm = False
        return self.alarm if high is not None else None


def _prediction(dp, cp):
    if dp and cp:
        return "both"
    if dp:
        return "data"
    if cp:
        return "control"
    return "none" if dp is False and cp is False else "unavailable"


def _aggregate(alarms):
    return True if any(alarms) else None if None in alarms else False


class UnifiedDefense:
    def __init__(self, config: ThresholdConfig, telemetry_config: TelemetryConfig,
                 eligible_ports: Tuple[PortKey, ...]) -> None:
        if len(eligible_ports) != 4 or set(eligible_ports) != HOST_PORTS:
            raise ValueError("Expected the four configured host ports")
        if config.joint_min_overlap_s > telemetry_config.poll_interval_s:
            raise ValueError("Joint overlap exceeds the polling interval")
        self.config = config
        self._epochs = {}
        self._state = {}
        self._last_cycle = -1
        self._last_end = 0
        self._last_decision = 0

    def reset_port(self, dpid: int, port_no: int) -> None:
        self._state.pop((dpid, port_no), None)

    def _validated(self, batch, now_ns):
        identity = (batch.cycle_id, batch.window_start_ns, batch.window_end_ns)
        if (not all(_uint(v) for v in (*identity, now_ns)) or
                batch.cycle_id <= self._last_cycle or batch.window_start_ns < self._last_end or
                not batch.window_start_ns < batch.window_end_ns <= now_ns or
                now_ns < self._last_decision):
            raise ValueError("Invalid, duplicate or out-of-order telemetry batch")
        windows = {}
        switch_epochs = {}
        for window in batch.ports:
            key = (window.dpid, window.port_no)
            epoch = window.connection_epoch
            row_id = (window.cycle_id, window.window_start_ns, window.window_end_ns)
            if (key not in HOST_PORTS or key in windows or not all(_uint(v) for v in (*key, *row_id, epoch)) or
                    row_id != identity or epoch < self._epochs.get(key, 0) or
                    epoch != switch_epochs.setdefault(window.dpid, epoch)):
                raise ValueError("Invalid or duplicate port window")
            if (any(type(v) is not bool for v in (window.dp_valid, window.cp_valid, window.alignment_valid)) or
                    (window.alignment_valid and not (window.dp_valid and window.cp_valid))):
                raise ValueError("Invalid plane quality flags")
            if window.dp_valid and (
                    not all(_rate(v) for v in (window.dp_rx_pps, window.dp_rx_bps)) or
                    not all(_uint(v) for v in (window.dp_start_ns, window.dp_end_ns)) or
                    not window.dp_start_ns < window.dp_end_ns <= batch.window_end_ns):
                raise ValueError("Invalid data-plane measurement")
            if window.cp_valid and not _rate(window.cp_packet_in_pps):
                raise ValueError("Invalid control-plane measurement")
            windows[key] = window
        if windows.keys() != HOST_PORTS:
            raise ValueError("Missing configured port window")
        for table in batch.tables:
            if (table.dpid not in switch_epochs or table.connection_epoch != switch_epochs.pop(table.dpid) or
                    table.cycle_id != batch.cycle_id):
                raise ValueError("Invalid or duplicate diagnostic table identity")
        return windows

    def evaluate(self, batch: TelemetryBatch, now_ns: int) -> UnifiedDecision:
        windows = self._validated(batch, now_ns)
        config = self.config
        decisions = {}
        skipped = batch.cycle_id != self._last_cycle + 1
        for key, row in sorted(windows.items()):
            if self._epochs.get(key) != row.connection_epoch:
                self.reset_port(*key)
                self._epochs[key] = row.connection_epoch
            dp, cp = self._state.setdefault(key, (_Latch(), _Latch()))
            if skipped:
                dp.highs = dp.lows = cp.highs = cp.lows = 0
            dp_high = cp_high = None
            dp_low = cp_low = False
            if row.dp_valid:
                dp_high = row.dp_rx_pps >= config.dp_high_pps or row.dp_rx_bps >= config.dp_high_bps
                dp_low = row.dp_rx_pps <= config.dp_low_pps and row.dp_rx_bps <= config.dp_low_bps
            if row.cp_valid:
                cp_high = row.cp_packet_in_pps >= config.cp_high_pps
                cp_low = row.cp_packet_in_pps <= config.cp_low_pps
            dp_alarm = dp.update(dp_high, dp_low, config)
            cp_alarm = cp.update(cp_high, cp_low, config)
            decisions[key] = Decision(batch.cycle_id, row.connection_epoch, *key, now_ns,
                                      dp_high, cp_high, dp_alarm, cp_alarm,
                                      _prediction(dp_alarm, cp_alarm), bool(dp_alarm or cp_alarm),
                                      row.quality_flags)
        flags = {flag for row in decisions.values() for flag in row.quality_flags}
        joint = []
        misaligned = False
        for dp_key, dp in decisions.items():
            if not (dp.dp_high and dp.dp_alarm):
                continue
            left = windows[dp_key]
            for cp_key, cp in decisions.items():
                if not (cp.cp_high and cp.cp_alarm):
                    continue
                right = windows[cp_key]
                start = max(left.dp_start_ns, right.window_start_ns)
                end = min(left.dp_end_ns, right.window_end_ns)
                if left.alignment_valid and right.alignment_valid and end - start >= config.joint_min_overlap_s * NS:
                    joint.append(JointEvidence(dp_key, cp_key, start, end))
                else:
                    misaligned = True
        dp = _aggregate([row.dp_alarm for row in decisions.values()])
        cp = _aggregate([row.cp_alarm for row in decisions.values()])
        joint_alarm = True if joint else False if dp is False or cp is False else None
        prediction = _prediction(dp, cp)
        if prediction == "both" and not joint:
            prediction = "unavailable"
            flags.add("joint_unconfirmed")
        if misaligned:
            flags.add("joint_misaligned")
        self._last_cycle, self._last_end, self._last_decision = batch.cycle_id, batch.window_end_ns, now_ns
        return UnifiedDecision(batch.cycle_id, now_ns, tuple(decisions.values()), dp, cp, joint_alarm,
                               prediction, tuple(sorted(joint)),
                               tuple(key for key, row in decisions.items() if row.should_contain),
                               tuple(sorted(flags)))
