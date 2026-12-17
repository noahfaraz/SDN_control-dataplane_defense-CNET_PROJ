"""Ryu adapter for one finite ingress rule per eligible port."""

from dataclasses import asdict, dataclass, field
from typing import Optional

from controller.telemetry import COOKIE_MASK, MITIGATION_COOKIE, NS, TABLE_ID


@dataclass(frozen=True)
class MitigationEvent:
    action_id: str
    cycle_id: int
    dpid: int
    connection_epoch: int
    port_no: int
    event_ns: int
    cookie: int
    flowmod_xid: Optional[int]
    barrier_xid: Optional[int]
    status: str
    detail: str


@dataclass
class _Action:
    decision: object
    cookie: int
    sent_ns: int
    flowmod_xid: int
    barrier_xid: int
    state: str = "pending"
    verify_xid: Optional[int] = None
    verify_match: bool = False
    verify_rows: int = 0
    verified_ns: Optional[int] = None


@dataclass
class _Observation:
    since: int
    dp_highs: int = 0
    cp_highs: int = 0
    cycle_id: int = -1


# The fixed topology has two host ports on a switch. Extra rows are ambiguous.
RECOVERY_ATTEMPTS = 4
RECOVERY_ROW_CAP = 2


@dataclass
class _Recovery:
    epoch: int
    next_ns: int
    attempts: int = 0
    xid: Optional[int] = None
    phase: str = ""
    deadline_ns: int = 0
    rows: list = field(default_factory=list)
    exhausted: bool = False


class Mitigation:
    def __init__(self, app):
        self.app = app
        self.config = app.config.mitigation
        self.actions = {}
        self.observations = {}
        self.unreconciled = set()
        self.action_holds = set()
        self.inventory_holds = {}
        self.recoveries = {}
        self.survivors = {}

    def _event(self, key, action, now, status, detail=""):
        decision = action.decision
        event = MitigationEvent(f"{action.cookie:016x}", decision.cycle_id, key[0],
                                decision.connection_epoch, key[1], now, action.cookie,
                                action.flowmod_xid, action.barrier_xid, status, detail)
        self.app._emit("mitigation", now, asdict(event))

    def connection_changed(self, dpid, now):
        self.unreconciled.add(dpid)
        self.inventory_holds[dpid] = set(self._ports(dpid))
        self.survivors.pop(dpid, None)
        self.recoveries.pop(dpid, None)
        if dpid in self.app.datapaths:
            self.recoveries[dpid] = _Recovery(self.app.epochs[dpid], now)
        for key, action in list(self.actions.items()):
            if key[0] == dpid:
                if action.state != "unknown":
                    self._event(key, action, now, "disconnected")
                action.state = "unknown"
        for key in list(self.observations):
            if key[0] == dpid:
                del self.observations[key]

    def _ports(self, dpid):
        return tuple(key for key in self.app.config.eligible_ports if key[0] == dpid)

    def blocks_forwarding(self, key):
        return key in self.action_holds or key in self.inventory_holds.get(key[0], ())

    def _overdue(self, key, action, now):
        if action.state == "pending" and now - action.sent_ns >= self.config.verify_timeout_s * NS:
            action.state = "unknown"
            self._event(key, action, now, "timeout")
        return action.state != "pending"

    def _removed(self, key, action, now, status, detail=""):
        self._event(key, action, now, status, detail)
        del self.actions[key]
        self.action_holds.discard(key)
        self._observe(key, now)

    def _observe(self, key, now):
        self.app.detector.reset_port(*key)
        self.observations[key] = _Observation(now)

    def tick(self, now):
        for key, action in self.actions.items():
            self._overdue(key, action, now)
            if action.state == "active" and now - action.verified_ns >= self.config.hard_timeout_s * NS:
                # The deadline is a trigger for reconciliation, never absence.
                action.state = "unknown"
                self._event(key, action, now, "timeout", "Removal not yet confirmed")

    def observe(self, window, decision):
        key = (window.dpid, window.port_no)
        obs = self.observations.get(key)
        if obs is None:
            return
        if window.cycle_id != obs.cycle_id + 1:
            obs.dp_highs = obs.cp_highs = 0
        obs.cycle_id = window.cycle_id
        n = self.app.config.thresholds.trigger_windows
        obs.dp_highs = (min(n, obs.dp_highs + 1)
                        if decision.dp_high and window.dp_start_ns >= obs.since else 0)
        obs.cp_highs = (min(n, obs.cp_highs + 1)
                        if decision.cp_high and window.window_start_ns >= obs.since else 0)

    def apply(self, key, dp, decision, now):
        if key in self.actions or key[0] in self.unreconciled or self.blocks_forwarding(key):
            return None
        obs = self.observations.get(key)
        if obs is not None:
            n = self.app.config.thresholds.trigger_windows
            ready = (decision.dp_alarm and obs.dp_highs >= n) or (decision.cp_alarm and obs.cp_highs >= n)
            if not ready or now - obs.since < self.config.observation_s * NS:
                return None
        parser, ofp = dp.ofproto_parser, dp.ofproto
        cookie = self.app._allocate_cookie(MITIGATION_COOKIE)
        mod = parser.OFPFlowMod(
            dp, cookie=cookie, table_id=TABLE_ID, command=ofp.OFPFC_ADD, priority=100,
            match=parser.OFPMatch(in_port=key[1]), instructions=[], idle_timeout=0,
            hard_timeout=self.config.hard_timeout_s, flags=ofp.OFPFF_SEND_FLOW_REM,
            buffer_id=ofp.OFP_NO_BUFFER,
        )
        barrier = parser.OFPBarrierRequest(dp)
        action = _Action(decision, cookie, now, dp.set_xid(mod), dp.set_xid(barrier))
        self.actions[key] = action
        self.action_holds.add(key)
        if dp.send_msg(mod) is False:
            action.state = "error"
            self._event(key, action, now, "error", "FlowMod dispatch failed")
            return None
        self._event(key, action, now, "sent")
        self.observations.pop(key, None)
        if dp.send_msg(barrier) is False and self.actions.get(key) is action and action.state == "pending":
            action.state = "error"
            self._event(key, action, now, "error", "Barrier dispatch failed")
        return f"{cookie:016x}"

    def _matches(self, dp, xid, field):
        for key, action in tuple(self.actions.items()):
            if (key[0] == dp.id and self.app.datapaths.get(dp.id) is dp and
                    action.decision.connection_epoch == self.app.epochs.get(dp.id) and
                    xid == getattr(action, field)):
                yield key, action

    def barrier(self, msg, now):
        dp = msg.datapath
        recovery = self._matching_recovery(msg)
        if recovery is not None:
            if recovery.phase == "barrier" and self._before_deadline(dp.id, recovery, now):
                request = dp.ofproto_parser.OFPFlowStatsRequest(
                    dp, table_id=TABLE_ID, cookie=MITIGATION_COOKIE, cookie_mask=COOKIE_MASK)
                self._send_recovery(dp, recovery, request, "inventory", now)
            return
        for key, action in self._matches(dp, msg.xid, "barrier_xid"):
            if self._overdue(key, action, now) or action.verify_xid is not None:
                continue
            self._event(key, action, now, "barrier_ack")
            request = dp.ofproto_parser.OFPFlowStatsRequest(
                dp, table_id=TABLE_ID, cookie=action.cookie, cookie_mask=(1 << 64) - 1)
            action.verify_xid = dp.set_xid(request)
            self.app._emit("mitigation_check_request", now, dict(
                dpid=key[0], port_no=key[1], connection_epoch=action.decision.connection_epoch,
                cookie=action.cookie, xid=action.verify_xid))
            if dp.send_msg(request) is False and action.state == "pending":
                action.state = "error"
                self._event(key, action, now, "error", "Verification dispatch failed")

    def verification(self, msg, now):
        for key, action in self._matches(msg.datapath, msg.xid, "verify_xid"):
            self.app._emit("mitigation_check_reply", now, dict(
                dpid=key[0], port_no=key[1], connection_epoch=action.decision.connection_epoch,
                cookie=action.cookie, xid=msg.xid, row_count=len(msg.body),
                more=bool(msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE)))
            if not self._overdue(key, action, now):
                action.verify_rows += len(msg.body)
                if action.verify_rows == 1 and msg.body:
                    row = msg.body[0]
                    action.verify_match = (
                        row.cookie == action.cookie and row.table_id == TABLE_ID and row.priority == 100
                        and dict(row.match.items()) == {"in_port": key[1]} and not row.instructions
                        and row.idle_timeout == 0 and row.hard_timeout == self.config.hard_timeout_s)
                if action.verify_rows > 1:
                    action.state = "error"
                    self._event(key, action, now, "error", "Multiple rows for exact cookie")
                elif not msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
                    if action.verify_match:
                        action.state = "active"
                        action.verified_ns = now
                        self._event(key, action, now, "verified")
                    else:
                        action.state = "error"
                        self._event(key, action, now, "error", "Exact installation unverified")
            return True
        return False

    def error(self, msg, now):
        recovery = self._matching_recovery(msg)
        if recovery is not None:
            self._failed_recovery(msg.datapath.id, recovery, now, f"OpenFlow error: {msg.type}/{msg.code}")
            return
        for field in ("flowmod_xid", "barrier_xid", "verify_xid"):
            for key, action in self._matches(msg.datapath, msg.xid, field):
                if action.state in ("pending", "active"):
                    action.state = "error"
                    self._event(key, action, now, "error", f"{field}: {msg.type}/{msg.code}")

    def flow_removed(self, msg, now):
        dpid = msg.datapath.id
        key = (dpid, msg.match.get("in_port"))
        if (self.app.datapaths.get(dpid) is not msg.datapath or key not in self.app.config.eligible_ports
                or msg.table_id != TABLE_ID or msg.priority != 100
                or dict(msg.match.items()) != {"in_port": key[1]}):
            return
        action = self.actions.get(key)
        if (dpid not in self.unreconciled and action is not None and action.cookie == msg.cookie
                and action.decision.connection_epoch == self.app.epochs[dpid]
                and action.verified_ns is not None and action.state != "error"):
            self._removed(key, action, now, "removed", f"reason={msg.reason}")
        elif (key[1], msg.cookie) in self.survivors.get(dpid, ()):
            # Reconnect notification is a hint. Release only on a new inventory.
            self.survivors[dpid].discard((key[1], msg.cookie))
            recovery = self.recoveries[dpid]
            self._recovery_event(dpid, recovery, now, "removal_observed",
                                 port_no=key[1], cookie=msg.cookie, reason=msg.reason)

    def _recovery_event(self, dpid, recovery, now, status, **detail):
        self.app._emit("mitigation_recovery", now, dict(
            dpid=dpid, connection_epoch=recovery.epoch, attempt=recovery.attempts,
            xid=recovery.xid, status=status, **detail))

    def _failed_recovery(self, dpid, recovery, now, reason):
        self._recovery_event(dpid, recovery, now, "check_failed", reason=reason)
        recovery.xid = None
        recovery.rows.clear()
        if recovery.attempts >= RECOVERY_ATTEMPTS:
            recovery.exhausted = True
            self._recovery_event(dpid, recovery, now, "unresolved", reason=reason)

    def _before_deadline(self, dpid, recovery, now):
        if now >= recovery.deadline_ns:
            self._failed_recovery(dpid, recovery, now, f"{recovery.phase} deadline")
            return False
        return True

    def _matching_recovery(self, msg):
        dp = msg.datapath
        recovery = self.recoveries.get(dp.id)
        if (recovery is not None and self.app.datapaths.get(dp.id) is dp
                and recovery.epoch == self.app.epochs[dp.id] and msg.xid == recovery.xid):
            return recovery
        return None

    def _send_recovery(self, dp, recovery, msg, phase, now):
        recovery.xid = dp.set_xid(msg)
        recovery.phase = phase
        recovery.deadline_ns = now + int(self.config.verify_timeout_s * NS)
        self._recovery_event(dp.id, recovery, now, phase + "_sent")
        if dp.send_msg(msg) is False and self.recoveries.get(dp.id) is recovery:
            self._failed_recovery(dp.id, recovery, now, f"{phase} dispatch failed")

    def poll_recovery(self, dp, now):
        dpid = dp.id
        recovery = self.recoveries.get(dpid)
        if recovery is None and any(key[0] == dpid and action.state in ("error", "unknown")
                                    for key, action in self.actions.items()):
            recovery = self.recoveries[dpid] = _Recovery(self.app.epochs[dpid], now)
            self.unreconciled.add(dpid)
        if recovery is None or recovery.exhausted:
            return
        if recovery.xid is not None and self._before_deadline(dpid, recovery, now):
            return
        if recovery.exhausted or now < recovery.next_ns:
            return
        recovery.attempts += 1
        poll = self.app.config.telemetry.poll_interval_s
        # Keep the last retry beyond the configured rule lifetime, plus one poll.
        spacing = max(poll, self.config.verify_timeout_s, self.config.hard_timeout_s / 3 + poll)
        recovery.next_ns = now + int(spacing * NS)
        self._send_recovery(dp, recovery, dp.ofproto_parser.OFPBarrierRequest(dp), "barrier", now)

    def recovery_reply(self, msg, now):
        recovery = self._matching_recovery(msg)
        if recovery is None or recovery.phase != "inventory":
            return False
        dpid = msg.datapath.id
        if not self._before_deadline(dpid, recovery, now):
            return True
        if len(recovery.rows) + len(msg.body) > RECOVERY_ROW_CAP:
            self.inventory_holds[dpid] = set(self._ports(dpid))
            self._failed_recovery(dpid, recovery, now, "mitigation inventory exceeded row cap")
            return True
        recovery.rows.extend(msg.body)
        if not msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
            self._finish_inventory(dpid, recovery, now)
        return True

    def _finish_inventory(self, dpid, recovery, now):
        ports = set(self._ports(dpid))
        present = set()
        ambiguous = False
        for row in recovery.rows:
            key = (dpid, row.match.get("in_port"))
            if (row.table_id != TABLE_ID or row.cookie & COOKIE_MASK != MITIGATION_COOKIE
                    or key not in ports or dict(row.match.items()) != {"in_port": key[1]}
                    or row.priority != 100 or row.instructions or row.idle_timeout != 0
                    or not 0 < row.hard_timeout <= 60 or any(port == key[1] or cookie == row.cookie
                                                           for port, cookie in present)):
                ambiguous = True
                break
            present.add((key[1], row.cookie))
        if ambiguous:
            self.inventory_holds[dpid] = ports
            self.survivors.pop(dpid, None)
            self._failed_recovery(dpid, recovery, now, "ambiguous mitigation inventory")
            return
        if present:
            self.inventory_holds[dpid] = {(dpid, port) for port, _ in present}
            self.survivors[dpid] = present
            self._recovery_event(dpid, recovery, now, "surviving_rules", rules=sorted(present))
            self._failed_recovery(dpid, recovery, now, "mitigation rules remain")
            return
        self._recovery_event(dpid, recovery, now, "confirmed_empty")
        self.unreconciled.discard(dpid)
        self.inventory_holds.pop(dpid, None)
        self.survivors.pop(dpid, None)
        del self.recoveries[dpid]
        for key in ports:
            if key in self.actions:
                self._removed(key, self.actions[key], now, "absent", f"snapshot_epoch={recovery.epoch}")
            elif recovery.epoch > 1:
                self._observe(key, now)
