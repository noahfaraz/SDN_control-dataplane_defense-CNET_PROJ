"""Write deterministic, offline A2/A3 evidence fixtures. No detector or network is run."""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, fields, replace
from hashlib import sha256
import json
from math import isclose, log2
from pathlib import Path
from typing import Optional, Tuple

from controller.defense import HOST_PORTS
from controller.telemetry import (FeatureWindow, MITIGATION_COOKIE, NS, TableSample,
                                  TelemetryConfig)


SCHEMA = "sdn-synthetic-v1"
MS = NS // 1000
CYCLES = 18
DP_PORT = (1, 2)
CP_PORT = (2, 1)
PROBE_PORTS = {"h1": (1, 1), "h2": DP_PORT, "h3": CP_PORT}
HARD_TIMEOUT_S = 5


@dataclass(frozen=True)
class Case:
    name: str
    scenario: str
    data: Optional[Tuple[int, int]] = None
    control: Tuple[int, int] = (3000, 10000)
    pair: Optional[str] = None
    response: Optional[str] = None
    dp_skew_ms: int = 200
    profile: str = "standard"


A2 = Case("a2-off", "A2", pair="a2-matched")
A3 = Case("a3-off", "A3", data=(3000, 10000), control=(3250, 10000), pair="a3-matched")
CASES = (
    A2, replace(A2, name="a2-on", response="verified"),
    A3, replace(A3, name="a3-on", response="verified"),
    Case("a2-thresholds", "A2", control=(3000, 13000), profile="thresholds"),
    Case("a2-gap-reconnect", "A2", control=(4500, 11000), profile="reconnect"),
    replace(A3, name="a3-disjoint", pair=None, data=(3000, 6000), control=(6000, 10000)),
    replace(A3, name="a3-overlap-500ms", pair=None, dp_skew_ms=500, profile="packets_only"),
    replace(A3, name="a3-overlap-499ms", pair=None, dp_skew_ms=501, profile="packets_only"),
    replace(A3, name="a3-bytes-only", pair=None, profile="bytes_only"),
    replace(A3, name="a3-partial-response", pair=None, response="partial", profile="probe_faults"),
    replace(A3, name="a3-offer-underrun", pair=None, response=None, profile="underrun"),
    replace(A3, name="a3-liveness-gap", pair=None, response="verified", profile="liveness_gap"),
)


def timestamp(ms):
    return NS + ms * MS


def workload(plane, interval, pps, frame_bytes):
    return dict(plane=plane, port=list(DP_PORT if plane == "dp" else CP_PORT),
                scheduled_start_ns=timestamp(interval[0]), scheduled_stop_ns=timestamp(interval[1]),
                first_send_ns=timestamp(interval[0]), last_send_ns=timestamp(interval[1])-1,
                configured_pps=pps, frame_bytes=frame_bytes)


def workloads(case):
    result = {"cp": workload("cp", case.control, 24, 100)}
    if case.data:
        pps, size = {"packets_only": (216, 320), "bytes_only": (90, 1480)}.get(case.profile, (216, 1200))
        result["dp"] = workload("dp", case.data, pps, size)
        result["dp"]["payload_bytes"] = min(960, size-64)
    return result


def activity(load, start, end):
    if not load:
        return False
    first, stop = load["first_send_ns"], load["last_send_ns"] + 1
    if end <= first or start >= stop:
        return False
    if first <= start < end <= stop:
        return True
    return None


def count(load, start, end, pps):
    first, stop = load["first_send_ns"], load["last_send_ns"] + 1
    start, end = max(first, start), min(stop, end)
    return ((end-first)*pps//NS - (start-first)*pps//NS) if start < end else 0


def offered(case, load, start, end):
    if case.profile == "underrun":
        cut = timestamp(6000)
        return (count(load, start, min(cut, end), load["configured_pps"])
                + count(load, max(cut, start), end, 1))
    return count(load, start, end, load["configured_pps"])


def forwarded(case, load, rule, start, end):
    total = offered(case, load, start, end)
    if rule:
        total -= offered(case, load, max(start, rule["verified_ns"]), min(end, rule["expiry_ns"]))
    return total


def blocked(rule, now):
    return bool(rule and rule["verified_ns"] <= now < rule["expiry_ns"])


def make_actions(case, loads, emit):
    """Supply scripted lifecycle evidence for metric validation as fixture input."""
    rules = {}
    if case.response is None:
        return rules
    for index, plane in enumerate(sorted(loads), start=1):
        dpid, port = loads[plane]["port"]
        send = timestamp(5020 + 5*index)
        barrier, verify = send+10*MS, send+40*MS
        cookie = MITIGATION_COOKIE + index
        action = dict(action_id=f"{cookie:016x}", cycle_id=4, dpid=dpid, connection_epoch=1,
                      port_no=port, cookie=cookie, flowmod_xid=10*index, barrier_xid=10*index+1)
        rule = dict(cookie=cookie, table_id=0, priority=100, in_port=port,
                    idle_timeout_s=0, hard_timeout_s=HARD_TIMEOUT_S, effect="ingress_drop")
        failed = case.response == "partial" and plane == "cp"
        emit("mitigation", send, dict(action, event_ns=send, status="sent", detail="scripted request"))
        emit("forwarding_hold", send, dict(dpid=dpid, port_no=port, connection_epoch=1,
                                          action_id=action["action_id"], held=True, reason="request_pending"))
        emit("mitigation", barrier, dict(action, event_ns=barrier, status="barrier_ack", detail=""))
        emit("rule_verification", verify, dict(action, xid=10*index+2, complete=True, rules=[] if failed else [rule]))
        if failed:
            emit("mitigation", verify, dict(action, event_ns=verify, status="error",
                                           detail="Exact installation unverified"))
            continue
        emit("mitigation", verify, dict(action, event_ns=verify, status="verified", detail=""))
        expiry = send + HARD_TIMEOUT_S*NS
        delayed = case.name == "a3-on" and plane == "dp"
        if delayed:
            timeout = verify + HARD_TIMEOUT_S*NS
            emit("mitigation", timeout, dict(action, event_ns=timeout, status="timeout",
                                            detail="Removal not yet confirmed"))
        removed = timestamp(11150) if delayed else expiry+20*MS
        emit("mitigation", removed, dict(action, event_ns=removed, status="removed",
                                        detail="Matching scripted hard-timeout notification"))
        emit("forwarding_hold", removed, dict(dpid=dpid, port_no=port, connection_epoch=1,
                                             action_id=action["action_id"], held=False, reason="confirmed_removal"))
        rules[dpid, port] = dict(rule, verified_ns=verify, expiry_ns=expiry)
    return rules


def ingress(case, loads, key, start, end):
    base = 13 if key == CP_PORT else 38
    if case.profile == "bytes_only" and key == DP_PORT:
        base = 8
    packets = end*base//NS - start*base//NS
    octets = 400*packets
    for load in loads.values():
        if tuple(load["port"]) == key:
            added = offered(case, load, start, end)
            packets += added
            octets += added * load["frame_bytes"]
    return packets, octets


def port_snapshot(case, loads, key, cycle, epoch, sample, emit):
    dpid, port = key
    skew = case.dp_skew_ms if dpid == DP_PORT[0] else 200
    baseline = timestamp(-skew if epoch == 1 else 6100)
    packets, octets = ingress(case, loads, key, baseline, sample)
    emit("port_counter", sample+20*MS, dict(
        cycle_id=cycle, dpid=dpid, port_no=port, connection_epoch=epoch, sample_ns=sample,
        request_ns=sample-20*MS, rx_packets=1000+packets, rx_bytes=400000+octets))
    return epoch, sample, packets, octets


def feature(key, cycle, epoch, start, end, previous, sample, cp_count, flow_ok):
    dp_ok = (previous is not None and sample is not None and previous[0] == epoch
             and sample[1]-previous[1] == NS)
    packets = sample[2]-previous[2] if dp_ok else None
    octets = sample[3]-previous[3] if dp_ok else None
    flags = []
    if not dp_ok:
        flags.append("missing_reply" if sample is None else "no_baseline" if not previous
                     or previous[0] != epoch else "interval_invalid")
    if cp_count is None:
        flags.append("fixture_cp_unavailable")
    counts = []
    if cp_count:
        other = cp_count//2 if key == CP_PORT else 0
        counts.append(("02:00:00:00:00:01", cp_count-other))
        if other:
            counts.append(("02:00:00:00:00:02", other))
    else:
        flags.append("source_empty")
    entropy = max(0.0, -sum((amount/cp_count)*log2(amount/cp_count) for _, amount in counts)) if counts else None
    flow_ok = flow_ok and dp_ok
    return asdict(FeatureWindow(
        cycle_id=cycle, connection_epoch=epoch, dpid=key[0], port_no=key[1],
        window_start_ns=start, window_end_ns=end,
        dp_start_ns=previous[1] if dp_ok else None, dp_end_ns=sample[1] if sample else None,
        rx_packets_delta=packets, rx_bytes_delta=octets, dp_rx_pps=packets,
        dp_rx_bytes_per_s=octets, dp_rx_bps=8*octets if dp_ok else None,
        packet_in_count=cp_count, cp_packet_in_pps=cp_count,
        flow_start_ns=previous[1] if flow_ok else None, flow_end_ns=sample[1] if flow_ok else None,
        active_flow_count=min(packets, 1) if flow_ok else None,
        source_sample_count=cp_count or 0, source_mac_counts=tuple(counts), source_entropy_bits=entropy,
        dp_valid=dp_ok, cp_valid=cp_count is not None, flow_valid=flow_ok,
        source_valid=bool(counts), alignment_valid=dp_ok and cp_count is not None,
        quality_flags=tuple(flags), average_packets_per_flow=min(10, packets) if flow_ok and packets else None,
        average_bytes_per_flow=min(4000, octets) if flow_ok and packets else None,
    ))


def packet_ins(case, load, rule, cycle, start, end):
    if case.profile == "thresholds":
        values = (1, 1, 2, 3, 2, 3, 3, 5, 6, 6, 5, 2, 2)
        return values[cycle] if cycle < len(values) else 1
    if case.profile == "reconnect":
        if cycle == 10:
            return None
        if cycle in (2, 3):
            return 12  # a modeled benign burst occurs before the pressure episode
        if cycle == 4:
            return 1
    return forwarded(case, load, rule, start, end) + int(not blocked(rule, (start+end)//2))


def table_snapshot(case, loads, rules, dpid, epoch, cycle, end, available, emit):
    sample = end - 100*MS
    flow_ok = (available and not (case.response == "partial" and dpid == CP_PORT[0] and cycle >= 5)
               and not (case.name == "a3-on" and dpid == DP_PORT[0] and cycle == 10))
    active = []
    for key, rule in sorted(rules.items()):
        if key[0] == dpid and blocked(rule, sample):
            plane = "dp" if key == DP_PORT else "cp"
            packets = offered(case, loads[plane], rule["verified_ns"], sample)
            active.append(dict(rule, packet_count=packets, byte_count=packets*loads[plane]["frame_bytes"]))
    emit("rule_inventory", end+5*MS, dict(
        cycle_id=cycle, dpid=dpid, connection_epoch=epoch, table_id=0,
        sample_ns=sample, complete=flow_ok, rules=active if flow_ok else None))
    return asdict(TableSample(
        cycle_id=cycle, connection_epoch=epoch, dpid=dpid, table_id=0,
        sample_ns=sample if available else None, table_active_count=7+len(active) if available else None,
        flow_sample_ns=sample if flow_ok else None, learned_flow_count=6 if flow_ok else None,
        mitigation_flow_count=len(active) if flow_ok else None, table_valid=available,
        flow_valid=flow_ok, quality_flags=() if available and flow_ok else ("missing_reply",),
    ))


def emit_probes(case, rules, cycle, start, emit):
    for host, key in PROBE_PORTS.items():
        for index, offset in enumerate((250, 650)):
            scheduled = start + offset*MS
            deadline = scheduled + NS
            probe = dict(probe_id=f"{host}-{cycle:02d}-{index}", source=host, destination="h4",
                         cycle_id=cycle, scheduled_ns=scheduled, deadline_ns=deadline)
            emit("probe_scheduled", scheduled, probe)
            fault = case.profile == "probe_faults" and host == "h1"
            if fault and (cycle, index) == (12, 0):
                continue
            emit("probe_sent", scheduled+5*MS, probe)
            dropped = blocked(rules.get(key), scheduled+5*MS)
            dropped |= (case.response == "partial" and host == "h3" and cycle >= 5)
            if not dropped:
                received = deadline+200*MS if fault and (cycle, index) == (13, 0) else scheduled+25*MS
                emit("probe_received", received, probe)
                if fault and (cycle, index) == (12, 1):
                    emit("probe_received", received+5*MS, probe)


def build(case):
    loads = workloads(case)
    run_id = "synthetic-" + case.name
    identity = dict(schema_version=SCHEMA, provenance="synthetic", run_id=run_id,
                    scenario_id=case.scenario, clock_id=f"fixture-clock:{run_id}")
    events, batches = [], []

    def emit(kind, event_ns, data):
        events.append(dict(identity, kind=kind, event_ns=event_ns, data=data))

    for load in loads.values():
        for boundary in ("first_send", "last_send"):
            emit("workload_boundary", load[boundary+"_ns"],
                 dict(plane=load["plane"], port=load["port"], boundary=boundary))
    rules = make_actions(case, loads, emit)
    previous = {key: port_snapshot(case, loads, key, -1, 1,
                                   timestamp(-case.dp_skew_ms if key[0] == DP_PORT[0] else -200), emit)
                for key in sorted(HOST_PORTS)}
    reconnect = case.profile == "reconnect"
    if reconnect:
        emit("datapath_state", timestamp(5990), dict(dpid=2, connection_epoch=1, state="disconnected"))
        emit("datapath_state", timestamp(6100), dict(dpid=2, connection_epoch=2, state="connected"))
    cpu_total = 0
    process_id = f"fixture-controller:{run_id}"
    rss_base = 58*1024**2
    emit("resource_sample", timestamp(0), dict(
        interval_s=None, controller_cpu_pct=None, cpu_time_ns=0,
        controller_rss_bytes=rss_base, process_id=process_id))
    for cycle in range(CYCLES):
        start, end = timestamp(cycle*1000), timestamp((cycle+1)*1000)
        bounds = dict(cycle_id=cycle, start_ns=start, end_ns=end)
        gap = reconnect and cycle == 8
        live = not (case.profile == "liveness_gap" and 6 <= cycle < 10)
        emit("liveness", end+10*MS, dict(
            bounds, process_alive=True if live else None,
            last_heartbeat_ns=end if live and not gap else None, timely_stats=live and not gap))
        for plane, load in sorted(loads.items()):
            emit("offered_window", end+15*MS, dict(
                bounds, plane=plane, port=load["port"], configured_packets=count(load, start, end, load["configured_pps"]),
                offered_packets=offered(case, load, start, end)))
        if "dp" in loads:
            delivered = forwarded(case, loads["dp"], rules.get(DP_PORT), start, end)
            emit("dp_receiver_window", end+25*MS, dict(
                bounds, receiver="h4", packets=delivered, payload_bytes=loads["dp"]["payload_bytes"]*delivered))
        if live and not gap and not (case.profile == "reconnect" and cycle in (5, 6, 10)):
            emit("cp_handler_window", end+5*MS, dict(
                bounds, dpid=CP_PORT[0], port_no=CP_PORT[1], connection_epoch=2 if reconnect and cycle >= 6 else 1,
                packet_in_count=packet_ins(case, loads["cp"], rules.get(CP_PORT), cycle, start, end)))
        emit_probes(case, rules, cycle, start, emit)
        cpu = 12 + 2*(cycle % 3) + int(any(activity(load, start, end) for load in loads.values()))*5
        cpu += 3*sum(blocked(rule, (start+end)//2) for rule in rules.values())
        cpu_total += cpu * (NS//100)
        if not (case.profile == "liveness_gap" and cycle in (7, 8)):
            cpu_present = not (case.profile == "liveness_gap" and cycle == 9)
            emit("resource_sample", end, dict(
                interval_s=1.0 if cpu_present else None, controller_cpu_pct=cpu if cpu_present else None,
                cpu_time_ns=cpu_total, controller_rss_bytes=rss_base+cpu*65536, process_id=process_id))
        if gap:
            previous.clear()
            continue
        epochs = {1: 1, 2: 2 if reconnect and cycle >= 6 else 1}
        tables = [table_snapshot(case, loads, rules, dpid, epoch, cycle, end,
                                 live and not (reconnect and dpid == CP_PORT[0] and cycle == 5), emit)
                  for dpid, epoch in sorted(epochs.items())]
        ports, port_truth = [], []
        for key in sorted(HOST_PORTS):
            epoch = epochs[key[0]]
            skew = (case.dp_skew_ms if key[0] == DP_PORT[0] else 200)*MS
            sample_available = live and not (reconnect and key[0] == CP_PORT[0] and cycle == 5)
            sample = port_snapshot(case, loads, key, cycle, epoch, end-skew, emit) if sample_available else None
            cp_count = None
            if live and not (reconnect and key[0] == CP_PORT[0] and cycle in (5, 6)):
                cp_count = (packet_ins(case, loads["cp"], rules.get(key), cycle, start, end)
                            if key == CP_PORT else 1)
            ports.append(feature(key, cycle, epoch, start, end, previous.get(key), sample, cp_count,
                                 tables[key[0]-1]["flow_valid"]))
            previous[key] = sample
            port_truth.append(dict(dpid=key[0], port_no=key[1],
                dp_ground_truth=activity(loads.get("dp") if key == DP_PORT else None, start-skew, end-skew),
                cp_ground_truth=activity(loads["cp"] if key == CP_PORT else None, start, end)))
        network = [activity(loads.get(plane), start, end) for plane in ("dp", "cp")]
        joint = False if False in network else True if all(network) else None
        batches.append(dict(identity, decision_input_ns=end+10*MS,
            batch=dict(cycle_id=cycle, window_start_ns=start, window_end_ns=end, ports=ports, tables=tables),
            truth=dict(ports=port_truth, network_dp=network[0], network_cp=network[1], network_joint=joint)))

    events.sort(key=lambda event: event["event_ns"])
    for seq, event in enumerate(events):
        event["event_seq"] = seq
    overlap = None
    if "dp" in loads:
        start = max(load["first_send_ns"] for load in loads.values())
        stop = min(load["last_send_ns"]+1 for load in loads.values())
        if start < stop:
            overlap = dict(start_ns=start, end_ns=stop)
    manifest = dict(identity, defense_enabled=case.response is not None, pair_id=case.pair,
        workload_truth=list(loads.values()), truth_joint_overlap=overlap, planned_cycles=CYCLES,
        omitted_cycles=[8] if reconnect else [], observation_start_ns=timestamp(0),
        observation_end_ns=timestamp(CYCLES*1000), evidence_end_ns=timestamp((CYCLES+1)*1000),
        batch_rows=len(batches), port_windows=4*len(batches), event_rows=len(events),
        event_counts=dict(Counter(event["kind"] for event in events)))
    return manifest, batches, events


def verify_structure(manifest, batches, events):
    """Check generated records and accounting without replaying or scoring them."""
    def require(condition, reason):
        if not condition:
            raise ValueError(f"{manifest['run_id']}: {reason}")

    def identity_matches(row):
        fields_to_check = ("schema_version", "provenance", "run_id", "scenario_id", "clock_id")
        return all(row[key] == manifest[key] for key in fields_to_check)

    feature_names = {field.name for field in fields(FeatureWindow)}
    table_names = {field.name for field in fields(TableSample)}
    expected_cycles = [cycle for cycle in range(CYCLES) if cycle not in manifest["omitted_cycles"]]
    require([r["batch"]["cycle_id"] for r in batches] == expected_cycles, "incomplete or reordered cycles")
    require(manifest["batch_rows"] == len(batches) and manifest["port_windows"] == 4*len(batches),
            "wrong telemetry count")
    require(len(events) == manifest["event_rows"], "wrong event count")
    for row in batches:
        batch = row["batch"]
        ports = batch["ports"]
        start, end = batch["window_start_ns"], batch["window_end_ns"]
        require(identity_matches(row) and end-start == NS and row["decision_input_ns"] >= end, "batch identity")
        require(len(ports) == 4 and {(p["dpid"], p["port_no"]) for p in ports} == HOST_PORTS,
                "incomplete or duplicate host ports")
        epochs = {t["dpid"]: t["connection_epoch"] for t in batch["tables"]}
        require(len(batch["tables"]) == 2 and set(epochs) == {1, 2},
                "table inventory identity")
        for table in batch["tables"]:
            require(set(table) == table_names and table["cycle_id"] == batch["cycle_id"]
                    and table["table_valid"] == (table["table_active_count"] is not None)
                    and table["flow_valid"] == (table["mitigation_flow_count"] is not None), "table fields or validity")
        labels = row["truth"]["ports"]
        require(len(labels) == 4 and {(p["dpid"], p["port_no"]) for p in labels} == HOST_PORTS
                and all(p[key] is None or type(p[key]) is bool for p in labels
                        for key in ("dp_ground_truth", "cp_ground_truth")), "missing or invalid port labels")
        for port in ports:
            require(set(port) == feature_names and (port["window_start_ns"], port["window_end_ns"]) == (start, end)
                    and port["cycle_id"] == batch["cycle_id"] and port["connection_epoch"] == epochs[port["dpid"]],
                    "FeatureWindow fields, time or epoch")
            require(not port["alignment_valid"] or port["dp_valid"] and port["cp_valid"], "alignment without coverage")
            if port["dp_valid"]:
                duration = (port["dp_end_ns"]-port["dp_start_ns"])/NS
                require(duration > 0 and port["dp_end_ns"] <= end and port["rx_packets_delta"] >= 0
                        and port["rx_bytes_delta"] >= 0 and isclose(port["dp_rx_pps"], port["rx_packets_delta"]/duration)
                        and isclose(port["dp_rx_bps"], 8*port["rx_bytes_delta"]/duration), "invalid DP rate or support")
            else:
                require(port["dp_rx_pps"] is None and port["dp_rx_bps"] is None, "filled missing DP")
            require(port["packet_in_count"] == port["cp_packet_in_pps"] and
                    port["cp_valid"] == (port["cp_packet_in_pps"] is not None), "invalid CP rate or missingness")
    require([e["event_seq"] for e in events] == list(range(len(events))), "event sequence gap")
    require(all(identity_matches(e) and 0 <= e["event_ns"] <= manifest["evidence_end_ns"] for e in events),
            "event identity or timestamp")
    require(all(a["event_ns"] <= b["event_ns"] for a, b in zip(events, events[1:])), "out-of-order event times")
    scheduled, sent = {}, {}
    evidence_cp = {}
    for e in events:
        data = e["data"]
        stamp = e["event_ns"]
        if e["kind"] == "probe_scheduled":
            probe = data["probe_id"]
            require(probe not in scheduled and stamp == data["scheduled_ns"]
                    and data["deadline_ns"] == stamp+NS, "duplicate or invalid probe schedule")
            scheduled[probe] = stamp
        elif e["kind"] == "probe_sent":
            probe = data["probe_id"]
            require(probe in scheduled and probe not in sent and stamp >= scheduled[probe],
                    "send without a unique schedule")
            sent[probe] = stamp
        elif e["kind"] == "probe_received":
            probe = data["probe_id"]
            require(probe in sent and stamp >= sent[probe], "receipt without an earlier send")
        elif e["kind"] == "mitigation":
            require(manifest["defense_enabled"] and stamp == data["event_ns"], "invalid scripted action")
        elif e["kind"] == "cp_handler_window":
            cycle = data["cycle_id"]
            require(cycle not in evidence_cp and (data["dpid"], data["port_no"]) == CP_PORT,
                    "invalid Packet-In support record")
            evidence_cp[cycle] = data["packet_in_count"]
    require(len(scheduled) == 6*CYCLES, "incomplete probe schedule")
    for row in batches:
        batch = row["batch"]
        port = next(p for p in batch["ports"] if (p["dpid"], p["port_no"]) == CP_PORT)
        require(port["packet_in_count"] == evidence_cp.get(batch["cycle_id"]), "Packet-In support mismatch")


def write_bundle(output):
    manifests, batches, events, paired_inputs = [], [], [], {}
    for case in CASES:
        run, batch_rows, event_rows = build(case)
        verify_structure(run, batch_rows, event_rows)
        if case.pair:
            inputs = (run["workload_truth"],
                      [e["data"] for e in event_rows if e["kind"] in ("offered_window", "probe_scheduled")],
                      [r["batch"] for r in batch_rows if r["batch"]["window_end_ns"] <= timestamp(5000)])
            if paired_inputs.setdefault(case.pair, inputs) != inputs:
                raise ValueError(f"Workload, probe schedule or pre-intervention telemetry differs within {case.pair}")
        manifests.append(run)
        batches.extend(batch_rows)
        events.extend(event_rows)

    reference = Path(__file__).resolve().parents[1] / "results/phase5-retained-recheck/summary.json"
    thresholds = json.loads(reference.read_text(encoding="utf-8"))["thresholds"]
    manifest = dict(schema_version=SCHEMA, provenance="synthetic", purpose="offline_fixture_validation",
        fixture_generator="lab/synthetic_telemetry.py",
        fixture_generator_sha256=sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
        clock="Run-relative constructed monotonic nanoseconds. Compare times within a run only.",
        label_source="Separate scripted workload intervals and port assignments. No detector output was generated.",
        scenario_counts=dict(Counter(run["scenario_id"] for run in manifests)),
        topology_id="linear-2-switch-4-host", hosts={**PROBE_PORTS, "h4": (2, 2)},
        telemetry=asdict(TelemetryConfig()), threshold_status="provisional", thresholds=thresholds,
        threshold_reference="results/phase5-retained-recheck/summary.json",
        measurement_window_s=1, confirm_windows=3, benign_survival_ratio=0.95, probe_deadline_s=1,
        offered_load_min_ratio=0.9, containment_dp_payload_bps=95000, containment_cp_pps=2,
        mitigation_hard_timeout_s=HARD_TIMEOUT_S, table_capacity_entries=None,
        trigger_windows=2, clear_windows=3,
        joint_min_overlap_s=0.5, runs=manifests, files={})
    output.mkdir()
    for name, rows in (("telemetry.jsonl", batches), ("observations.jsonl", events)):
        path = output / name
        data = "".join(json.dumps(row, allow_nan=False, separators=(",", ":"))+"\n" for row in rows).encode()
        with path.open("xb") as stream:
            stream.write(data)
        written = path.read_bytes()
        if written != data or len(written.splitlines()) != len(rows):
            raise OSError(f"Fixture write verification failed: {path}")
        manifest["files"][name] = dict(rows=len(rows), sha256=sha256(written).hexdigest())
    with (output / "manifest.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(manifest, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(f"Wrote {len(manifests)} synthetic runs, {len(batches)} batches, {4*len(batches)} port windows and "
          f"{len(events)} scripted evidence events to {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New dataset directory")
    write_bundle(parser.parse_args().output)


if __name__ == "__main__":
    main()
