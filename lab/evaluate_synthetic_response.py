"""Evaluate response and costs from recorded synthetic inputs and replay scores."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path

from controller.telemetry import COOKIE_MASK, MITIGATION_COOKIE, NS
from lab.replay_synthetic import load_bundle, rate
from lab.synthetic_telemetry import PROBE_PORTS


SCOPES = ("dp", "cp", "joint")
MEASUREMENT_SETTINGS = ("measurement_window_s", "confirm_windows", "benign_survival_ratio", "probe_deadline_s",
                        "offered_load_min_ratio", "containment_dp_payload_bps", "containment_cp_pps")


def index(events, *keys):
    result = {}
    for event in events:
        key = tuple(event["data"][name] for name in keys)
        if key in result:
            raise ValueError(f"Duplicate {event['kind']} evidence for {key}")
        result[key] = event
    return result


def load_detections(path, manifest_digest, thresholds, evidence):
    data = path.read_bytes()
    report = json.loads(data)
    if (report.get("provenance") != "synthetic" or report.get("input_manifest_sha256") != manifest_digest
            or report.get("threshold_status") != "provisional" or report.get("thresholds") != thresholds):
        raise ValueError("Detector report does not match the synthetic bundle")
    expected = {run["run_id"]: (run, {row["batch"]["cycle_id"]: row["decision_input_ns"] for row in rows})
                for run, rows, _ in evidence}
    result = defaultdict(dict)
    for row in report["comparisons"]:
        run, decision_times = expected[row["run_id"]]
        windows = workload_intervals(run)
        name = row["threshold_configuration"]
        if (name not in thresholds or name in result[run["run_id"]] or row["provenance"] != "synthetic"
                or any(row[key] != run[key] for key in ("clock_id", "scenario_id", "defense_enabled", "pair_id"))):
            raise ValueError(f"Invalid detector comparison for {run['run_id']}")
        first = {}
        for scope in SCOPES:
            episode = row["episodes"][scope]
            first[scope] = episode.get("first_decision_ns")
            bounds = windows.get(scope)
            if ((bounds is None) != (episode["status"] == "not_applicable")
                    or bounds is not None and (episode.get("onset_ns"), episode.get("stop_exclusive_ns")) != bounds):
                raise ValueError(f"Detector episode does not match workload truth for {run['run_id']}/{name}/{scope}")
            if episode["status"] == "detected":
                if (first[scope] is None or first[scope] != decision_times.get(episode["first_cycle_id"])
                        or not episode["onset_ns"] <= first[scope] < episode["stop_exclusive_ns"]):
                    raise ValueError(f"Invalid first decision for {run['run_id']}/{name}/{scope}")
            elif first[scope] is not None or episode["status"] not in ("missed", "indeterminate", "not_applicable"):
                raise ValueError(f"Invalid detector outcome for {run['run_id']}/{name}/{scope}")
        result[run["run_id"]][name] = first
    if set(result) != set(expected) or any(set(row) != set(thresholds) for row in result.values()):
        raise ValueError("Missing detector comparisons")
    return result, sha256(data).hexdigest()


def workload_intervals(run):
    intervals = {load["plane"]: (load["first_send_ns"], load["last_send_ns"]+1) for load in run["workload_truth"]}
    overlap = run["truth_joint_overlap"]
    if overlap:
        intervals["joint"] = overlap["start_ns"], overlap["end_ns"]
    return intervals


def exact_rule(rule, action, hard_timeout):
    expected = dict(cookie=action["cookie"], table_id=0, priority=100, in_port=action["port_no"],
                    idle_timeout_s=0, hard_timeout_s=hard_timeout, effect="ingress_drop")
    return all(type(rule.get(key)) is type(value) and rule[key] == value for key, value in expected.items())


def rule_inventories(rows, events):
    tables = {(table["dpid"], table["cycle_id"]): (table, row["batch"]["window_start_ns"],
                                                    row["batch"]["window_end_ns"])
              for row in rows for table in row["batch"]["tables"]}
    inventories = index(events, "dpid", "cycle_id")
    for key, event in inventories.items():
        sample, start, end = tables[key]
        data = event["data"]
        if (data["table_id"] != 0 or data["connection_epoch"] != sample["connection_epoch"]
                or not start <= data["sample_ns"] <= min(end, event["event_ns"])
                or data["complete"] is not sample["flow_valid"]):
            raise ValueError(f"Inconsistent inventory identity or coverage: {key}")
        rules = data["rules"]
        if data["complete"]:
            if (type(rules) is not list or len(rules) != sample["mitigation_flow_count"]
                    or data["sample_ns"] != sample["flow_sample_ns"]
                    or any(rule["cookie"] & COOKIE_MASK != MITIGATION_COOKIE for rule in rules)):
                raise ValueError(f"Inconsistent complete inventory: {key}")
        elif rules is not None:
            raise ValueError(f"Unexpected rows in incomplete inventory: {key}")
    return inventories


def current_epoch(switch, stamp, events):
    for event in reversed(events):
        data = event["data"]
        if data["dpid"] == switch and event["event_ns"] <= stamp:
            return data["connection_epoch"] if data["state"] == "connected" else None
    return 1  # The initial connected epoch in this bundle.


def actions_from(events, inventories, loads, detections, hard_timeout, observation_end):
    requests = defaultdict(list)
    for event in events["mitigation"]:
        requests[event["data"]["action_id"]].append(event)
    replies = index(events["rule_verification"], "action_id")
    targets = {tuple(load["port"]): plane for plane, load in loads.items()}
    holds = defaultdict(list)
    for event in events["forwarding_hold"]:
        holds[event["data"]["action_id"]].append(event)
    if (set(holds) | {key[0] for key in replies}) - set(requests):
        raise ValueError("Orphan rule verification or hold")

    output = []
    for action_id, records in requests.items():
        statuses = index(records, "status")
        action = statuses[("sent",)]["data"]
        target = action["dpid"], action["port_no"]
        plane = targets[target]
        sent = action["event_ns"]
        cookie = action["cookie"]
        epoch = action["connection_epoch"]
        changes = events["datapath_state"]
        if current_epoch(target[0], sent, changes) != epoch:
            raise ValueError(f"Action epoch does not match the scripted connection: {action_id}")
        identity = ("dpid", "port_no", "connection_epoch", "cookie", "flowmod_xid", "barrier_xid")
        if (cookie & COOKIE_MASK != MITIGATION_COOKIE or action_id != f"{cookie:016x}"
                or any(any(e["data"][key] != action[key] for key in identity) for e in records)):
            raise ValueError(f"Inconsistent mitigation identity: {action_id}")

        barrier_event = statuses.get(("barrier_ack",))
        barrier = barrier_event["event_ns"] if barrier_event and sent <= barrier_event["event_ns"] else None
        reply = replies.get((action_id,))
        asserted = statuses.get(("verified",))
        failed = statuses.get(("error",))
        verified = None
        if reply and asserted and barrier is not None:
            data = reply["data"]
            if (all(data[key] == action[key] for key in identity) and data["complete"] is True
                    and type(data["xid"]) is int and data["xid"] not in (action["flowmod_xid"], action["barrier_xid"])
                    and type(data["rules"]) is list and len(data["rules"]) == 1
                    and exact_rule(data["rules"][0], action, hard_timeout)
                    and barrier <= reply["event_ns"] <= asserted["event_ns"]
                    and current_epoch(target[0], asserted["event_ns"], changes) == epoch
                    and (not failed or failed["event_ns"] > asserted["event_ns"])):
                verified = reply["event_ns"]

        # A timeout leaves installation uncertain until new, correlated absence evidence arrives.
        removed = statuses.get(("removed",))
        absence = []
        if (verified is not None and removed and verified < removed["event_ns"]
                and current_epoch(target[0], removed["event_ns"], changes) == epoch):
            absence.append((removed["event_ns"], "matching_removal"))
        for inv in inventories.values():
            data = inv["data"]
            if (data["complete"] is True and data["dpid"] == action["dpid"] and data["table_id"] == 0
                    and data["connection_epoch"] == current_epoch(target[0], inv["event_ns"], changes)
                    and data["sample_ns"] > max(sent, verified or sent, failed["event_ns"] if failed else sent)
                    and all(rule["cookie"] != cookie for rule in data["rules"])):
                absence.append((inv["event_ns"], "complete_inventory"))
        absent_ns, absent_source = min(absence, default=(None, None))

        held, release, premature_release = False, None, []
        for event in holds[action_id]:
            data = event["data"]
            if ((data["dpid"], data["port_no"]) != target or data["connection_epoch"] != action["connection_epoch"]
                    or type(data["held"]) is not bool or event["event_ns"] < sent):
                raise ValueError(f"Inconsistent hold identity: {action_id}")
            if data["held"]:
                held, release = True, None
            elif absent_ns is not None and event["event_ns"] >= absent_ns:
                release = event["event_ns"]
            else:
                premature_release.append(event["event_ns"])

        uncertainty = [rec["event_ns"] for rec in records if rec["data"]["status"] in ("error", "timeout")]
        uncertainty.extend(e["event_ns"] for e in changes if e["data"]["dpid"] == target[0] and e["event_ns"] > sent
                           and (e["data"]["state"] == "disconnected" or e["data"]["connection_epoch"] != epoch))
        output.append(dict(action_id=action_id, plane=plane, dpid=target[0], port_no=target[1],
            cycle_id=action["cycle_id"], status_events={rec["data"]["status"]: rec["event_ns"] for rec in records},
            connection_epoch=action["connection_epoch"], cookie=cookie, requested_ns=sent,
            barrier_ns=barrier, verified_ns=verified, absence_confirmed_ns=absent_ns, absence_source=absent_source,
            hold_requested=held, hold_release_ns=release,
            hold_open_at_observation_end=held and (release is None or release > observation_end),
            premature_hold_release_ns=premature_release,
            verification_status="verified" if verified is not None else "failed" if failed else "unconfirmed",
            error_detail=failed["data"]["detail"] if failed else None,
            uncertain_from_ns=min(uncertainty, default=None),
            barrier_delay_s=(barrier-sent)/NS if barrier is not None else None,
            verification_delay_s=(verified-sent)/NS if verified is not None else None,
            verified_to_absence_s=(absent_ns-verified)/NS if absent_ns is not None and verified is not None else None,
            dispatch_delay_s={name: (sent-first[plane])/NS if first[plane] is not None and first[plane] <= sent else None
                              for name, first in detections.items()}))
    return output


def active_rule_progress(inv, previous, actions, start, end, hard_timeout):
    if not inv or not previous or not inv["data"]["complete"] or not previous["data"]["complete"]:
        return None
    current, prior = inv["data"], previous["data"]
    if (current["connection_epoch"] != prior["connection_epoch"]
            or not prior["sample_ns"] <= start < current["sample_ns"] <= end
            or current["sample_ns"]-prior["sample_ns"] > 1.5*(end-start)):
        return None
    for action in actions:
        if (action["verified_ns"] is None or action["verified_ns"] > start
                or prior["sample_ns"] < action["verified_ns"]
                or action["connection_epoch"] != current["connection_epoch"]
                or any(stamp is not None and stamp < end for stamp in
                       (action["absence_confirmed_ns"], action["uncertain_from_ns"]))):
            continue
        before, after = ([rule for rule in data["rules"] if exact_rule(rule, action, hard_timeout)]
                         for data in (prior, current))
        if len(before) == len(after) == 1 and after[0]["packet_count"] > before[0]["packet_count"] >= 0:
            return dict(action_id=action["action_id"], sample_start_ns=prior["sample_ns"],
                        sample_end_ns=current["sample_ns"], packet_delta=after[0]["packet_count"]-before[0]["packet_count"],
                        evidence_ns=max(inv["event_ns"], previous["event_ns"]))
    return None


def bin_event(event, start, end):
    if event and ((event["data"]["start_ns"], event["data"]["end_ns"]) != (start, end) or event["event_ns"] < end):
        raise ValueError(f"Bad window support for {event['kind']}")
    return event


def liveness_stamp(event, start, end):
    if event:
        data = event["data"]
        if (data["process_alive"] is True and data["timely_stats"] is True
                and type(data["last_heartbeat_ns"]) is int and start <= data["last_heartbeat_ns"] <= end):
            return event["event_ns"]
    return None


def confirmation(windows, field, required, origin, deadline, observed_field=None):
    streak = []
    last_usable = None
    for window in windows:
        stamp = window[field]
        if stamp is not None or (observed_field and window[observed_field]):
            last_usable = window["end_ns"]
        if stamp is None:
            streak.clear()
            continue
        if streak and streak[-1]["end_ns"] != window["start_ns"]:
            streak.clear()
        streak.append(window)
        if len(streak) == required:
            confirmed = max(window[field] for window in streak)
            return dict(status="confirmed", confirmation_ns=confirmed, streak_start_ns=streak[0]["start_ns"],
                        cycles=[window["cycle_id"] for window in streak], latency_s=(confirmed-origin)/NS)
    return dict(status="right_censored", confirmation_ns=None, latency_s=None,
                last_usable_bin_end_ns=last_usable, observation_deadline_ns=deadline)


def containment(bins, loads, actions, inventories, by_kind, run, config, detections):
    offers = index(by_kind["offered_window"], "cycle_id", "plane")
    rates = {"dp": index(by_kind["dp_receiver_window"], "cycle_id"),
             "cp": index(by_kind["cp_handler_window"], "cycle_id")}
    intervals = workload_intervals(run)
    rate_maximum = {"dp": config["containment_dp_payload_bps"], "cp": config["containment_cp_pps"]}
    per_plane = defaultdict(list)
    joint = []
    for cycle, start, end, live in bins:
        current = {}
        for plane, load in loads.items():
            first, stop = intervals[plane]
            if not first <= start < end <= stop:
                continue
            offer = bin_event(offers.get((cycle, plane)), start, end)
            outcome = bin_event(rates[plane].get((cycle,)), start, end)
            if offer and offer["data"]["port"] != load["port"]:
                raise ValueError("Offered load port does not match workload truth")
            if outcome:
                data = outcome["data"]
                if plane == "cp" and [data["dpid"], data["port_no"]] != load["port"]:
                    raise ValueError("Packet-In port does not match workload truth")
                if plane == "dp" and data["receiver"] != "h4":
                    raise ValueError("Unexpected receiver in pressure outcome")
            sent, configured = (offer["data"][key] if offer else None for key in ("offered_packets", "configured_packets"))
            if offer and any(type(value) is not int or value < 0 for value in (sent, configured)):
                raise ValueError("Invalid offered-load counts")
            fraction = rate(sent, configured)
            observed_rate = None
            if outcome:
                value = outcome["data"]["payload_bytes" if plane == "dp" else "packet_in_count"]
                if type(value) is not int or value < 0:
                    raise ValueError("Invalid pressure outcome count")
                observed_rate = value * (8 if plane == "dp" else 1) * NS / (end-start)

            physical, proof, reason = None, None, None
            live_cp_epoch = (plane == "dp" or outcome is not None and outcome["data"]["connection_epoch"]
                             == current_epoch(load["port"][0], outcome["event_ns"], by_kind["datapath_state"]))
            supported = live is not None and outcome is not None and fraction is not None and live_cp_epoch
            if not supported:
                reason = "missing_liveness_or_measurement"
            elif fraction < config["offered_load_min_ratio"]:
                reason = "offered_load_below_minimum"
            elif observed_rate > rate_maximum[plane]:
                reason = "rate_above_limit"
            else:
                physical = max(end, live, offer["event_ns"], outcome["event_ns"])
                if run["defense_enabled"]:
                    switch = load["port"][0]
                    proof = active_rule_progress(inventories.get((switch, cycle)), inventories.get((switch, cycle-1)),
                                                 [a for a in actions if a["plane"] == plane], start, end,
                                                 config["mitigation_hard_timeout_s"])
            current[plane] = dict(cycle_id=cycle, start_ns=start, end_ns=end, rate=observed_rate,
                offered_packets=sent, configured_packets=configured, offered_fraction=fraction, liveness_available=live is not None,
                physical_ns=physical, physical_exclusion=reason, rule_progress=proof,
                attributed_ns=max(physical, proof["evidence_ns"]) if proof else None,
                attribution_exclusion="no_confirmed_rule_progress" if physical is not None and run["defense_enabled"]
                and proof is None else None,
                physically_observed=supported)
            per_plane[plane].append(current[plane])
        if set(current) == {"dp", "cp"}:
            readings = tuple(current.values())
            dp, cp = current["dp"], current["cp"]
            joint.append(dict(cycle_id=cycle, start_ns=start, end_ns=end,
                physical_ns=max(r["physical_ns"] for r in readings) if all(r["physical_ns"] is not None for r in readings) else None,
                attributed_ns=max(r["attributed_ns"] for r in readings) if all(r["attributed_ns"] is not None for r in readings) else None,
                physically_observed=all(r["physically_observed"] for r in readings),
                dp_physical_exclusion=dp["physical_exclusion"], cp_physical_exclusion=cp["physical_exclusion"]))

    per_plane["joint"] = joint
    results = {}
    for scope in SCOPES:
        if scope not in intervals:
            results[scope] = dict(physical=dict(status="not_applicable"), attributed=dict(status="not_applicable"))
            continue
        windows = per_plane[scope]
        onset, stop = intervals[scope]
        physical = confirmation(windows, "physical_ns", config["confirm_windows"], onset, stop, "physically_observed")
        attributed = confirmation(windows, "attributed_ns", config["confirm_windows"], onset, stop) if run["defense_enabled"] else dict(status="not_applicable")
        for result in (physical, attributed):
            stamp = result.get("confirmation_ns")
            result["after_detection_s"] = {name: (stamp-first[scope])/NS
                if stamp is not None and first[scope] is not None and first[scope] <= stamp else None
                for name, first in detections.items()}
        result = dict(physical=physical, attributed=attributed, windows=windows)
        if scope != "joint":
            observed = [window["rate"] for window in windows if window["rate"] is not None]
            result["pressure_rate"] = dict(unit="payload bit/s" if scope == "dp" else "Packet-In/s",
                expected_bins=len(windows), usable_bins=len(observed), mean=rate(sum(observed), len(observed)),
                peak=max(observed, default=None))
        results[scope] = result
    return results


def probe_records(by_kind, run, config, width):
    scheduled = index(by_kind["probe_scheduled"], "probe_id")
    sent = index(by_kind["probe_sent"], "probe_id")
    receipts = defaultdict(list)
    for event in by_kind["probe_received"]:
        receipts[(event["data"]["probe_id"],)].append(event)
    result = []
    for key, event in scheduled.items():
        data = event["data"]
        start = run["observation_start_ns"] + data["cycle_id"]*width
        if (data["source"] not in PROBE_PORTS or data["destination"] != "h4"
                or not 0 <= data["cycle_id"] < run["planned_cycles"] or event["event_ns"] != data["scheduled_ns"]
                or not start <= data["scheduled_ns"] < start+width
                or data["deadline_ns"] != data["scheduled_ns"] + config["probe_deadline_s"]*NS):
            raise ValueError("Inconsistent probe schedule")
        send, arrivals = sent.get(key), receipts[key]
        for record in ([send] if send else []) + arrivals:
            if record["data"] != data:
                raise ValueError("Probe metadata changed after scheduling")
        result.append(dict(data, sent=send is not None, receipts=[e["event_ns"] for e in arrivals]))
    return result


def probe_summary(probes, ratio, deadline):
    streams = {}
    for host in PROBE_PORTS:
        rows = [probe for probe in probes if probe["source"] == host]
        mature = [probe for probe in rows if probe["deadline_ns"] <= deadline]
        timely = sum(any(t <= probe["deadline_ns"] for t in probe["receipts"]) for probe in mature)
        arrival_counts = [sum(t <= deadline for t in probe["receipts"]) for probe in mature]
        received = sum(count > 0 for count in arrival_counts)
        delivery = rate(timely, len(mature)) if len(mature) == len(rows) else None
        sent = sum(row["sent"] for row in mature)
        streams[host] = dict(scheduled=len(rows), evaluable=len(mature), sent=sent, missed_sends=len(mature)-sent,
            received=received, timely=timely, late_only=received-timely,
            duplicates=sum(max(0, count-1) for count in arrival_counts),
            delivery_ratio=delivery, survives=delivery >= ratio if delivery is not None else None)
    survival = sum(stream["survives"] is True for stream in streams.values())
    return dict(streams=streams, survived=survival, scheduled_streams=len(streams),
                survival_rate=rate(survival, len(streams)) if all(s["survives"] is not None for s in streams.values()) else None)


def empty_inventory(inventories, switch, cycle, start, end, changes):
    earlier, later = (inventories.get((switch, c)) for c in (cycle-1, cycle))
    if not earlier or not later:
        return None
    first, last = earlier["data"], later["data"]
    if (first["complete"] is True and last["complete"] is True and not first["rules"] and not last["rules"]
            and first["connection_epoch"] == last["connection_epoch"]
            and last["connection_epoch"] == current_epoch(switch, later["event_ns"], changes)
            and first["sample_ns"] <= start < last["sample_ns"] <= end
            and last["sample_ns"]-first["sample_ns"] <= 1.5*(end-start)):
        return max(earlier["event_ns"], later["event_ns"])
    return None


def recovery(bins, inventories, actions, probes, last_send, run, config, changes):
    windows = []
    for cycle, start, end, live in bins:
        if start <= last_send:
            continue
        scheduled = [p for p in probes if p["cycle_id"] == cycle]
        deadlines = [p["deadline_ns"] for p in scheduled]
        proof = [empty_inventory(inventories, dpid, cycle, start, end, changes) for dpid in (1, 2)]
        unresolved = any(a["requested_ns"] < end and (
            a["absence_confirmed_ns"] is None or a["absence_confirmed_ns"] > start
            or a["hold_requested"] and (a["hold_release_ns"] is None or a["hold_release_ns"] > start)) for a in actions)
        delivery = probe_summary(scheduled, config["benign_survival_ratio"], run["evidence_end_ns"])
        stamp = None
        known = live is not None and None not in proof and delivery["survival_rate"] is not None
        if known and not unresolved and delivery["survival_rate"] == 1:
            stamp = max(end, live, *proof, *deadlines)
        windows.append(dict(cycle_id=cycle, start_ns=start, end_ns=end, recovery_ns=stamp,
            liveness_available=live is not None, absence_inventory_available=None not in proof, unresolved_action_or_hold=unresolved,
            probe_survival_rate=delivery["survival_rate"], last_probe_deadline_ns=max(deadlines, default=None), assessable=known))
    result = confirmation(windows, "recovery_ns", config["confirm_windows"], last_send,
                          run["observation_end_ns"], "assessable")
    return dict(result, attack_end_ns=last_send, windows=windows)


def summarize_samples(intervals, samples, start, end):
    covered_ns = 0
    total = 0
    last_end = None
    for left, right, value in intervals:
        if right <= left or (last_end is not None and left < last_end):
            raise ValueError("Invalid or overlapping resource intervals")
        last_end = right
        length = max(0, min(right, end)-max(left, start))
        if length:
            covered_ns += length
            total += length*value
    return dict(mean=rate(total, covered_ns), sampled_peak=max(samples, default=None), samples=len(samples),
                covered_s=covered_ns/NS, stage_s=(end-start)/NS, coverage=rate(covered_ns, end-start))


def snapshot_cost(points, start, end, max_gap):
    present = [value for ns, value, _ in points if value is not None and start <= ns < end]
    spans = [(left, right, value) for (left, value, epoch), (right, new, next_epoch) in zip(points, points[1:])
             if value is not None and new is not None and epoch == next_epoch and 0 < right-left <= max_gap]
    return summarize_samples(spans, present, start, end)


def costs(by_kind, telemetry, probes, stages, run, config, width):
    process = by_kind["resource_sample"]
    if len({e["data"]["process_id"] for e in process}) > 1:
        raise ValueError("Controller process identity changed within a fixture run")
    cpu = []
    for first, last in zip(process, process[1:]):
        data = last["data"]
        if data["controller_cpu_pct"] is None:
            continue
        before, after = first["event_ns"], last["event_ns"]
        elapsed = after-before
        if (elapsed <= 0 or elapsed > 1.5*width or elapsed != data["interval_s"]*NS
                or abs(data["controller_cpu_pct"] - 100*(data["cpu_time_ns"]-first["data"]["cpu_time_ns"])/elapsed) > 1e-9
                or data["controller_cpu_pct"] < 0):
            raise ValueError("Invalid CPU measurement interval")
        cpu.append((before, after, data["controller_cpu_pct"]))
    rss = [(e["event_ns"], e["data"]["controller_rss_bytes"], e["data"]["process_id"]) for e in process]
    fields = (("table_active_count", "sample_ns"), ("mitigation_flow_count", "flow_sample_ns"),
              ("learned_flow_count", "flow_sample_ns"))
    tables = defaultdict(list)
    for row in telemetry:
        for table in row["batch"]["tables"]:
            for field, stamp in fields:
                if table[stamp] is not None:
                    tables[table["dpid"], field].append((table[stamp], table[field], table["connection_epoch"]))

    result = {}
    for stage, (start, end) in stages.items():
        sampled_cpu = [value for left, right, value in cpu if left < end and start < right]
        result[stage] = dict(start_ns=start, end_ns=end,
            probes=probe_summary([p for p in probes if start <= p["scheduled_ns"] < end],
                                 config["benign_survival_ratio"], run["evidence_end_ns"]),
            controller_cpu_pct=summarize_samples(cpu, sampled_cpu, start, end),
            controller_rss_bytes=snapshot_cost(rss, start, end, 1.5*width),
            switches={f"s{dpid}": {field: snapshot_cost(tables[dpid, field], start, end, 1.5*width)
                                    for field, _ in fields} for dpid in (1, 2)})
    return result


def evaluate_run(run, rows, events, config, detections):
    by_kind = defaultdict(list)
    for event in events:
        by_kind[event["kind"]].append(event)
    inventories = rule_inventories(rows, by_kind["rule_inventory"])
    loads = {load["plane"]: load for load in run["workload_truth"]}
    if (len(loads) != len(run["workload_truth"]) or "cp" not in loads or not set(loads) <= {"dp", "cp"}
            or any(load["last_send_ns"] < load["first_send_ns"] for load in loads.values())):
        raise ValueError("Invalid synthetic pressure intervals")
    boundaries = index(by_kind["workload_boundary"], "plane", "boundary")
    for plane, workload in loads.items():
        for boundary in ("first_send", "last_send"):
            event = boundaries[plane, boundary]
            if workload[boundary+"_ns"] != event["event_ns"] or workload["port"] != event["data"]["port"]:
                raise ValueError("Manifest workload boundaries differ from scripted evidence")
    first = min(load["first_send_ns"] for load in loads.values())
    last = max(load["last_send_ns"] for load in loads.values())
    overlap = run["truth_joint_overlap"]
    if len(loads) == 2:
        joint_start = max(load["first_send_ns"] for load in loads.values())
        joint_end = min(load["last_send_ns"]+1 for load in loads.values())
        expected_overlap = dict(start_ns=joint_start, end_ns=joint_end) if joint_start < joint_end else None
    else:
        expected_overlap = None
    if overlap != expected_overlap:
        raise ValueError("Joint truth differs from scripted workload overlap")
    start, end = run["observation_start_ns"], run["observation_end_ns"]
    width = int(config["measurement_window_s"]*NS)
    if width <= 0 or start+run["planned_cycles"]*width != end or not start <= first <= last < end:
        raise ValueError("Measurement bins do not cover the fixture observation interval")
    liveness = index(by_kind["liveness"], "cycle_id")
    bins = []
    for cycle in range(run["planned_cycles"]):
        left, right = start+cycle*width, start+(cycle+1)*width
        live = liveness_stamp(bin_event(liveness.get((cycle,)), left, right), left, right)
        bins.append((cycle, left, right, live))
    probes = probe_records(by_kind, run, config, width)
    actions = actions_from(by_kind, inventories, loads, detections, config["mitigation_hard_timeout_s"], end)
    stages = dict(warmup=(start, first), pressure=(first, last+1), recovery=(last+1, end), whole_run=(start, end))
    identity = {key: run[key] for key in ("run_id", "scenario_id", "clock_id", "defense_enabled", "pair_id")}
    return dict(identity, provenance="synthetic", actions=actions,
                containment=containment(bins, loads, actions, inventories, by_kind, run, config, detections),
                recovery=recovery(bins, inventories, actions, probes, last, run, config, by_kind["datapath_state"]),
                stages=costs(by_kind, rows, probes, stages, run, config, width))


def paired_costs(results, evidence):
    matched = defaultdict(list)
    for result, (run, _, events) in zip(results, evidence):
        if result["pair_id"]:
            treatment_inputs = (run["workload_truth"], [e["data"] for e in events
                                if e["kind"] in ("offered_window", "probe_scheduled")])
            matched[result["pair_id"]].append((result, treatment_inputs))
    output = []
    for pair, treatment in sorted(matched.items()):
        if len(treatment) != 2 or {case[0]["defense_enabled"] for case in treatment} != {False, True}:
            raise ValueError(f"Expected two matched treatments for {pair}")
        (off, baseline), (on, matched_input) = sorted(treatment, key=lambda item: item[0]["defense_enabled"])
        if baseline != matched_input or off["scenario_id"] != on["scenario_id"]:
            raise ValueError(f"Workload or probe schedule differs within {pair}")
        stages = {}
        for name, before in off["stages"].items():
            after = on["stages"][name]
            if (before["start_ns"], before["end_ns"]) != (after["start_ns"], after["end_ns"]):
                raise ValueError(f"Stage observation bounds differ within {pair}")
            differences = {}
            for field, label in (("controller_cpu_pct", "cpu_overhead_pp"), ("controller_rss_bytes", "rss_overhead_bytes")):
                a, b = before[field], after[field]
                complete = a["coverage"] == b["coverage"] == 1
                differences[label] = dict(off_mean=a["mean"], on_mean=b["mean"],
                    off_coverage=a["coverage"], on_coverage=b["coverage"],
                    difference=b["mean"]-a["mean"] if complete else None,
                    status="ok" if complete else "insufficient_paired_coverage")
            stages[name] = differences
        output.append(dict(pair_id=pair, off_run_id=off["run_id"], on_run_id=on["run_id"], stages=stages))
    return output


def analyze(bundle, replay_summary):
    config, digest, evidence = load_bundle(bundle)
    settings = {key: config[key] for key in MEASUREMENT_SETTINGS}
    if (any(type(value) not in (int, float) or not isfinite(value) or value <= 0 for value in settings.values())
            or type(settings["confirm_windows"]) is not int
            or any(settings[key] > 1 for key in ("benign_survival_ratio", "offered_load_min_ratio"))):
        raise ValueError("Invalid fixture measurement policy")
    detections, replay_digest = load_detections(replay_summary, digest, config["thresholds"], evidence)
    results = [evaluate_run(run, rows, events, config, detections[run["run_id"]]) for run, rows, events in evidence]
    return dict(provenance="synthetic", input_manifest_sha256=digest, input_files=config["files"],
                replay_summary_sha256=replay_digest,
                measurement_policy=settings,
                flow_table_capacity_entries=None, runs=results, paired_costs=paired_costs(results, evidence))


def report(summary):
    def timing(result):
        value = result.get("latency_s")
        return f"{value:.3f} s" if value is not None else result["status"].replace("_", " ")

    lines = ["# Synthetic A2/A3 response and cost analysis", "",
             f"All {len(summary['runs'])} runs in this report are synthetic fixtures. Timings and resource values are "
             "calculated from scripted observations. No application or switch response was executed.", "",
             "## Matched fixtures", "",
             "| Fixture | Physical containment | Rule-attributed containment | Recovery after last modeled send | "
             "Benign streams surviving pressure |",
             "|---|---:|---:|---:|---:|"]
    for run in summary["runs"]:
        if run["pair_id"]:
            scope = "cp" if run["scenario_id"] == "A2" else "joint"
            metrics = run["containment"][scope]
            probes = run["stages"]["pressure"]["probes"]
            lines.append(f"| {run['run_id']} | {timing(metrics['physical'])} | {timing(metrics['attributed'])} | "
                         f"{timing(run['recovery'])} | {probes['survived']}/{probes['scheduled_streams']} |")

    lines.extend(["", "| Fixture | Verified actions / requests | Affected streams, timely / scheduled | "
                  "Switch peak table entries |",
                  "|---|---:|---|---|"])
    for run in summary["runs"]:
        if run["pair_id"]:
            actions = run["actions"]
            verified = sum(a["verified_ns"] is not None for a in actions)
            stage = run["stages"]["pressure"]
            streams = stage["probes"]["streams"]
            probe_line = ", ".join(f"{name} {r['timely']}/{r['scheduled']}" for name, r in streams.items())
            peaks = ", ".join(f"{name} {r['table_active_count']['sampled_peak']}"
                              for name, r in stage["switches"].items())
            lines.append(f"| {run['run_id']} | {verified}/{len(actions)} | {probe_line} | {peaks} |")

    lines.extend(["", "## Failure and missing evidence cases", "",
                  "| Fixture | Data-plane attribution | Joint physical containment | Joint attribution | Recovery |",
                  "|---|---:|---:|---:|---:|"])
    cases = {"synthetic-a3-partial-response", "synthetic-a3-offer-underrun", "synthetic-a3-liveness-gap"}
    for run in summary["runs"]:
        if run["run_id"] in cases:
            joint = run["containment"]["joint"]
            lines.append(f"| {run['run_id']} | {timing(run['containment']['dp']['attributed'])} | "
                         f"{timing(joint['physical'])} | {timing(joint['attributed'])} | {timing(run['recovery'])} |")

    lines.extend(["", "A barrier acknowledgement supplies ordering evidence. Exact-rule verification requires a "
                  "complete matching reply. Physical containment uses three consecutive whole pressure bins "
                  "with adequate offered load, liveness and low receiver or Packet-In rates. Crediting a response "
                  "also requires verified rules and increasing matching drop counters. Recovery uses three "
                  "post-pressure bins with all three probe streams meeting the deadline-based delivery criterion, "
                  "no active or unresolved holds, and complete current-epoch absence evidence. The confirmation "
                  "time includes the latest required observation or probe deadline.", "",
                  "## Paired synthetic resource differences during pressure", "",
                  "| Pair | CPU difference (percentage points) | RSS difference (KiB) |",
                  "|---|---:|---:|"])
    for pair in summary["paired_costs"]:
        stage = pair["stages"]["pressure"]
        cpu = stage["cpu_overhead_pp"]["difference"]
        rss = stage["rss_overhead_bytes"]["difference"]
        cpu_display = f"{cpu:+.3f}" if cpu is not None else "unavailable"
        rss_display = f"{rss/1024:+.3f}" if rss is not None else "unavailable"
        lines.append(f"| {pair['pair_id']} | {cpu_display} | {rss_display} |")
    lines.extend(["", "CPU means use interval weights. RSS and table means carry the preceding sample only across "
                  "adjacent valid observations within 1.5 sampling intervals. A paired difference requires full "
                  "coverage in both runs. Table counts use absolute entries because fixture capacity is unknown.", "",
                  "The JSON summary preserves per-bin outcomes, exclusions, censoring bounds, action timing, "
                  "probe denominators and resource coverage. Live attack outcomes and real paired controller "
                  "overhead require separate evidence."])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Synthetic fixture bundle directory")
    parser.add_argument("replay_summary", type=Path, help="Completed detector replay summary.json")
    parser.add_argument("output", type=Path, help="New analysis output directory")
    args = parser.parse_args()
    summary = analyze(args.bundle, args.replay_summary)
    args.output.mkdir()
    for name, content in (("summary.json", json.dumps(summary, allow_nan=False, separators=(",", ":"))+"\n"),
                          ("report.md", report(summary))):
        with (args.output / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    print(f"Evaluated {len(summary['runs'])} synthetic response cases and {len(summary['paired_costs'])} matched pairs "
          f"in {args.output}")


if __name__ == "__main__":
    main()
