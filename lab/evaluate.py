"""Phase 5 offline evaluation of retained evidence and benign mitigation probes."""

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path

from lab.compare import THRESHOLDS, compare_run, live_run, synthetic
from lab.verify_telemetry import load_complete_evidence


NS = 10**9
STATUS = "NOT MEASURED"


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write_csv(path, rows):
    names = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=names)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(value, allow_nan=False) if isinstance(value, (dict, list, bool))
                             else value for key, value in row.items()})


def _series(rows, plane):
    streams = defaultdict(list)
    seen = set()
    for row in rows:
        if not row["scored"]:
            continue
        if plane == "joint":
            if row["cycle_id"] in seen:
                continue
            seen.add(row["cycle_id"])
            identity = "network"
        else:
            identity = f"s{row['dpid']}/{row['in_port']}@{row['connection_epoch']}"
        streams[identity].append(row)
    return streams


def episodes(rows, plane):
    """Measure transitions on observed decisions, censoring gaps and run ends."""
    alarm = f"detector_{plane}_alarm"
    result = []
    for identity, stream in _series(rows, plane).items():
        active = previous = None
        for row in stream:
            stamp = row["decision_ns"]
            state = row[alarm]
            adjacent = previous is not None and row["cycle_id"] == previous["cycle_id"] + 1
            if active and (not adjacent or state is None):
                active.update(observed_until_ns=previous["decision_ns"], clear_ns=None,
                              duration_lower_bound_s=(previous["decision_ns"]-active["first_alarm_ns"])/NS,
                              outcome="right_censored")
                result.append(active)
                active = None
            if state is True and active is None:
                active = dict(plane=plane, scope=identity, first_alarm_ns=stamp,
                              onset_observed=adjacent and previous[alarm] is False)
            if state is False and active:
                active.update(observed_until_ns=stamp, clear_ns=stamp,
                              duration_lower_bound_s=(stamp-active["first_alarm_ns"])/NS,
                              outcome="observed_clear")
                result.append(active)
                active = None
            previous = row
        if active:
            active.update(observed_until_ns=previous["decision_ns"], clear_ns=None,
                          duration_lower_bound_s=(previous["decision_ns"]-active["first_alarm_ns"])/NS,
                          outcome="right_censored")
            result.append(active)
    return result


def threshold_rows(rows):
    first = rows[0]
    labels = {"a0-fit": "fitting_benign", "a0-check": "held_out_benign",
              "a1-check": "in_sample_benign" if first["threshold_configuration"] == "wide"
              else "held_out_benign"}
    calibration_role = ("synthetic_regression" if first["evidence_type"] == "synthetic"
                        else labels.get(first["run_id"], "benign_observation"))
    keys = ("run_id", "scenario_id", "evidence_type", "threshold_configuration", "source_provenance")
    base = {key: first[key] for key in keys}
    result = []
    fixture_planes = {"A2": {"cp"}, "A3": {"dp", "cp", "joint"}}
    for plane in ("dp", "cp", "joint"):
        alarm = f"detector_{plane}_alarm"
        flat = [row for stream in _series(rows, plane).values() for row in stream]
        usable = [row for row in flat if row[alarm] is not None]
        detected = episodes(rows, plane)
        truth = "combined_ground_truth" if plane == "joint" else f"{plane}_ground_truth"
        benign = [row for row in usable if row[truth] is False and calibration_role != "synthetic_regression"]
        timed_fixture = (calibration_role == "synthetic_regression"
                         and plane in fixture_planes.get(first["scenario_id"], set()))
        latches = [e for e in detected if e["onset_observed"]]
        detection_latency = ((latches[0]["first_alarm_ns"] - NS) / NS
                             if timed_fixture and latches else None)
        clear = next((e["clear_ns"] for e in latches if e["clear_ns"] is not None), None)
        clearing_latency = ((clear - 3 * NS) / NS if timed_fixture and clear is not None else None)
        result.append(dict(
            base, plane=plane, calibration_role=calibration_role, windows=len(flat),
            usable_windows=len(usable), missing_or_invalid_windows=len(flat)-len(usable),
            alarm_windows=sum(row[alarm] for row in usable),
            benign_usable_windows=len(benign), benign_alarm_windows=sum(row[alarm] for row in benign),
            observed_latches=len(latches), observed_clears=sum(e["clear_ns"] is not None for e in detected),
            censored_segments=sum(e["outcome"] == "right_censored" for e in detected),
            fixture_detection_latency_s=detection_latency, fixture_clearing_latency_s=clearing_latency,
            episodes=detected,
        ))
    return result


def _probes(directory, source):
    sent = [json.loads(line) for line in (directory / f"{source}.jsonl").read_text().splitlines()]
    received = [json.loads(line) for line in (directory / "receive.jsonl").read_text().splitlines()]
    if not sent or any(row["source"] != sent[0]["source"] or type(row["ns"]) is not int
                       for row in sent):
        raise ValueError("Missing or inconsistent sent probes")
    if any(a["ns"] >= b["ns"] for a, b in zip(sent, sent[1:])):
        raise ValueError("Nonmonotonic probe timestamps")
    receipts = {}
    for row in received:
        if row.get("source") == sent[0]["source"]:
            if row["seq"] in receipts:
                raise ValueError("Duplicate received probe")
            receipts[row["seq"]] = row["ns"]
    if [row["seq"] for row in sent] != list(range(len(sent))) or set(receipts) - {row["seq"] for row in sent}:
        raise ValueError("Invalid probe sequence")
    if any(row["seq"] in receipts and receipts[row["seq"]] < row["ns"] for row in sent):
        raise ValueError("Probe arrived before its send timestamp")
    return [dict(row, received_ns=receipts.get(row["seq"])) for row in sent]


def mitigation_rows(directory):
    manifest = _json(directory / "manifest.json")
    if (manifest["status"] != "complete" or manifest["run_id"] != directory.name
            or manifest["purpose"] != "benign_mitigation_verification"
            or manifest["provenance"] != "live_benign_probes"):
        raise ValueError(f"Incomplete run {directory}")
    records = load_complete_evidence(directory)
    if any(e["clock_id"] != manifest["clock_id"] for e in records):
        raise ValueError("Probe/controller clock mismatch")
    enabled = manifest["config"]["defense_enabled"]
    actions = defaultdict(list)
    for record in records:
        if record["kind"] == "mitigation":
            actions[record["data"]["action_id"]].append(record["data"])
    if not enabled and actions:
        raise ValueError("Disabled control unexpectedly produced mitigation")
    probes = {source: _probes(directory, source) for source in ("h1", "h3")}
    base = dict(run_id=directory.name, evidence_type="live_benign_diagnostic",
                source_provenance=str(directory), defense_enabled=enabled)
    reconnect = [e["data"] for e in records if e["kind"] == "datapath_state"]
    links = [e["data"] for e in records if e["kind"] == "mitigation_recovery"
             and e["data"]["status"] == "confirmed_empty"]
    base.update(reconnected=any(e["state"] == "connected" and e["connection_epoch"] > 1 for e in reconnect),
                reconnect_inventory_confirmed=any(e["connection_epoch"] > 1 for e in links))
    if not actions:
        return [dict(base, source=source, stage="whole_probe_session", requested=False, verified=False,
                     sent=len(rows), received=sum(r["received_ns"] is not None for r in rows))
                for source, rows in probes.items()]
    result = []
    for action, events in actions.items():
        milestones = {e["status"]: e["event_ns"] for e in events}
        request, barrier, verified = (milestones.get(name) for name in ("sent", "barrier_ack", "verified"))
        removal = milestones.get("removed", milestones.get("absent"))
        common = dict(base, action_id=action, dpid=events[0]["dpid"], in_port=events[0]["port_no"],
                      requested_ns=request, barrier_ns=barrier, verified_ns=verified, removed_ns=removal,
                      requested=request is not None, verified=verified is not None,
                      statuses=[e["status"] for e in events],
                      verified_to_removal_s=(removal-verified)/NS if removal and verified else None)
        if not (request and barrier and verified and removal and request <= barrier <= verified < removal):
            result.append(dict(common, stage="incomplete_lifecycle"))
            continue
        other_requests = [e["event_ns"] for other, items in actions.items() if other != action
                          for e in items if e["status"] == "sent"]
        previous_removal = max((e["event_ns"] for other, items in actions.items() if other != action
                                for e in items if e["status"] in ("removed", "absent")
                                and e["event_ns"] < request), default=0)
        next_request = min((stamp for stamp in other_requests if stamp >= removal), default=float("inf"))
        for source, rows in probes.items():
            after = [r for r in rows if removal <= r["ns"] < next_request
                     and r["received_ns"] is not None and r["received_ns"] < next_request]
            first_success = min((r["received_ns"] for r in after), default=None)
            stages = {
                "before_request": [r for r in rows if previous_removal <= r["ns"] < request],
                "request_to_verification": [r for r in rows if request <= r["ns"] < verified],
                "verified_active": [r for r in rows if verified <= r["ns"] < removal],
                "after_removal_before_next_request": [r for r in rows if removal <= r["ns"] < next_request],
            }
            for stage, items in stages.items():
                received = sum(r["received_ns"] is not None for r in items)
                result.append(dict(common, source=source, stage=stage, sent=len(items),
                                   received=received, lost=len(items)-received,
                                   recovery_to_first_confirmed_probe_s=(first_success-removal)/NS
                                   if stage == "after_removal_before_next_request" and first_success is not None else None))
    return result


def table_counts(samples, start, stop):
    """Summarize each statistic over its own estimated sample timestamps."""
    result = {}
    for field, valid, stamp in (
        ("table_active_count", "table_valid", "sample_ns"),
        ("mitigation_flow_count", "flow_valid", "flow_sample_ns"),
    ):
        values = [row[field] for row in samples if row[valid] is True
                  and type(row[stamp]) is int and start <= row[stamp] < stop
                  and type(row[field]) is int and row[field] >= 0]
        result[field] = dict(samples=len(values), minimum=min(values, default=None),
                             maximum=max(values, default=None))
    return result


def diagnostic_costs(directory, impact):
    records = load_complete_evidence(directory)
    probes = {source: _probes(directory, source) for source in ("h1", "h3")}
    first_send = min(rows[0]["ns"] for rows in probes.values())
    last_send = max(rows[-1]["ns"] for rows in probes.values())
    tables = defaultdict(list)
    for event in records:
        if event["kind"] == "table_sample":
            row = event["data"]
            tables[row["dpid"], row["table_id"], row["connection_epoch"]].append(row)
    enabled = impact[0]["defense_enabled"]
    actions = {row["action_id"]: row for row in impact if "action_id" in row}
    results, issues = [], []
    complete = sorted((row for row in actions.values() if row["stage"] != "incomplete_lifecycle"),
                      key=lambda row: row["requested_ns"])
    if enabled and not complete:
        issues.append("Enabled diagnostic recorded no verified and removed action.")
    if len(complete) < len(actions):
        issues.append("At least one action has an incomplete lifecycle.")
    if any(a["removed_ns"] > b["requested_ns"] for a, b in zip(complete, complete[1:])):
        issues.append("Actions overlap. Stage probe counts may include the same probes.")
    if not issues:
        for row in complete:
            request, barrier = row["requested_ns"], row["barrier_ns"]
            verified, removed = row["verified_ns"], row["removed_ns"]
            action_tables = [dict(dpid=dpid, table_id=table, connection_epoch=epoch,
                                  **table_counts(samples, verified, removed))
                             for (dpid, table, epoch), samples in sorted(tables.items())]
            results.append(dict(action_id=row["action_id"], dpid=row["dpid"], in_port=row["in_port"],
                                request_to_barrier_ms=(barrier-request)/10**6,
                                request_to_verification_ms=(verified-request)/10**6,
                                verified_to_removal_s=(removed-verified)/NS,
                                table_counts_while_verified=action_tables))
    return dict(run_id=directory.name, defense_enabled=enabled, controller_events=len(records),
                probe_totals={source: dict(sent=len(rows), received=sum(r["received_ns"] is not None
                                                                       for r in rows))
                              for source, rows in probes.items()},
                table_counts_during_probe_sends=[
                    dict(dpid=dpid, table_id=table, connection_epoch=epoch,
                         **table_counts(samples, first_send, last_send+1))
                    for (dpid, table, epoch), samples in sorted(tables.items())
                ], actions=results, issues=issues, paired_process_overhead=STATUS,
                table_occupancy_percentage=STATUS)


def run(output, retained, observed, mitigation):
    sources = [live_run(retained / name) for name in ("a0-fit", "a0-check", "a1-check")]
    sources.extend([live_run(observed), live_run(observed, "A3"), synthetic("A2"), synthetic("A3")])
    comparison, windows = [], []
    for rows, telemetry in sources:
        for name in THRESHOLDS:
            data, _ = compare_run(rows, telemetry, name)
            comparison.extend(threshold_rows(data))
            windows.extend(data)
    impact, costs = [], []
    for path in mitigation:
        rows = mitigation_rows(path)
        impact.extend(rows)
        costs.append(diagnostic_costs(path, rows))
    output.mkdir()
    _write_csv(output / "threshold_comparison.csv", comparison)
    _write_csv(output / "detector_evaluation.csv", windows)
    _write_csv(output / "mitigation_evaluation.csv", impact)
    report = dict(threshold_status="provisional", thresholds=THRESHOLDS, comparison=comparison,
                  mitigation=impact, benign_diagnostic_costs=costs,
                  live_attack_detection=STATUS, live_attack_mitigation=STATUS,
                  precision_recall=STATUS)
    (output / "summary.json").write_text(json.dumps(report, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    lines = ["# Phase 5 evaluation", "",
             "Both threshold sets are provisional. A3 live reuses A2 observations. Synthetic rows test detector logic.",
             "", "| Run | Scenario | Evidence | Set | Role | Plane | Alarms / usable | Missing | Latches / clears |",
             "|---|---|---|---|---|---|---:|---:|---:|"]
    for row in comparison:
        lines.append("| {run_id} | {scenario_id} | {evidence_type} | {threshold_configuration} | "
                     "{calibration_role} | {plane} | {alarm_windows}/{usable_windows} | "
                     "{missing_or_invalid_windows} | {observed_latches}/{observed_clears} |".format(**row))
    lines.extend(["", "Episode times and censoring are in the summary and threshold CSV.",
                  "", "## Benign mitigation diagnostic", "",
                  "| Run | Action | Source | Stage | Received / sent | Time to first received probe after removal (s) |",
                  "|---|---|---|---|---:|---:|"])
    for row in impact:
        recovery = row.get("recovery_to_first_confirmed_probe_s")
        shown = f"{recovery:.3f}" if recovery is not None else ""
        lines.append(f"| {row['run_id']} | {row.get('action_id', '')} | {row.get('source', '')} | "
                     f"{row['stage']} | {row.get('received', '')}/{row.get('sent', '')} | {shown} |")
    lines.extend(["", "Diagnostic thresholds intentionally exercise the existing mitigation on ordinary probes.",
                  "The verification and removal timestamps bound an observed rule lifecycle.",
                  "Recovery is the first received probe sent after removal and before any further request. "
                  "The per-action intervals between removals and subsequent requests can appear next to both actions.",
                  "Live attack detection, attack mitigation and attack classification metrics were not measured."])
    lines.extend(["", "## Response costs from finalized benign evidence", "",
                  "| Run | Controller events | h1 received / sent | h3 received / sent |",
                  "|---|---:|---:|---:|"])
    for run_cost in costs:
        h1, h3 = (run_cost["probe_totals"][host] for host in ("h1", "h3"))
        lines.append(f"| {run_cost['run_id']} | {run_cost['controller_events']} | "
                     f"{h1['received']}/{h1['sent']} | {h3['received']}/{h3['sent']} |")
    lines.extend(["", "| Run | Rule | Request to barrier (ms) | Request to verified (ms) | Verified to removal (s) |",
                  "|---|---|---:|---:|---:|"])
    for run_cost in costs:
        for action in run_cost["actions"]:
            lines.append(f"| {run_cost['run_id']} | {action['action_id']} | {action['request_to_barrier_ms']:.3f} | "
                         f"{action['request_to_verification_ms']:.3f} | {action['verified_to_removal_s']:.3f} |")
    lines.extend(["", "| Run or rule | Switch / epoch | Active table-0 entries (n) | Mitigation entries (n) |",
                  "|---|---|---:|---:|"])
    for run_cost in costs:
        intervals = [(run_cost["run_id"], run_cost["table_counts_during_probe_sends"])]
        intervals.extend((a["action_id"], a["table_counts_while_verified"]) for a in run_cost["actions"])
        for interval, counts in intervals:
            for row in counts:
                shown = []
                for field in ("table_active_count", "mitigation_flow_count"):
                    data = row[field]
                    shown.append(f"{data['minimum']}–{data['maximum']} ({data['samples']})"
                                 if data["samples"] else "Unavailable (0)")
                lines.append(f"| {interval} | s{row['dpid']} / {row['connection_epoch']} | "
                             f"{shown[0]} | {shown[1]} |")
    for run_cost in costs:
        lines.extend(f"\n- {run_cost['run_id']}. {issue}" for issue in run_cost["issues"])
    lines.extend(["", "The session uses the first through last probe send. Rule intervals run from verification "
                  "up to removal. Table and flow statistics use their separate estimated sample times. "
                  "Counts are sampled ranges. Table occupancy percentage needs a verified capacity denominator. "
                  "The retained diagnostic pair has no process samples for a CPU or RSS comparison."])
    (output / "report.md").write_text("\n".join(lines)+"\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retained", type=Path, required=True)
    parser.add_argument("--observed", type=Path, required=True)
    parser.add_argument("--mitigation", type=Path, nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.output, args.retained, args.observed, args.mitigation)


if __name__ == "__main__":
    main()
