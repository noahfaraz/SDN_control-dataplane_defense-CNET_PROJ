"""Compare live benign observations and offline Phase 4 detector replays."""

import argparse
from dataclasses import asdict, fields
from itertools import groupby
import json
from pathlib import Path

from controller.telemetry import FeatureWindow, NS
from lab.calibrate import replay
from lab.dataset import PORTS, _feature, load_windows, write_csv

THRESHOLDS = {
    "original": dict(dp_low_pps=86, dp_high_pps=103, dp_low_bps=852751, dp_high_bps=1015179,
                     cp_low_pps=2, cp_high_pps=3),
    "wide": dict(dp_low_pps=137, dp_high_pps=163, dp_low_bps=1370632, dp_high_bps=1631705,
                 cp_low_pps=5, cp_high_pps=6),
}
FEATURE_NAMES = [field.name for field in fields(FeatureWindow)]


def load_independent(path):
    """Import normalized, already measured native windows with separate labels."""
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in ("run_id", "source", "clock_id", "label_source"):
        if type(data.get(key)) is not str or not data[key].strip():
            raise ValueError(f"Independent trace requires {key}")
    scenario = data.get("scenario_id")
    if scenario not in ("A2", "A3"):
        raise ValueError("Independent replay requires A2 or A3")
    if data.get("purpose") != "calibration":
        raise ValueError("Phase 4 accepts calibration traces only")
    result = []
    for item in data["windows"]:
        feature = item["features"]
        _feature(feature)
        for key in ("dp_ground_truth", "cp_ground_truth"):
            if item[key] is not None and type(item[key]) is not bool:
                raise ValueError(f"Invalid {key}")
        result.append(dict(feature, run_id=data["run_id"], clock_id=data["clock_id"],
                           scenario=scenario, provenance="independent_trace", scored=True,
                           source_provenance={"source": data["source"], "label_source": data["label_source"],
                                              "file": str(path)},
                           gt_data_active=item["dp_ground_truth"], gt_control_active=item["cp_ground_truth"]))
    return checked(result), data["telemetry"]


def checked(windows):
    """Reject empty, duplicate, partial, and differently clocked replay batches."""
    rows = sorted(windows, key=lambda r: (r["cycle_id"], r["dpid"], r["port_no"]))
    if not rows or len({(r["run_id"], r["clock_id"], r["provenance"], r["scenario"]) for r in rows}) != 1:
        raise ValueError("Expected a single run and clock domain")
    for _, group in groupby(rows, key=lambda r: r["cycle_id"]):
        batch = list(group)
        if len(batch) != len(PORTS) or {(r["dpid"], r["port_no"]) for r in batch} != PORTS:
            raise ValueError("Duplicate or incomplete ingress inventory")
    return rows


def overlaps(dp_rows, cp_rows):
    """Match same-clock native intervals without translating their timestamps."""
    pairs = []
    for dp in dp_rows:
        if not (dp["dp_valid"] and dp["alignment_valid"]):
            continue
        for cp in cp_rows:
            if (not (cp["cp_valid"] and cp["alignment_valid"]) or cp["packet_in_count"] == 0
                    or (dp["clock_id"], dp["run_id"], dp["cycle_id"]) !=
                    (cp["clock_id"], cp["run_id"], cp["cycle_id"])
                    or dp["dp_rx_pps"] <= 0):
                continue
            start = max(dp["dp_start_ns"], cp["window_start_ns"])
            stop = min(dp["dp_end_ns"], cp["window_end_ns"])
            if stop > start:
                pairs.append(dict(dp_port=[dp["dpid"], dp["port_no"]], cp_port=[cp["dpid"], cp["port_no"]],
                                  start_ns=start, end_ns=stop,
                                  qualified_overlap=stop-start >= NS//2,
                                  dp_interval_ns=[dp["dp_start_ns"], dp["dp_end_ns"]],
                                  cp_interval_ns=[cp["window_start_ns"], cp["window_end_ns"]]))
    return pairs


def live_run(directory, scenario=None):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest["status"] != "complete" or manifest["purpose"] != "calibration":
        raise ValueError(f"Expected finalized calibration evidence: {directory}")
    config = json.loads((directory / "controller-config.json").read_text(encoding="utf-8"))
    if config["defense_enabled"]:
        raise ValueError("Use defense-disabled observations for detector replay")
    windows = load_windows(directory, manifest)
    context = {"run": manifest["run_id"], "directory": str(directory),
               "clock_id": manifest["clock_id"], "method": "Ryu live observation"}
    events = []
    for line in (directory / "runner.jsonl").read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if (event["event_seq"] != len(events) or event["run_id"] != manifest["run_id"]
                or event["clock_id"] != manifest["clock_id"]):
            raise ValueError("Invalid runner event identity")
        events.append(event)
    if not events or events[-1]["kind"] != "evidence_finalized":
        raise ValueError("Missing runner finalization event")
    context["runner_observations"] = [event for event in events if event["kind"] in
                                     ("workload_start", "workload_stop", "resource_sample")]
    for row in windows:
        row.update(scenario=scenario or row["scenario"], scored=row["label"] == "benign",
                   source_provenance=context)
    if scenario == "A3":
        usable = [row for row in windows if row["scored"]]
        if not overlaps(usable, usable):
            raise ValueError("No documented same-run simultaneous DP and CP observation")
    return checked(windows), config["telemetry"]


def synthetic(scenario):
    """Build explicitly artificial records around the unchanged detector rules."""
    if scenario not in ("A2", "A3"):
        raise ValueError("Synthetic case must be A2 or A3")
    result = []
    for cycle, cp_count in enumerate((1, 20, 20, 1, 1, 1, None, 1)):
        start, stop = cycle * NS, (cycle + 1) * NS
        for dpid, port in sorted(PORTS):
            cp = cp_count if (dpid, port) == (2, 2) else 0
            dp = 250 if scenario == "A3" and cycle in (1, 2) and (dpid, port) == (1, 1) else 1
            feature = FeatureWindow(
                cycle_id=cycle, connection_epoch=1, dpid=dpid, port_no=port,
                window_start_ns=start, window_end_ns=stop,
                dp_start_ns=start, dp_end_ns=stop, rx_packets_delta=dp, rx_bytes_delta=dp*1000,
                dp_rx_pps=dp, dp_rx_bytes_per_s=dp*1000, dp_rx_bps=dp*8000,
                packet_in_count=cp, cp_packet_in_pps=cp, flow_start_ns=None, flow_end_ns=None,
                active_flow_count=None, source_sample_count=0, source_mac_counts=[],
                source_entropy_bits=None, dp_valid=True, cp_valid=cp is not None,
                flow_valid=False, source_valid=False, alignment_valid=cp is not None,
                quality_flags=["fixture_missing_cp"] if cp is None else [],
                average_packets_per_flow=None, average_bytes_per_flow=None,
            )
            result.append(dict(asdict(feature), run_id=f"{scenario}-fixture", clock_id="synthetic",
                               scenario=scenario, provenance="synthetic", scored=True,
                               gt_data_active=None, gt_control_active=None,
                               source_provenance={"method": "deterministic unit fixture"}))
    return result, {}


def _transition(previous, current):
    if current is None or previous is current:
        return None
    if current:
        return "latched" if previous is False else "first_observed_active"
    return "cleared" if previous is True else None


def _combined(cycle, pairs):
    dp_truth = [row for row in cycle if row["gt_data_active"] is True]
    cp_truth = [row for row in cycle if row["gt_control_active"] is True]
    if dp_truth and cp_truth:
        identities = {tuple(pair["dp_port"] + pair["cp_port"]) for pair in pairs
                      if pair["qualified_overlap"]}
        return True if any((d["dpid"], d["port_no"], c["dpid"], c["port_no"]) in identities
                           for d in dp_truth for c in cp_truth) else None
    if all(row["gt_data_active"] is False for row in cycle) or all(
            row["gt_control_active"] is False for row in cycle):
        return False
    return None


def compare_run(windows, telemetry, config_name):
    rates = THRESHOLDS[config_name]
    prior = {}
    rows = []
    episodes = []
    for cycle, decision in replay(checked(windows), rates, telemetry):
        pairs = overlaps(cycle, cycle) if cycle[0]["scenario"] == "A3" else []
        combined = _combined(cycle, pairs)
        joint_event = _transition(prior.get("joint"), decision.joint_alarm)
        if decision.joint_alarm is not None:
            prior["joint"] = decision.joint_alarm
        if joint_event:
            episodes.append(dict(plane="joint", event=joint_event, timestamp_ns=decision.decision_ns))
        decisions = {(d.dpid, d.port_no): d for d in decision.ports}
        for row in cycle:
            key = row["dpid"], row["port_no"]
            port = decisions[key]
            changes = {}
            for plane, state in (("dp", port.dp_alarm), ("cp", port.cp_alarm)):
                token = (*key, plane)
                event = _transition(prior.get(token), state)
                if state is not None:
                    prior[token] = state
                if event:
                    changes[plane] = event
                    episodes.append(dict(plane=plane, event=event, timestamp_ns=decision.decision_ns,
                                         dpid=key[0], port_no=key[1]))
            if joint_event:
                changes["joint"] = joint_event
            rows.append(dict(
                run_id=row["run_id"], scenario_id=row["scenario"], evidence_type=row["provenance"],
                threshold_configuration=config_name, defense_treatment="disabled_replay",
                clock_id=row["clock_id"], cycle_id=row["cycle_id"], connection_epoch=row["connection_epoch"],
                dpid=key[0], in_port=key[1], window_start=row["window_start_ns"], window_end=row["window_end_ns"],
                decision_ns=decision.decision_ns, dp_observation_start=row["dp_start_ns"],
                dp_observation_end=row["dp_end_ns"],
                dp_packet_rate=row["dp_rx_pps"] if row["dp_valid"] else None,
                dp_bit_rate=row["dp_rx_bps"] if row["dp_valid"] else None,
                cp_packet_in_rate=row["cp_packet_in_pps"] if row["cp_valid"] else None,
                packet_in_count=row["packet_in_count"], dp_coverage=int(row["dp_valid"]),
                cp_coverage=int(row["cp_valid"]), scored=row["scored"],
                dp_ground_truth=row["gt_data_active"], cp_ground_truth=row["gt_control_active"],
                combined_ground_truth=combined, detector_dp_alarm=port.dp_alarm,
                detector_cp_alarm=port.cp_alarm, detector_joint_alarm=decision.joint_alarm,
                alarm_transition=changes,
                source_provenance={k: v for k, v in row["source_provenance"].items()
                                   if k != "runner_observations"},
                data_quality=sorted(set(row["quality_flags"]) | set(port.quality_flags)),
                temporal_overlap=pairs, detector_joint_evidence=[asdict(p) for p in decision.joint_evidence],
            ))
    return rows, episodes


def _counts(rows, plane):
    name = f"detector_{plane}_alarm"
    valid = [row for row in rows if row[name] is not None]
    result = dict(usable=len(valid), alarm=sum(row[name] is True for row in valid),
                  missing_pct=100 * (len(rows)-len(valid))/len(rows) if rows else None)
    if rows and rows[0]["evidence_type"] != "synthetic":
        truth = "combined_ground_truth" if plane == "joint" else f"{plane}_ground_truth"
        negatives = [r for r in valid if r[truth] is False]
        result.update(negative_windows=len(negatives), false_alarm_windows=sum(r[name] for r in negatives))
        if rows[0]["evidence_type"] == "independent_trace" and any(r[truth] is True for r in valid):
            known = [r for r in valid if r[truth] is not None]
            tp = sum(r[name] and r[truth] for r in known)
            predicted = sum(r[name] for r in known)
            positives = sum(r[truth] for r in known)
            result.update(precision=tp/predicted if predicted else None, recall=tp/positives,
                          labeled_windows=len(known))
    return result


def summary(rows, events):
    scored = [r for r in rows if r["scored"]]
    # Joint is one network decision per cycle.
    joint = [next(group) for _, group in groupby(scored, key=lambda r: r["cycle_id"])]
    fixture_latencies = {}
    if rows[0]["evidence_type"] == "synthetic":
        # The fixture declares high input in cycles 1 and 2 and low input
        # from cycle 3. These are software timing checks, not live latency.
        for event in events:
            phase = "clearing" if event["event"] == "cleared" else "detection"
            fixture_latencies[f"{event['plane']}_{phase}_s"] = (
                event["timestamp_ns"] - (3 if phase == "clearing" else 1) * NS
            ) / NS
    return dict(run_id=rows[0]["run_id"], scenario_id=rows[0]["scenario_id"],
                evidence_type=rows[0]["evidence_type"], source_provenance=rows[0]["source_provenance"],
                threshold_configuration=rows[0]["threshold_configuration"],
                defense_treatment="disabled_replay", analysis_status="completed",
                dataset_rows=len(rows), scored_port_windows=len(scored),
                simultaneous_observation_cycles=sum(bool(row["temporal_overlap"]) for row in joint),
                qualifying_overlap_cycles=sum(
                    any(pair["qualified_overlap"] for pair in row["temporal_overlap"]) for row in joint),
                observed_packet_ins=sum(r["packet_in_count"] for r in scored
                                       if r["cp_coverage"] and r["packet_in_count"] is not None),
                dp=_counts(scored, "dp"), cp=_counts(scored, "cp"), joint=_counts(joint, "joint"),
                alarm_episodes=sum(e["event"] in ("latched", "first_observed_active") for e in events),
                alarm_transitions=events, detection_latency="NOT MEASURED",
                alarm_clearing_latency="NOT MEASURED", fixture_latency_checks=fixture_latencies,
                mitigation="NOT MEASURED")


def write_report(output, sources):
    rows, summaries = [], []
    identities = set()
    for windows, telemetry in sources:
        for config_name in THRESHOLDS:
            data, events = compare_run(windows, telemetry, config_name)
            first = data[0]
            identity = tuple(first[k] for k in
                             ("run_id", "scenario_id", "evidence_type", "threshold_configuration"))
            if identity in identities:
                raise ValueError(f"Duplicate comparison identity {identity}")
            identities.add(identity)
            rows.extend(data)
            result = summary(data, events)
            result["runner_observations"] = windows[0]["source_provenance"].get("runner_observations", [])
            summaries.append(result)
    output.mkdir()
    write_csv(output / "comparison.csv", rows)
    report = dict(thresholds=THRESHOLDS, threshold_status="provisional", comparisons=summaries,
                  defense_enabled=dict(status="NOT MEASURED", mitigation="NOT MEASURED",
                                       action_requested=None, action_verified=None, action_duration=None,
                                       traffic_before=None, traffic_during=None, legitimate_probe_success=None,
                                       legitimate_traffic_loss=None, recovery=None, forwarding_holds=None),
                  live_cp_attack_validation="unavailable", live_combined_attack_validation="unavailable")
    (output / "summary.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    lines = ["# Phase 4 comparison", "",
             "Counts come from offline decisions. Live rows contain ordinary network traffic. Synthetic rows check software behavior.",
             "", "| Run | Scenario | Evidence | Thresholds | Rows | DP alarms/usable | CP alarms/usable | Joint alarms/usable | Episodes |",
             "|---|---|---|---|---:|---:|---:|---:|---:|"]
    for run in summaries:
        counts = " | ".join(f"{run[p]['alarm']}/{run[p]['usable']}" for p in ("dp", "cp", "joint"))
        lines.append(f"| {run['run_id']} | {run['scenario_id']} | {run['evidence_type']} | "
                     f"{run['threshold_configuration']} | {run['dataset_rows']} | {counts} | {run['alarm_episodes']} |")
    lines += ["", "Thresholds remain provisional. Live attack validation and mitigation outcomes are unavailable.",
              "See summary.json for coverage, false alarms, source details, and transition timestamps."]
    (output / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", type=Path, nargs="+", required=True)
    parser.add_argument("--joint-live", type=Path, help="Existing same-run live DP and CP observation")
    parser.add_argument("--independent", type=Path, nargs="*", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sources = [live_run(path) for path in args.live]
    if args.joint_live:
        sources.append(live_run(args.joint_live, "A3"))
    sources.extend(load_independent(path) for path in args.independent)
    sources.extend(synthetic(scenario) for scenario in ("A2", "A3"))
    write_report(args.output, sources)


if __name__ == "__main__":
    main()
