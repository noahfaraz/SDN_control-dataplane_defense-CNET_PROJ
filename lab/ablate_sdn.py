"""Compare detector components offline on the same saved telemetry batches."""

import argparse
from collections import Counter
from dataclasses import asdict, fields
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path

from controller.telemetry import FeatureWindow, NS, TelemetryConfig
from lab.replay_synthetic import any_alarm, count_window, load_bundle, replay, score_run, window_scores


POLICIES = {
    "unified": ("dp", "cp"),
    "dp_only": ("dp",),
    "cp_only": ("cp",),
    "overlap_1ns": ("dp", "cp"),
}
LABELS = dict(unified="Unified (500 ms)", dp_only="Data plane only", cp_only="Control plane only",
              overlap_1ns="Unified (1 ns)")


def policy_decisions(rows, rates, telemetry, policy):
    planes = POLICIES[policy]
    if len(planes) == 1:
        if planes == ("dp",):
            mask = dict(cp_valid=False, packet_in_count=None, cp_packet_in_pps=None,
                        source_valid=False, source_sample_count=0, source_mac_counts=[], source_entropy_bits=None)
        else:
            mask = dict(dp_valid=False, dp_start_ns=None, dp_end_ns=None, rx_packets_delta=None,
                        rx_bytes_delta=None, dp_rx_pps=None, dp_rx_bytes_per_s=None, dp_rx_bps=None)
        rows = (dict(row, batch=dict(row["batch"], ports=[dict(port, alignment_valid=False, **mask)
                    for port in row["batch"]["ports"]])) for row in rows)
    if policy == "overlap_1ns":
        rates = dict(rates, joint_min_overlap_s=1/NS)
    return list(replay(rows, rates, telemetry))


def network_scores(rows, decisions, planes, missing=0):
    counts = Counter()
    for row, decision in zip(rows, decisions):
        prediction = any_alarm([getattr(decision, plane+"_alarm") for plane in planes])
        count_window(counts, row["network_any_truth"], prediction)
    return window_scores(counts, missing)


def synthetic_case(run, rows, decisions, planes):
    summary, qualification = score_run(run, rows, decisions)
    # Single-plane policies have no joint or disabled-plane output to score.
    scopes = planes + (("joint",) if len(planes) == 2 else ())
    return dict(episodes={scope: summary["episodes"][scope] for scope in scopes},
                windows=dict({scope: summary["windows"][scope] for scope in scopes}, network_any=network_scores(
                    qualification, decisions, planes, len(run["omitted_cycles"]))),
                joint_alarm_cycles=summary["network_timeline"]["joint"]["alarm_cycles"] if "joint" in scopes else None,
                requested_port_windows=sum(len(d.containment_ports) for d in decisions))


def load_benign(path):
    from lab.compare import live_run

    windows, telemetry = live_run(path)
    names = [field.name for field in fields(FeatureWindow)]
    digests = {name: sha256((path / name).read_bytes()).hexdigest() for name in
               ("manifest.json", "controller-config.json", "controller.jsonl", "controller-evidence-status.json", "runner.jsonl")}
    rows = []
    for cycle, group in groupby(windows, key=lambda row: row["cycle_id"]):
        ports = list(group)
        start, end = (ports[0][field] for field in ("window_start_ns", "window_end_ns"))
        if len({port["scored"] for port in ports}) != 1:
            raise ValueError(f"Inconsistent benign labels across ports in {path.name}, cycle {cycle}")
        rows.append(dict(batch=dict(cycle_id=cycle, window_start_ns=start, window_end_ns=end,
                                    ports=[{key: port[key] for key in names} for port in ports], tables=[]),
                         decision_input_ns=end, scored=ports[0]["scored"], network_any_truth=False))
    first = windows[0]
    return (dict(run_id=first["run_id"], scenario_id=first["scenario"], clock_id=first["clock_id"], input_sha256=digests),
            rows, TelemetryConfig(**telemetry))


def read_benign_snapshot(path):
    record = json.loads(path)
    if record["provenance"] != "retained_live_benign" or record["schema_version"] != "sdn-v1":
        raise ValueError("Expected retained benign telemetry snapshot")
    result = []
    for item in record["runs"]:
        if any(type(r["scored"]) is not bool or r["network_any_truth"] is not False for r in item["rows"]):
            raise ValueError("Benign snapshot has invalid ground truth")
        result.append((item["source"], item["rows"], TelemetryConfig(**item["telemetry"])))
    return result


def benign_case(rows, decisions, planes):
    selected = [(row, result) for row, result in zip(rows, decisions) if row["scored"]]
    labels = [row for row, _ in selected]
    outcomes = [result for _, result in selected]
    return dict(windows=dict(network_any=network_scores(labels, outcomes, planes)),
                requested_port_windows=sum(len(d.containment_ports) for d in outcomes))


def group_outcomes(comparisons):
    episodes, false_alarms = {}, []
    for row in comparisons:
        if row["provenance"] == "synthetic":
            for scope, result in row["episodes"].items():
                if result["status"] != "not_applicable":
                    key = row["scenario_id"], row["threshold_configuration"], row["policy"], scope
                    episodes.setdefault(key, Counter())[result["status"]] += 1
        else:
            false_alarms.append(row)
    grouped = [dict(scenario_id=scenario, threshold_configuration=threshold, policy=policy, scope=scope,
                    detected=counts["detected"], missed=counts["missed"], indeterminate=counts["indeterminate"],
                    total=sum(counts.values()))
               for (scenario, threshold, policy, scope), counts in episodes.items()]
    return grouped, false_alarms


def render(summary, benign_rows):
    lines = ["# Offline detector ablation", "",
             "Each policy replays the same saved windows in the same order from fresh state. Data-plane-only and "
             "control-plane-only remove the other signal before calling the detector. The relaxed-overlap policy "
             "keeps both signals and changes only the minimum evidence intersection from 500 ms to 1 ns. "
             "The other thresholds and the hysteresis settings are shared.", "",
             "The synthetic comparison uses defense-off input, which excludes scripted response effects. Retained "
             "ordinary traffic was captured earlier and is replayed offline. Labels are used for scoring.", "",
             "## Synthetic pressure episodes", "",
             "| Scenario | Thresholds | Policy | Scope | Detected | Missed | Indeterminate | Total |",
             "|---|---|---|---|---:|---:|---:|---:|"]
    for row in summary["episodes"]:
        lines.append("| {scenario_id} | {threshold_configuration} | {label} | {scope} | {detected} | {missed} | "
                     "{indeterminate} | {total} |".format(label=LABELS[row["policy"]], **row))
    lines.extend(["", "A disabled signal or unsupported joint output has no episode score for that policy. "
                  "The disjoint A3 case has no joint episode. An unavailable prediction contributes to an "
                  "indeterminate outcome when there is no qualified detection.", "",
                  "## False alarms on retained benign traffic", "",
                  "| Run | Thresholds | Policy | Alarmed / scored network cycles | Unavailable / expected cycles |",
                  "|---|---|---|---:|---:|"])
    for row in benign_rows:
        counts = row["windows"]["network_any"]
        lines.append(f"| {row['run_id']} | {row['threshold_configuration']} | {LABELS[row['policy']]} | "
                     f"{counts['fp']}/{counts['scored']} | {counts['expected']-counts['scored']}/{counts['expected']} |")
    lines.extend(["", "A network alarm is any alarm from the enabled signals. The denominator is the number of "
                  "ordinary cycles with a known network decision. The wider threshold set used `a1-check` during "
                  "fitting. That run is an in-sample check for that set.", "",
                  "Candidate port windows count the detector's requested targets. This replay measures no rule "
                  "installation, traffic delivery change, or mitigation cost for a modified policy."])
    return "\n".join(lines)+"\n"


def run(bundle, output, benign=(), benign_snapshot=None):
    manifest, digest, evidence = load_bundle(bundle)
    telemetry = TelemetryConfig(**manifest["telemetry"])
    synthetic = [(run, rows) for run, rows, _ in evidence if not run["defense_enabled"]]
    snapshot_bytes = None
    if benign_snapshot is None:
        benign = [load_benign(path) for path in benign]
        if benign:
            snapshot = dict(schema_version="sdn-v1", provenance="retained_live_benign", runs=[
                dict(source=source, rows=rows, telemetry=asdict(config)) for source, rows, config in benign])
            snapshot_bytes = (json.dumps(snapshot, allow_nan=False, separators=(",", ":"))+"\n").encode("utf-8")
    else:
        snapshot_bytes = benign_snapshot.read_bytes()
        benign = read_benign_snapshot(snapshot_bytes)
    comparisons = []
    for name, rates in manifest["thresholds"].items():
        for policy, planes in POLICIES.items():
            common = dict(threshold_configuration=name, policy=policy, enabled_planes=planes)
            for src, rows in synthetic:
                decisions = policy_decisions(rows, rates, telemetry, policy)
                identity = {k: src[k] for k in ("run_id", "scenario_id", "clock_id")}
                comparisons.append(dict(common, **identity, provenance="synthetic",
                                        **synthetic_case(src, rows, decisions, planes)))
            for src, rows, config in benign:
                decisions = policy_decisions(rows, rates, config, policy)
                comparisons.append(dict(common, **src, provenance="retained_live_benign",
                                        **benign_case(rows, decisions, planes)))
    episodes, false_alarms = group_outcomes(comparisons)
    summary = dict(input_manifest_sha256=digest, thresholds=manifest["thresholds"], threshold_status="provisional",
                   benign_snapshot_sha256=sha256(snapshot_bytes).hexdigest() if snapshot_bytes is not None else None,
                   synthetic_runs=len(synthetic), retained_benign_runs=len(benign), comparisons=comparisons,
                   episodes=episodes)
    output.mkdir()
    for name, value in (("summary.json", json.dumps(summary, allow_nan=False, separators=(",", ":"))+"\n"),
                        ("report.md", render(summary, false_alarms))):
        with (output / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(value)
    if snapshot_bytes is not None and benign_snapshot is None:
        with (output / "benign-inputs.json").open("xb") as stream:
            stream.write(snapshot_bytes)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("output", type=Path, help="New output directory")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--benign", type=Path, nargs="+", default=[], help="Finalized saved benign run directories")
    group.add_argument("--benign-snapshot", type=Path, help="Exported benign-inputs.json from an earlier ablation")
    args = parser.parse_args()
    result = run(args.bundle, args.output, args.benign, args.benign_snapshot)
    print(f"Compared {len(result['comparisons'])} saved run/policy/threshold combinations")


if __name__ == "__main__":
    main()
