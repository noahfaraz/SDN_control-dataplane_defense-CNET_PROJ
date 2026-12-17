"""Replay the A2/A3 fixture bundle through the unchanged batch detector."""

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path

from controller.defense import HOST_PORTS, ThresholdConfig, UnifiedDefense
from controller.telemetry import FeatureWindow, NS, TableSample, TelemetryBatch, TelemetryConfig
from lab.synthetic_telemetry import SCHEMA, verify_structure


PLANES = ("dp", "cp", "joint")
SCOPES = PLANES + ("network_any",)


def load_bundle(directory):
    manifest_data = (directory / "manifest.json").read_bytes()
    manifest = json.loads(manifest_data)
    if (manifest.get("schema_version"), manifest.get("provenance"), manifest.get("purpose")) != (
            SCHEMA, "synthetic", "offline_fixture_validation"):
        raise ValueError("Expected an sdn-synthetic-v1 fixture bundle")

    reference = Path(__file__).resolve().parents[1] / "results/phase5-retained-recheck/summary.json"
    provisional = json.loads(reference.read_bytes())["thresholds"]
    if manifest["threshold_status"] != "provisional" or manifest["thresholds"] != provisional:
        raise ValueError("Fixture thresholds differ from the retained provisional settings")
    for rates in provisional.values():
        config = ThresholdConfig(**rates)
        for field in ("trigger_windows", "clear_windows", "joint_min_overlap_s"):
            if manifest[field] != getattr(config, field):
                raise ValueError(f"Unexpected fixture detector setting: {field}")

    groups = {}
    for name in ("telemetry.jsonl", "observations.jsonl"):
        data = (directory / name).read_bytes()
        spec = manifest["files"][name]
        if sha256(data).hexdigest() != spec["sha256"]:
            raise ValueError(f"Fixture digest does not match: {name}")
        lines = data.splitlines()
        if len(lines) != spec["rows"]:
            raise ValueError(f"Fixture record count does not match: {name}")
        by_run = defaultdict(list)
        for line in lines:
            row = json.loads(line)
            by_run[row["run_id"]].append(row)
        groups[name] = by_run

    runs = manifest["runs"]
    run_ids = {run["run_id"] for run in runs}
    if (len(run_ids) != len(runs) or len({run["clock_id"] for run in runs}) != len(runs)
            or any(set(group) != run_ids for group in groups.values())):
        raise ValueError("Fixture run IDs or clock domains do not match the manifest")
    evidence = []
    for run in runs:
        rid = run["run_id"]
        if (run["provenance"] != "synthetic" or run["schema_version"] != SCHEMA
                or run["scenario_id"] not in ("A2", "A3") or type(run["defense_enabled"]) is not bool):
            raise ValueError(f"Invalid synthetic run metadata: {rid}")
        windows, events = groups["telemetry.jsonl"][rid], groups["observations.jsonl"][rid]
        verify_structure(run, windows, events)
        evidence.append((run, windows, events))
    return manifest, sha256(manifest_data).hexdigest(), evidence


def replay(rows, rates, telemetry):
    detector = UnifiedDefense(ThresholdConfig(**rates), telemetry, tuple(sorted(HOST_PORTS)))
    for row in rows:
        batch = row["batch"]
        ports = tuple(FeatureWindow(**feature) for feature in batch["ports"])
        tables = tuple(TableSample(**sample) for sample in batch["tables"])
        inputs = TelemetryBatch(batch["cycle_id"], batch["window_start_ns"], batch["window_end_ns"], ports, tables)
        yield detector.evaluate(inputs, row["decision_input_ns"])


def rate(numerator, denominator):
    return numerator / denominator if denominator else None


def count_window(counts, truth, prediction, supported=True):
    if truth is None:
        counts["truth_unknown"] += 1
    elif not supported:
        counts["unsupported_positive"] += 1
    elif prediction is None:
        counts["unknown_positive" if truth else "unknown_negative"] += 1
    else:
        counts[{(True, True): "tp", (True, False): "fn",
                (False, True): "fp", (False, False): "tn"}[truth, prediction]] += 1


def window_scores(counts, missing):
    tp, tn, fp, fn = (counts[key] for key in ("tp", "tn", "fp", "fn"))
    scored = tp + tn + fp + fn
    expected = sum(counts.values()) + missing
    excluded = {key: counts[key] for key in ("truth_unknown", "unsupported_positive",
                                             "unknown_positive", "unknown_negative")}
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, expected=expected, scored=scored, missing_batch=missing,
                **excluded, scoring_coverage=rate(scored, expected),
                precision=rate(tp, tp+fp), recall=rate(tp, tp+fn),
                false_positive_rate=rate(fp, fp+tn), f1=rate(2*tp, 2*tp+fp+fn))


def any_alarm(states):
    return True if True in states else None if None in states else False


def joint_support(ports, overlap, targets):
    """Require the two labeled sources' valid support inside the scripted overlap."""
    if not overlap:
        return False
    dp, cp = (ports[targets[plane]] for plane in ("dp", "cp"))
    return (dp["alignment_valid"] and cp["alignment_valid"]
            and overlap["start_ns"] <= min(dp["dp_start_ns"], cp["window_start_ns"])
            and max(dp["dp_end_ns"], cp["window_end_ns"]) <= overlap["end_ns"])


def episode(run, bounds, observations, decision_offset_ns):
    """Score the first qualified alarm inside one scripted pressure interval."""
    if bounds is None:
        return dict(status="not_applicable", first_cycle_id=None, detection_latency_s=None)

    start, end = bounds
    candidates = [(cycle, now, state) for cycle, now, state in observations if start <= now < end]
    early, late = run["observation_start_ns"], run["observation_end_ns"]
    missing = 0
    for cycle in run["omitted_cycles"]:
        bin_start, bin_end = early + cycle*NS, early + (cycle+1)*NS
        missing += int(start <= bin_start and bin_end+decision_offset_ns < end)
    known = [(cycle, now, state) for cycle, now, state in candidates if state is not None]
    unavailable = len(candidates) - len(known)
    detected = next(((cycle, now) for cycle, now, state in known if state), None)
    if detected is None:
        status = "indeterminate" if missing or unavailable or not known else "missed"
    else:
        status = "detected"
    return dict(status=status, onset_ns=start, stop_exclusive_ns=end,
                observation_deadline_ns=min(end, late), first_cycle_id=detected[0] if detected else None,
                first_decision_ns=detected[1] if detected else None,
                detection_latency_s=(detected[1]-start)/NS if detected else None,
                latency_status="observed" if detected else "right_censored",
                last_usable_decision_ns=known[-1][1] if known else None,
                usable_windows=len(known), unavailable_windows=unavailable, missing_batch_windows=missing)


def score_run(run, rows, decisions):
    loads = {item["plane"]: item for item in run["workload_truth"]}
    targets = {plane: tuple(load["port"]) for plane, load in loads.items()}
    intervals = {plane: (load["first_send_ns"], load["last_send_ns"]+1) for plane, load in loads.items()}
    overlap = run["truth_joint_overlap"]
    if overlap:
        intervals["joint"] = overlap["start_ns"], overlap["end_ns"]

    counts = {scope: Counter() for scope in SCOPES}
    observations = {plane: [] for plane in PLANES}
    timeline = {plane: dict(alarm_cycles=[], unknown_cycles=[], observed_clear_cycles=[]) for plane in PLANES}
    previous = None
    missing = len(run["omitted_cycles"])
    planned = run["planned_cycles"]
    offset = rows[0]["decision_input_ns"] - rows[0]["batch"]["window_end_ns"]
    records = []
    for row, decision in zip(rows, decisions):
        cycle, now = decision.cycle_id, decision.decision_ns
        truth = row["truth"]
        labels = {(p["dpid"], p["port_no"]): p for p in truth["ports"]}
        ports = {(p["dpid"], p["port_no"]): p for p in row["batch"]["ports"]}
        states = dict(dp=decision.dp_alarm, cp=decision.cp_alarm, joint=decision.joint_alarm)
        for port in decision.ports:
            key = port.dpid, port.port_no
            for plane in ("dp", "cp"):
                label = labels[key][f"{plane}_ground_truth"]
                alarm, high = getattr(port, f"{plane}_alarm"), getattr(port, f"{plane}_high")
                count_window(counts[plane], label, alarm)
                if key == targets.get(plane) and label is True:
                    observations[plane].append((cycle, now, None if alarm is None else alarm and high))

        joint_truth = truth["network_joint"]
        supported = joint_truth is not True or joint_support(ports, overlap, targets)
        joint_prediction = decision.joint_alarm
        if joint_truth is True and supported and joint_prediction is True:
            joint_prediction = any(pair.dp_port == targets["dp"] and pair.cp_port == targets["cp"]
                                   for pair in decision.joint_evidence)
        count_window(counts["joint"], joint_truth, joint_prediction, supported)
        if joint_truth is True:
            observations["joint"].append((cycle, now, joint_prediction if supported else None))

        any_truth = any_alarm([label[f"{plane}_ground_truth"] for label in labels.values()
                               for plane in ("dp", "cp")])
        count_window(counts["network_any"], any_truth, any_alarm([states["dp"], states["cp"]]))

        epochs = tuple((p.dpid, p.port_no, p.connection_epoch) for p in decision.ports)
        continuous = previous is not None and cycle == previous[0]+1 and epochs == previous[1]
        for plane, state in states.items():
            if state is True:
                timeline[plane]["alarm_cycles"].append(cycle)
            elif state is None:
                timeline[plane]["unknown_cycles"].append(cycle)
            elif continuous and previous[2][plane] is True:
                timeline[plane]["observed_clear_cycles"].append(cycle)
        previous = cycle, epochs, states
        records.append(dict(joint_truth_support=supported if joint_truth is True else None,
                            joint_scored_prediction=joint_prediction if supported and joint_truth is not None else None,
                            network_any_truth=any_truth))

    windows = {scope: window_scores(values, missing*len(HOST_PORTS) if scope in ("dp", "cp") else missing)
               for scope, values in counts.items()}
    if windows["joint"]["expected"] != planned or windows["dp"]["expected"] != planned*len(HOST_PORTS):
        raise ValueError(f"Incomplete decision accounting: {run['run_id']}")
    episodes = {plane: episode(run, intervals.get(plane), observations[plane], offset) for plane in PLANES}
    return dict(windows=windows, episodes=episodes, network_timeline=timeline), records


def pair_checks(evidence, decisions, config_names):
    pairs = defaultdict(list)
    for run, rows, events in evidence:
        if run["pair_id"]:
            pairs[run["pair_id"]].append((run, rows, events))
    result = []
    for pair, cases in sorted(pairs.items()):
        if len(cases) != 2 or {item[0]["defense_enabled"] for item in cases} != {False, True}:
            raise ValueError(f"Fixture pair requires an off run and an on run: {pair}")
        (off, off_rows, _), (on, on_rows, events) = sorted(cases, key=lambda item: item[0]["defense_enabled"])
        first_request = min(event["event_ns"] for event in events
                            if event["kind"] == "mitigation" and event["data"]["status"] == "sent")
        earlier_off = [row["batch"] for row in off_rows if row["decision_input_ns"] < first_request]
        earlier_on = [row["batch"] for row in on_rows if row["decision_input_ns"] < first_request]
        if not earlier_off or earlier_off != earlier_on:
            raise ValueError(f"Pre-intervention inputs differ within {pair}")
        for name in config_names:
            left, right = ([d for d in decisions[run["run_id"], name] if d.decision_ns < first_request]
                           for run in (off, on))
            equal = left == right and len(left) == len(earlier_off)
            result.append(dict(pair_id=pair, threshold_configuration=name, off_run_id=off["run_id"],
                               on_run_id=on["run_id"], first_scripted_request_ns=first_request,
                               compared_decisions=len(left), identical=equal))
    return result


def fixture_totals(comparisons):
    families = defaultdict(Counter)
    for item in comparisons:
        for plane, outcome in item["episodes"].items():
            if outcome["status"] != "not_applicable":
                key = item["scenario_id"], item["defense_enabled"], item["threshold_configuration"], plane
                families[key][outcome["status"]] += 1
    return [dict(scenario_id=scenario, defense_enabled=defense, threshold_configuration=name, plane=plane,
                 detected=outcomes["detected"], missed=outcomes["missed"],
                 indeterminate=outcomes["indeterminate"], total=sum(outcomes.values()),
                 detection_lower_bound=outcomes["detected"]/sum(outcomes.values()))
            for (scenario, defense, name, plane), outcomes in sorted(families.items())]


def report(summary):
    def outcome(value):
        if value["status"] == "detected":
            return f"{value['detection_latency_s']:.3f} s (cycle {value['first_cycle_id']})"
        return value["status"].replace("_", " ")

    lines = ["# Synthetic A2/A3 detector replay", "",
             f"{summary['runs']} constructed runs, {len(summary['comparisons'])} run/configuration comparisons, "
             f"and {summary['decision_records']} decisions. Both threshold sets remain provisional.", "",
             "Latencies use the fixture clock and begin at the corresponding scripted workload onset. "
             "A detected episode requires a qualified decision before that interval ends. "
             "Indeterminate outcomes include unavailable and missing evidence.", "",
             "| Fixture | Scripted defense | Thresholds | DP detection | CP detection | Joint detection | Joint alarm cycles |",
             "|---|---|---|---|---|---|---|"]
    for item in summary["comparisons"]:
        episodes = " | ".join(outcome(item["episodes"][plane]) for plane in PLANES)
        joint_cycles = ", ".join(map(str, item["network_timeline"]["joint"]["alarm_cycles"])) or "None"
        defense = "On" if item["defense_enabled"] else "Off"
        lines.append(f"| {item['run_id']} | {defense} | {item['threshold_configuration']} | {episodes} | {joint_cycles} |")
    lines.extend(["", "## Fixture episode coverage", "",
                  "| Scenario | Scripted defense | Thresholds | Plane | Detected | Missed | Indeterminate | Total |",
                  "|---|---|---|---|---:|---:|---:|---:|"])
    for item in summary["fixture_episode_totals"]:
        defense = "On" if item["defense_enabled"] else "Off"
        lines.append("| {scenario_id} | {defense} | {threshold_configuration} | {plane} | {detected} | {missed} | "
                     "{indeterminate} | {total} |".format(defense=defense, **item))
    lines.extend(["", "## Scoring", "",
                  "Per-plane window scores count port windows. Joint and network-any scores count each cycle once. "
                  "The JSON summary gives true/false positives and negatives, precision, recall, F1, false-positive "
                  "rate, and coverage by run. Unknown labels, unavailable predictions, unsupported joint windows "
                  "and omitted batches are reported separately. Positive joint windows require both support intervals "
                  "to fit inside the labeled overlap and a positive decision to name the labeled ports. A zero "
                  "denominator yields null. Undetected latencies are right-censored, with any last usable decision "
                  "recorded separately from the episode deadline.", "",
                  "The paired check uses the first scripted rule request as a cutoff. Beyond that cutoff, the "
                  "fixture inputs can differ by design. The episode groups also include deliberately different "
                  "edge cases. Use the matched cases to inspect the common pre-intervention decision path.", "",
                  "| Pair | Thresholds | Decisions before request | Identical |",
                  "|---|---|---:|---|"])
    for item in summary["pre_intervention_parity"]:
        identical = "Yes" if item["identical"] else "No"
        lines.append(f"| {item['pair_id']} | {item['threshold_configuration']} | "
                     f"{item['compared_decisions']} | {identical} |")
    lines.extend(["", "The replay feeds each telemetry batch and its decision timestamp to the detector. The "
                  "decisions JSONL preserves the raw tri-state outputs and exact joint evidence for audit.", "",
                  "These results describe the supplied fixtures. They do not estimate live attack detection, "
                  "mitigation effectiveness, resource cost, or generalization to naturally occurring traffic."])
    return "\n".join(lines) + "\n"


def run(directory, output):
    manifest, manifest_sha256, evidence = load_bundle(directory)
    cfg = TelemetryConfig(**manifest["telemetry"])
    comparisons, decisions, audit = [], {}, []
    for source, rows, _ in evidence:
        identity = {key: source[key] for key in ("run_id", "scenario_id", "defense_enabled", "clock_id", "pair_id")}
        for name, rates in manifest["thresholds"].items():
            current = list(replay(rows, rates, cfg))
            decisions[source["run_id"], name] = current
            metrics, qualifications = score_run(source, rows, current)
            case = dict(identity, provenance="synthetic", threshold_configuration=name)
            comparisons.append(dict(case, **metrics))
            for row, decision, qualification in zip(rows, current, qualifications):
                audit.append(dict(case, truth=row["truth"], decision=asdict(decision), **qualification))
    summary = dict(provenance="synthetic", threshold_status="provisional", thresholds=manifest["thresholds"],
                   input_manifest_sha256=manifest_sha256, input_files=manifest["files"], runs=len(evidence),
                   decision_records=len(audit), comparisons=comparisons, fixture_episode_totals=fixture_totals(comparisons),
                   pre_intervention_parity=pair_checks(evidence, decisions, manifest["thresholds"]))
    output.mkdir()
    with (output / "decisions.jsonl").open("x", encoding="utf-8", newline="\n") as stream:
        for row in audit:
            stream.write(json.dumps(row, allow_nan=False, separators=(",", ":")) + "\n")
    for name, content in (("summary.json", json.dumps(summary, allow_nan=False, indent=2)+"\n"),
                          ("report.md", report(summary))):
        with (output / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Fixture bundle directory")
    parser.add_argument("output", type=Path, help="New output directory")
    args = parser.parse_args()
    summary = run(args.bundle, args.output)
    print(f"Replayed {len(summary['comparisons'])} synthetic run/configuration combinations "
          f"with {summary['decision_records']} decisions into {args.output}")


if __name__ == "__main__":
    main()
