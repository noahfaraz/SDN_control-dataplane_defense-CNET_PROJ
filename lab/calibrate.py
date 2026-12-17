"""Replay the unchanged detector on native windows and report benign calibration."""

import argparse
from dataclasses import fields
from itertools import groupby
import json
from math import ceil
from pathlib import Path

from controller.defense import HOST_PORTS, ThresholdConfig, UnifiedDefense
from controller.telemetry import FeatureWindow, TelemetryBatch, TelemetryConfig
from lab.dataset import load_windows


METRICS = {
    "dp_pps": ("dp_valid", "dp_rx_pps"),
    "dp_bps": ("dp_valid", "dp_rx_bps"),
    "cp_pps": ("cp_valid", "cp_packet_in_pps"),
}


def replay(windows, rates, telemetry=None):
    detector = UnifiedDefense(ThresholdConfig(**rates), TelemetryConfig(**(telemetry or {})),
                              tuple(sorted(HOST_PORTS)))
    names = tuple(field.name for field in fields(FeatureWindow))
    for cycle, group in groupby(windows, key=lambda row: row["cycle_id"]):
        rows = list(group)
        features = tuple(FeatureWindow(**{name: row[name] for name in names}) for row in rows)
        start, end = rows[0]["window_start_ns"], rows[0]["window_end_ns"]
        yield rows, detector.evaluate(TelemetryBatch(cycle, start, end, features, ()), end)


def summarize(windows, rates, telemetry):
    counts = dict(dp_usable=0, dp_alarm=0, cp_usable=0, cp_alarm=0,
                  eligible_port_windows=0, joint_usable=0, joint_alarm=0)
    for rows, decision in replay(windows, rates, telemetry):
        labels = {(row["dpid"], row["port_no"]): row["label"] for row in rows}
        for port in decision.ports:
            if labels[(port.dpid, port.port_no)] != "benign":
                continue
            counts["eligible_port_windows"] += 1
            for plane in ("dp", "cp"):
                alarm = getattr(port, plane + "_alarm")
                if alarm is not None:
                    counts[plane + "_usable"] += 1
                    counts[plane + "_alarm"] += int(alarm)
        if all(label == "benign" for label in labels.values()) and decision.joint_alarm is not None:
            counts["joint_usable"] += 1
            counts["joint_alarm"] += int(decision.joint_alarm)
    return counts


def _load(directory):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if (manifest["status"] != "complete" or manifest["purpose"] != "calibration"
            or manifest["provenance"] != "live"):
        raise ValueError(f"Expected a completed live calibration run at {directory}")
    config = json.loads((directory / "controller-config.json").read_text(encoding="utf-8"))
    if config["defense_enabled"]:
        raise ValueError("Calibrate on runs with mitigation disabled")
    return manifest, load_windows(directory, manifest), config["telemetry"]


def calibrate(fit, check):
    runs = [_load(path) for path in (*fit, *check)]
    ids = [manifest["run_id"] for manifest, _, _ in runs]
    if not fit or not check or len(set(ids)) != len(ids):
        raise ValueError("Use distinct whole runs for fitting and benign checks")
    baseline = runs[0][2]
    if any(telemetry != baseline for _, _, telemetry in runs):
        raise ValueError("Use identical telemetry settings for calibration runs")
    rates, distributions = {}, {}
    for metric, (valid, field) in METRICS.items():
        values = sorted(row[field] for _, windows, _ in runs[:len(fit)] for row in windows
                        if row["label"] == "benign" and row[valid])
        if not values:
            raise ValueError(f"No valid benign fitting windows for {field}")
        maximum = values[-1]
        distributions[field] = dict(n=len(values), min=values[0], max=maximum,
                                    p50=values[ceil(0.5 * len(values)) - 1],
                                    p95=values[ceil(0.95 * len(values)) - 1])
        plane, unit = metric.split("_")
        rates[f"{plane}_low_{unit}"] = max(1, ceil(maximum * 1.05))
        rates[f"{plane}_high_{unit}"] = max(rates[f"{plane}_low_{unit}"] + 1, ceil(maximum * 1.25))
    return dict(
        status="provisional_benign_only", thresholds=rates,
        rationale="Low = ceiling of benign maximum plus 5%; high = ceiling plus 25%, with strict separation.",
        telemetry=baseline, fit_runs=ids[:len(fit)], check_runs=ids[len(fit):], distributions=distributions,
        replay=[dict(run_id=manifest["run_id"], **summarize(windows, rates, telemetry))
                for manifest, windows, telemetry in runs],
        limitations=["No labeled live attack distribution.", "These thresholds are not frozen for evaluation."],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fit", type=Path, nargs="+", required=True)
    parser.add_argument("--check", type=Path, nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = calibrate(args.fit, args.check)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
