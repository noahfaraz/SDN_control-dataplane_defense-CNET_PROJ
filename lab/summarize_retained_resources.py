"""Summarize the two retained Phase 2 instrumentation smoke traces."""

import argparse
from hashlib import sha256
import json
from math import fsum, isclose, isfinite
from pathlib import Path


def read_smoke(directory, enabled):
    configuration = (directory / "controller-config.json").read_bytes()
    trace = (directory / "resource.jsonl").read_bytes()
    config = json.loads(configuration)
    if config.pop("defense_enabled") is not enabled or "thresholds" in config or "mitigation" in config:
        raise ValueError(f"Expected the legacy instrumentation configuration in {directory.name}")
    rows = list(map(json.loads, trace.splitlines()))
    if len(rows) < 2 or len({(row["pid"], row["process_create_time_s"]) for row in rows}) != 1:
        raise ValueError(f"Incomplete or mixed process records in {directory.name}")
    first = rows[0]
    if first["resource_interval_s"] is not None or first["controller_cpu_pct"] is not None:
        raise ValueError("Expected an unsampled first CPU interval")
    offsets = [row["resource_sample_ns"]-first["resource_sample_ns"] for row in rows]
    intervals = [(b-a)/1e9 for a, b in zip(offsets, offsets[1:])]
    rss = [row["controller_rss_bytes"] for row in rows]
    cpu = [row["controller_cpu_pct"] for row in rows[1:]]
    nominal = config["telemetry"]["poll_interval_s"]
    for span, row in zip(intervals, rows[1:]):
        if (not 0 < span <= 1.5*nominal or not isclose(span, row["resource_interval_s"])
                or not isfinite(row["controller_cpu_pct"]) or row["controller_cpu_pct"] < 0):
            raise ValueError(f"Unsupported CPU interval in {directory.name}")
    if any(type(value) is not int or value <= 0 for value in rss):
        raise ValueError(f"Invalid RSS sample in {directory.name}")
    duration = fsum(intervals)
    return config, dict(
        run_id=directory.name,
        legacy_instrumentation_enabled=enabled,
        input_sha256={"controller-config.json": sha256(configuration).hexdigest(),
                      "resource.jsonl": sha256(trace).hexdigest()},
        sample_offsets_ns=offsets,
        controller_rss_bytes=rss,
        controller_cpu_pct=[None] + cpu,
        cpu_intervals=len(intervals),
        sampled_s=duration,
        cpu_interval_weighted_mean_pct=fsum(span * value for span, value in zip(intervals, cpu)) / duration,
        cpu_sampled_peak_pct=max(cpu),
        rss_time_weighted_mean_bytes=fsum(span * value for span, value in zip(intervals, rss)) / duration,
        rss_sampled_peak_bytes=max(rss),
    )


def summarize(off, on):
    off_config, baseline = read_smoke(off, False)
    on_config, treatment = read_smoke(on, True)
    if off_config != on_config:
        raise ValueError("Legacy smoke configurations differ beyond the instrumentation toggle")
    return dict(provenance="retained_live_benign_smoke", scope="Phase 2 legacy instrumentation",
                shared_config=off_config, runs=[baseline, treatment],
                cpu_mean_difference_pp=treatment["cpu_interval_weighted_mean_pct"]-baseline["cpu_interval_weighted_mean_pct"],
                rss_mean_difference_bytes=treatment["rss_time_weighted_mean_bytes"]-baseline["rss_time_weighted_mean_bytes"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("off", type=Path)
    parser.add_argument("on", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    results = summarize(args.off, args.on)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(results, stream, indent=2, allow_nan=False)
        stream.write("\n")
    print(f"Summarized {sum(r['cpu_intervals'] for r in results['runs'])} saved CPU intervals from two smoke runs")


if __name__ == "__main__":
    main()
