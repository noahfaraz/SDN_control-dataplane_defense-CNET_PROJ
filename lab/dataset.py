"""Build validated Phase 4 datasets from finalized controller evidence."""

import csv
from dataclasses import fields
from itertools import groupby
import json
from math import isfinite
from statistics import mean

from controller.telemetry import FeatureWindow
from lab.topology import HOSTS, TOPOLOGY_ID
from lab.verify_telemetry import load_complete_evidence

NS = 1_000_000_000
PORTS = {(h["dpid"], h["port"]) for h in HOSTS.values()}
FEATURES = {field.name for field in fields(FeatureWindow)}


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _uint(value):
    return type(value) is int and value >= 0


def _rate(value):
    return type(value) in (float, int) and isfinite(value) and value >= 0


def _feature(value):
    _require(set(value) == FEATURES, "Feature schema mismatch")
    for field in ("window_start_ns", "window_end_ns", "connection_epoch", "cycle_id", "dpid",
                  "port_no", "source_sample_count"):
        _require(_uint(value[field]), f"Invalid {field}")
    _require(value["window_end_ns"] > value["window_start_ns"], "Invalid window time")
    _require((value["dpid"], value["port_no"]) in PORTS, "Unexpected ingress port")
    for field in ("dp_valid", "cp_valid", "flow_valid", "source_valid", "alignment_valid"):
        _require(type(value[field]) is bool, f"Invalid {field}")
    for field in ("dp_start_ns", "dp_end_ns", "rx_packets_delta", "rx_bytes_delta", "packet_in_count",
                  "flow_start_ns", "flow_end_ns", "active_flow_count"):
        _require(value[field] is None or _uint(value[field]), f"Invalid {field}")
    for field in ("dp_rx_pps", "dp_rx_bytes_per_s", "dp_rx_bps", "cp_packet_in_pps",
                  "source_entropy_bits", "average_packets_per_flow", "average_bytes_per_flow"):
        _require(value[field] is None or _rate(value[field]), f"Invalid {field}")
    for flag, required in (
            ("dp_valid", ("dp_start_ns", "dp_end_ns", "rx_packets_delta", "rx_bytes_delta",
                          "dp_rx_pps", "dp_rx_bytes_per_s", "dp_rx_bps")),
            ("cp_valid", ("packet_in_count", "cp_packet_in_pps")),
            ("flow_valid", ("active_flow_count",))):
        if value[flag]:
            _require(all(value[k] is not None for k in required), f"Missing {flag} measurements")
    if value["dp_valid"]:
        _require(value["dp_start_ns"] < value["dp_end_ns"] <= value["window_end_ns"],
                 "Invalid DP observation interval")
    _require(isinstance(value["quality_flags"], list)
             and all(isinstance(flag, str) for flag in value["quality_flags"]), "Bad quality flags")
    counts = value["source_mac_counts"]
    _require(type(counts) is list and all(type(pair) is list and len(pair) == 2
             and isinstance(pair[0], str) and _uint(pair[1]) for pair in counts),
             "Bad sampled source counts")


def _join_unique(records, kind, keys):
    result = {}
    for record in records:
        if record["kind"] != kind:
            continue
        row = record["data"]
        identity = tuple(row[k] for k in keys)
        _require(identity not in result, f"Duplicate {kind} identity {identity}")
        result[identity] = row
    return result


def load_windows(directory, manifest):
    """Retain every validly identified feature row, including unavailable samples."""
    records = load_complete_evidence(directory)
    _require(manifest["scenario"] in ("A0", "A1", "A2"), "Unsupported live scenario")
    _require(records[0]["clock_id"] == manifest["clock_id"], "Clock domain mismatch")
    features = _join_unique(records, "features", ("cycle_id", "dpid", "port_no"))
    tables = _join_unique(records, "table_sample", ("cycle_id", "dpid", "connection_epoch"))
    heartbeats = _join_unique(records, "heartbeat", ("last_cycle_id",))
    start, stop = manifest["observation_start_ns"], manifest["observation_stop_ns"]
    metadata = {key: manifest[key] for key in ("experiment_id", "run_id", "scenario", "seed", "purpose")}
    windows = []
    for key, value in sorted(features.items()):
        _feature(value)
        switch_table = tables.get((key[0], key[1], value["connection_epoch"]), {})
        heartbeat = heartbeats.get((key[0],), {})
        current = value["window_start_ns"] >= start and value["window_end_ns"] <= stop
        windows.append(dict(
            value, **metadata, topology_id=TOPOLOGY_ID, clock_id=manifest["clock_id"],
            provenance="live", label="benign" if current else "outside_observation",
            gt_data_active=False if current else None, gt_control_active=False if current else None,
            gt_combined_active=False if current else None,
            table_active_count=switch_table.get("table_active_count"),
            learned_flow_count=switch_table.get("learned_flow_count"),
            table_occupancy_pct=switch_table.get("table_occupancy_pct"),
            connected=(key[1] in heartbeat["connected_dpids"] if heartbeat else None),
            controller_event_totals=heartbeat.get("event_totals"),
        ))
    _require(bool(windows), "No feature windows")
    for _, group in groupby(windows, key=lambda row: row["cycle_id"]):
        items = list(group)
        _require({(r["dpid"], r["port_no"]) for r in items} == PORTS,
                 "Incomplete port inventory")
        _require(len({(r["window_start_ns"], r["window_end_ns"]) for r in items}) == 1,
                 "Inconsistent cycle times")
    return windows


def _covered_rate(rows, valid, start, end, count):
    """Sum measured deltas only across contiguous valid observation intervals."""
    if not all(row[valid] for row in rows):
        return None
    if any(first[end] != second[start] for first, second in zip(rows, rows[1:])):
        return None
    elapsed = rows[-1][end] - rows[0][start]
    return sum(row[count] for row in rows) * NS / elapsed if elapsed > 0 else None


def five_second_windows(windows):
    """Aggregate five native cycles with actual elapsed time and explicit gaps."""
    result = []
    ordered = sorted(windows, key=lambda r: (r["dpid"], r["port_no"], r["cycle_id"]))
    for key, items in groupby(ordered, lambda r: (r["dpid"], r["port_no"])):
        rows = list(items)
        for offset in range(0, len(rows), 5):
            bin_rows = rows[offset:offset + 5]
            first, last = bin_rows[0], bin_rows[-1]
            complete = (len(bin_rows) == 5 and last["cycle_id"] - first["cycle_id"] == 4
                        and len({row["connection_epoch"] for row in bin_rows}) == 1)
            dp = _covered_rate(bin_rows, "dp_valid", "dp_start_ns", "dp_end_ns", "rx_packets_delta") if complete else None
            byte = _covered_rate(bin_rows, "dp_valid", "dp_start_ns", "dp_end_ns", "rx_bytes_delta") if complete else None
            # CP windows can have small scheduler gaps. Weight by measured duration,
            # record observed coverage, and never count gap time as observed silence.
            cp_time = sum(row["window_end_ns"] - row["window_start_ns"]
                          for row in bin_rows if row["cp_valid"])
            span = last["window_end_ns"] - first["window_start_ns"]
            cp = (sum(r["packet_in_count"] for r in bin_rows if r["cp_valid"]) * NS / cp_time
                  if complete and all(r["cp_valid"] for r in bin_rows) and cp_time / span >= 0.99 else None)
            result.append(dict(
                run_id=first["run_id"], dpid=key[0], port_no=key[1], first_cycle=first["cycle_id"],
                connection_epoch=first["connection_epoch"], provenance=first["provenance"],
                scenario=first["scenario"], topology_id=first["topology_id"],
                cycle_count=len(bin_rows), window_start_ns=first["window_start_ns"],
                window_end_ns=last["window_end_ns"], duration_s=span / NS,
                complete=complete, dp_rx_pps=dp, dp_rx_bytes_per_s=byte,
                dp_rx_bps=8 * byte if byte is not None else None, cp_packet_in_pps=cp,
                dp_valid_count=sum(row["dp_valid"] for row in bin_rows),
                cp_valid_count=sum(row["cp_valid"] for row in bin_rows), cp_coverage=cp_time / span,
                active_flow_count_mean=(mean(r["active_flow_count"] for r in bin_rows)
                                        if complete and all(r["flow_valid"] for r in bin_rows) else None),
                quality_flags=sorted({flag for row in bin_rows for flag in row["quality_flags"]}),
                label="benign" if all(r["label"] == "benign" for r in bin_rows) else "outside_observation",
            ))
    return result


def write_csv(path, rows):
    _require(bool(rows), "Cannot export an empty dataset")
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(value, separators=(",", ":"), allow_nan=False)
                             if isinstance(value, (list, dict, bool)) else value
                             for key, value in row.items()})
