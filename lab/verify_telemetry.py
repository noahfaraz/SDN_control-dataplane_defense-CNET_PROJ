"""Run a short benign Phase 2 test and export observed telemetry."""

import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
from time import monotonic_ns, sleep

import psutil
from mininet.topo import Topo

if __package__:
    from .verify_environment import output, require, setLogLevel, verify
else:
    from verify_environment import output, require, setLogLevel, verify


class SmokeTopology(Topo):
    def build(self):
        for switch in ("s1", "s2"):
            self.addSwitch(switch)
        for i in range(1, 5):
            host = f"h{i}"
            self.addHost(host, ip=f"10.0.0.{i}/24", mac=f"02:00:00:00:00:{i:02x}")
            self.addLink("s1" if i <= 2 else "s2", host, port1=1 + (i - 1) % 2)
        self.addLink("s1", "s2", port1=3, port2=3)


def sample_resources(net, pid):
    proc = psutil.Process(pid)
    identity = proc.create_time()
    previous = None
    records = []
    ping = net.get("h1").popen(
        ["ping", "-q", "-c", "21", "-i", "0.2", "-W", "1", "10.0.0.4"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(10):
            require(proc.is_running() and proc.create_time() == identity,
                    "Controller process exited or changed")
            stamp = monotonic_ns()
            times = proc.cpu_times()
            cpu = times.user + times.system
            elapsed = (stamp - previous[0]) / 1e9 if previous else None
            records.append(dict(
                pid=pid, process_create_time_s=identity, resource_sample_ns=stamp,
                resource_interval_s=elapsed,
                controller_cpu_pct=100 * (cpu - previous[1]) / elapsed if previous else None,
                controller_rss_bytes=proc.memory_info().rss,
            ))
            previous = (stamp, cpu)
            sleep(0.5)
        require(ping.wait(timeout=5) == 0, "Benign cross-switch ping failed")
    finally:
        if ping.poll() is None:
            ping.terminate()
            ping.wait(timeout=5)
    return records


def exercise_reconnect(net):
    output("ovs-vsctl", "del-controller", "s2")
    sleep(1.1)
    output("ovs-vsctl", "set-controller", "s2", "tcp:127.0.0.1:6653")
    conn = output("ovs-vsctl", "get", "Bridge", "s2", "controller").strip("[]")
    output("ovs-vsctl", "set", "Controller", conn, "connection_mode=out-of-band")
    net.get("s2").controllerUUIDs(update=True)
    require(net.waitConnected(timeout=8), "Switch did not reconnect")
    # Match a stable learned flow and leave time for fresh post-reconnect baselines.
    require(net.pingAll(timeout="2") == 0, "Connectivity after reconnect failed")
    sleep(1.6)


def resource_at_window_end(resources, window_end_ns):
    candidates = [r for r in resources if 0 <= window_end_ns - r["resource_sample_ns"] <= 750_000_000]
    return candidates[-1] if candidates else dict.fromkeys(resources[0])


def _json_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate evidence JSON key")
    return result


def _nonfinite(value):
    raise ValueError(f"Nonfinite JSON number: {value}")


def load_complete_evidence(directory):
    status_path = directory / "controller-evidence-status.json"
    records_path = directory / "controller.jsonl"
    decode = dict(object_pairs_hook=_json_object, parse_constant=_nonfinite)
    try:
        status = json.loads(status_path.read_text(encoding="utf-8"), **decode)
        counts = {"written_events", "next_event_seq", "lost_events", "omitted_reply_rows"}
        require(type(status) is dict and set(status) == counts | {"writer_failed", "complete"}
                and all(type(status[k]) is int and status[k] >= 0 for k in counts)
                and type(status["complete"]) is bool and type(status["writer_failed"]) is bool,
                "Invalid controller evidence status fields")
        require(status["complete"] and not status["writer_failed"]
                and status["lost_events"] == status["omitted_reply_rows"] == 0
                and status["written_events"] == status["next_event_seq"] > 0,
                "Incomplete controller evidence at shutdown")

        records = []
        clock_id = None
        with records_path.open(encoding="utf-8") as stream:
            for seq, line in enumerate(stream):
                require(line.endswith("\n") and seq < status["written_events"],
                        "Partial JSONL record or evidence count exceeds status")
                row = json.loads(line, **decode)
                require(type(row) is dict and set(row) == {
                    "schema_version", "run_id", "clock_id", "emitter", "event_seq", "event_ns", "kind", "data",
                }, "Invalid controller event envelope")
                require(row["schema_version"] == "sdn-v1" and row["run_id"] == directory.name
                        and row["emitter"] == "controller" and type(row["clock_id"]) is str
                        and bool(row["clock_id"]) and type(row["event_seq"]) is int
                        and row["event_seq"] == seq and type(row["event_ns"]) is int
                        and row["event_ns"] >= 0 and type(row["kind"]) is str and bool(row["kind"])
                        and type(row["data"]) is dict, "Invalid controller event identity or sequence")
                if clock_id is None:
                    clock_id = row["clock_id"]
                require(row["clock_id"] == clock_id, "Evidence clock changed during run")
                data = row["data"]
                if row["kind"] in {"flow_reply", "port_reply", "table_reply"}:
                    require(type(data.get("omitted_rows")) is int and data["omitted_rows"] == 0
                            and type(data.get("row_count")) is int and type(data.get("rows")) is list
                            and data["row_count"] == len(data["rows"]), "Incomplete raw statistics evidence")
                if row["kind"] == "heartbeat":
                    require(all(type(data.get(k)) is int and data[k] == 0
                                for k in ("log_loss_count", "omitted_reply_rows"))
                            and data.get("evidence_writer_failed") is False, "Heartbeat reports evidence loss")
                records.append(row)
        require(len(records) == status["written_events"], "JSONL event count does not match status")
        return records
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Could not validate controller evidence: {exc}") from exc


def verify_and_export(directory, resources, enabled, configured_defense=None):
    records = load_complete_evidence(directory)
    features = [r["data"] for r in records if r["kind"] == "features"]
    tables = {(r["data"]["cycle_id"], r["data"]["dpid"]): r["data"]
              for r in records if r["kind"] == "table_sample"}
    heartbeats = [r["data"] for r in records if r["kind"] == "heartbeat"]
    require(heartbeats and not any(r["log_loss_count"] for r in heartbeats), "Evidence lost")
    totals = heartbeats[-1]["event_totals"]
    require(not totals["openflow_errors"], f"Unexpected OpenFlow errors: {totals}")
    kinds = {r["kind"] for r in records}
    require({"port_reply", "flow_reply", "table_reply"} <= kinds, "Missing statistics replies")
    require(("defense_instrumentation" in kinds) == enabled, "Incorrect instrumentation mode")
    decisions = [r["data"] for r in records if r["kind"] == "decision"]
    if configured_defense is not None:
        require(len(decisions) == len(heartbeats), "Missing Phase 3 decisions")
        require(not any(d["containment_ports"] for d in decisions),
                "Benign smoke raised an alarm under the supplied test settings")
        require("mitigation" not in kinds, "Unexpected mitigation in benign smoke")
    require(any((row["packet_in_count"] or 0) > 0 for row in features), "No counted Packet-Ins")
    require(any((row["dp_rx_pps"] or 0) > 0 for row in features), "No measured ingress traffic")
    require(any((row["active_flow_count"] or 0) > 0 and row["average_bytes_per_flow"] > 0
                for row in features), "No measured active learned flows")
    require({dpid for (_, dpid), row in tables.items() if (row["learned_flow_count"] or 0) > 0}
            == {1, 2}, "No learned entries observed for both switches")
    require(all(row["table_occupancy_pct"] is None for row in tables.values()),
            "Capacity percentage appeared without evidence")
    require(any(r["kind"] == "datapath_state" and r["data"]["dpid"] == 2
                and r["data"]["state"] == "disconnected" for r in records), "No disconnect observed")
    require(any(row["dpid"] == 2 and row["connection_epoch"] >= 2 and row["dp_valid"]
                for row in features), "No valid post-reconnect telemetry")
    require(resources[0]["controller_cpu_pct"] is None and all(
        row["controller_rss_bytes"] > 0 and row["controller_cpu_pct"] >= 0 for row in resources[1:]
    ), "Invalid controller resource measurements")
    require(len({(r["cycle_id"], r["dpid"], r["port_no"]) for r in features}) == len(features),
            "Duplicate exported port windows")
    require(sum(row["packet_in_count"] or 0 for row in features) <= totals["packet_ins"],
            "Port-window Packet-In counts exceed controller total")
    with (directory / "resource.jsonl").open("x", encoding="utf-8") as stream:
        for row in resources:
            stream.write(json.dumps(row) + "\n")
    exported = []
    for row in features:
        resource = resource_at_window_end(resources, row["window_end_ns"])
        table = tables[(row["cycle_id"], row["dpid"])]
        result = dict(
            schema_version=records[0]["schema_version"], run_id=records[0]["run_id"],
            clock_id=records[0]["clock_id"], defense_enabled=bool(configured_defense),
            legacy_instrumentation=enabled,
        )
        result.update(row)
        result.update(
            dpid=f'{row["dpid"]:016x}', quality_flags=json.dumps(row["quality_flags"]),
            source_mac_counts=json.dumps(row["source_mac_counts"]),
            table_sample_ns=table["sample_ns"], flow_sample_ns=table["flow_sample_ns"],
            table_active_count=table["table_active_count"], learned_flow_count=table["learned_flow_count"],
            mitigation_flow_count=table["mitigation_flow_count"], table_valid=table["table_valid"],
            table_flow_valid=table["flow_valid"], table_capacity_entries=table["table_capacity_entries"],
            table_capacity_evidence=table["table_capacity_evidence"],
            table_occupancy_pct=table["table_occupancy_pct"],
        )
        result.update(resource)
        exported.append({key: str(value).lower() if isinstance(value, bool) else value
                         for key, value in result.items()})
    require(exported, "No telemetry features")
    with (directory / "benign_telemetry.csv").open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=tuple(exported[0]))
        writer.writeheader()
        writer.writerows(exported)
    print(f"Verified {len(features)} port windows, {len(tables)} table samples, "
          f"{totals['packet_ins']} controller Packet-Ins, {len(resources)} resource samples")
    print(f"Exported {len(exported)} observed rows to {directory / 'benign_telemetry.csv'}")


def run(directory, enabled, controller_config=None):
    directory.mkdir()
    config = directory / "controller-config.json"
    settings = dict(
        schema_version="sdn-v1", defense_enabled=False, legacy_instrumentation=enabled,
        eligible_ports=[[1, 1], [1, 2], [2, 1], [2, 2]],
        telemetry=dict(poll_interval_s=0.5, reply_timeout_s=0.25,
                       max_interval_s=0.9, max_alignment_skew_s=0.4),
    )
    if controller_config is not None:
        settings = json.loads(controller_config.read_text(encoding="utf-8"))
        require("thresholds" in settings and "mitigation" in settings,
                "The supplied smoke config must opt in to Phase 3")
    config.write_text(json.dumps(settings), encoding="utf-8")
    repo = Path(__file__).resolve().parents[1]
    env = dict(os.environ, SDN_CONTROLLER_CONFIG=str(config), SDN_RUN_ID=directory.name,
               SDN_OUTPUT_DIR=str(directory), PYTHONPATH=str(repo))
    resources = []

    def exercise(net, pid):
        resources.extend(sample_resources(net, pid))
        exercise_reconnect(net)

    verify(directory / "ryu.log", app=str(repo / "controller/ryu_app.py"), topology=SmokeTopology(),
           environment=env, exercise=exercise, require_clean_exit=True)
    verify_and_export(directory, resources, enabled,
                      settings["defense_enabled"] if controller_config else None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="New output directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--defense-instrumentation", action="store_true")
    mode.add_argument("--controller-config", type=Path)
    args = parser.parse_args()
    setLogLevel("info")
    run(args.directory.resolve(), args.defense_instrumentation, args.controller_config)
