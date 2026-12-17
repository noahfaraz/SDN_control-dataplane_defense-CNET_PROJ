"""Run and validate a bounded benign experiment in the dedicated lab."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import subprocess
import sys
from time import monotonic_ns, sleep

import psutil
from lab.dataset import five_second_windows, load_windows, write_csv
from lab.topology import HOSTS, TOPOLOGY_ID, build_topology
from lab.traffic import exercise
from lab.verify_environment import setLogLevel, verify

ROOT = Path(__file__).resolve().parents[1]
CLOCK = Path("/proc/sys/kernel/random/boot_id")
WATCHDOG_SECONDS = 90


@contextmanager
def _lab_lock():
    with Path("/run/lock/sdn-security-phase4.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Another Phase 4 runner owns the lab") from exc
        yield


@contextmanager
def _deadline(seconds):
    def interrupt(_sig, _frame):
        raise InterruptedError("Experiment deadline or shutdown signal")

    previous_alarm = signal.signal(signal.SIGALRM, interrupt)
    previous_term = signal.signal(signal.SIGTERM, interrupt)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous_alarm)
        signal.signal(signal.SIGTERM, previous_term)


def _save_manifest(directory, manifest):
    tmp = directory / "manifest.json.tmp"
    tmp.write_text(json.dumps(manifest, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    tmp.replace(directory / "manifest.json")


def _command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, timeout=5,
                                   stderr=subprocess.STDOUT).strip()


def _source_files():
    sources = {}
    for folder in ("controller", "lab"):
        for path in sorted((ROOT / folder).glob("*.py")):
            sources[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return sources


def run(directory, scenario, seed, thresholds=None):
    if os.geteuid() != 0 or "microsoft" not in Path("/proc/sys/kernel/osrelease").read_text().lower():
        raise RuntimeError("Run in the dedicated WSL2 lab as root")
    if scenario not in ("A0", "A1", "A2") or type(seed) is not int or not 0 <= seed < 2**32:
        raise ValueError("Expected A0/A1/A2 and a uint32 seed")
    config = dict(schema_version="sdn-v1", defense_enabled=False, eligible_ports=[
        [host["dpid"], host["port"]] for host in HOSTS.values()
    ], telemetry=dict(poll_interval_s=1.0, reply_timeout_s=0.8))
    if thresholds is not None:
        from controller.defense import ThresholdConfig
        rates = ThresholdConfig(**thresholds)
        if set(thresholds) != {key for key in vars(rates) if key.endswith(("_pps", "_bps"))}:
            raise ValueError("Supply exactly the six detector rate thresholds")
        config.update(thresholds=thresholds, mitigation={})
    config_bytes = json.dumps(config, indent=2, sort_keys=True).encode()
    manifest = dict(experiment_id=f"{TOPOLOGY_ID}-{scenario}-{seed}", run_id=directory.name,
                    scenario=scenario, seed=seed, topology_id=TOPOLOGY_ID, hosts=HOSTS,
                    purpose="calibration", provenance="live", status="incomplete",
                    ground_truth_provenance="ordinary workload schedule and runner observations",
                    defense_enabled=False, thresholds=thresholds, cleanup_verified=None,
                    started_utc=datetime.now(timezone.utc).isoformat(),
                    clock_id=CLOCK.read_text().strip(), watchdog_s=WATCHDOG_SECONDS,
                    source_commit=_command("git", "rev-parse", "HEAD"),
                    source_files_sha256=_source_files(),
                    dirty_diff_sha256=hashlib.sha256(_command("git", "diff", "HEAD").encode()).hexdigest(),
                    config_sha256=hashlib.sha256(config_bytes).hexdigest(),
                    environment=dict(python=sys.version.split()[0], kernel=os.uname().release,
                                     ovs=_command("ovs-vsctl", "--version").splitlines()[0],
                                     mininet=_command(str(Path(sys.executable).with_name("mn")), "--version"),
                                     ryu=_command(str(Path(sys.executable).with_name("ryu-manager")), "--version")))
    with _lab_lock():
        directory.mkdir()
        _save_manifest(directory, manifest)
        (directory / "controller-config.json").write_bytes(config_bytes)
        env = dict(os.environ, SDN_CONTROLLER_CONFIG=str(directory / "controller-config.json"),
                   SDN_RUN_ID=directory.name, SDN_OUTPUT_DIR=str(directory), PYTHONPATH=str(ROOT))
        try:
            with (directory / "runner.jsonl").open("x", encoding="utf-8", buffering=1) as stream:
                sequence = 0

                def emit(kind, **data):
                    nonlocal sequence
                    stream.write(json.dumps(dict(kind=kind, event_seq=sequence, event_ns=monotonic_ns(),
                                                 run_id=directory.name, clock_id=manifest["clock_id"],
                                                 data=data), allow_nan=False) + "\n")
                    sequence += 1

                def workload(net, pid):
                    proc = psutil.Process(pid)
                    emit("resource_sample", observed_ns=monotonic_ns(), pid=pid,
                         cpu_time_s=sum(proc.cpu_times()[:2]), rss_bytes=proc.memory_info().rss)
                    start = monotonic_ns()
                    manifest["observation_start_ns"] = start
                    emit("observation_start", observed_ns=start)
                    deadline = start + 55 * 1_000_000_000

                    def check():
                        if monotonic_ns() >= deadline:
                            raise TimeoutError("Workload deadline exceeded")

                    exercise(net, "A0" if scenario == "A2" else scenario,
                             directory, emit, random.Random(seed), check)
                    sleep(2)
                    stop = monotonic_ns()
                    manifest["observation_stop_ns"] = stop
                    emit("observation_stop", observed_ns=stop)
                    emit("resource_sample", observed_ns=monotonic_ns(), pid=pid,
                         cpu_time_s=sum(proc.cpu_times()[:2]), rss_bytes=proc.memory_info().rss)

                with _deadline(WATCHDOG_SECONDS):
                    verify(directory / "ryu.log", app=str(ROOT / "controller/ryu_app.py"),
                           topology=build_topology(), environment=env, exercise=workload,
                           require_clean_exit=True)
                manifest["cleanup_verified"] = True
                emit("evidence_finalized")
            rows = load_windows(directory, manifest)
            bins = five_second_windows(rows)
            observed = [row for row in rows if row["label"] == "benign"]
            if scenario == "A2" and not any(row["cp_valid"] and row["packet_in_count"] > 0 for row in observed):
                raise RuntimeError("A2 ordinary workload produced no observed Packet-Ins")
            write_csv(directory / "windows-1s.csv", rows)
            write_csv(directory / "windows-5s.csv", bins)
            manifest.update(status="complete", native_rows=len(rows), aggregate_rows=len(bins),
                            observed_rows=len(observed), dp_valid_rows=sum(r["dp_valid"] for r in observed),
                            cp_valid_rows=sum(r["cp_valid"] for r in observed))
        except BaseException as exc:
            manifest.update(status="incomplete", failure=f"{type(exc).__name__}: {exc}")
            raise
        finally:
            manifest["stopped_utc"] = datetime.now(timezone.utc).isoformat()
            _save_manifest(directory, manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--scenario", choices=("A0", "A1", "A2"), default="A0")
    parser.add_argument("--seed", default=0, type=int)
    parser.add_argument("--thresholds", type=Path, help="JSON object with six rate values for shadow observation")
    args = parser.parse_args()
    setLogLevel("info")
    rates = json.loads(args.thresholds.read_text()) if args.thresholds else None
    print(json.dumps(run(args.directory.resolve(), args.scenario, args.seed, rates), indent=2))


if __name__ == "__main__":
    main()
