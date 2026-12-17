"""Live benign probe verification with a diagnostic threshold configuration."""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
from time import monotonic_ns, sleep

from lab.experiment import CLOCK, ROOT, _deadline, _lab_lock, _save_manifest
from lab.topology import HOSTS, build_topology
from lab.traffic import _process
from lab.verify_environment import require, setLogLevel, verify
from lab.verify_telemetry import exercise_reconnect, load_complete_evidence

TARGET = "10.0.0.4"
PORT = 9092
SECONDS = 17
DIAGNOSTIC = dict(dp_low_pps=1, dp_high_pps=3, dp_low_bps=10**7, dp_high_bps=10**8,
                  cp_low_pps=100, cp_high_pps=200)


def _worker(role):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if role == "receive":
            sock.bind((TARGET, PORT))
            sock.settimeout(0.5)
            print(json.dumps(dict(ready=True)), flush=True)
            end = monotonic_ns() + 22 * 10**9
            while monotonic_ns() < end:
                try:
                    payload, address = sock.recvfrom(32)
                except socket.timeout:
                    continue
                print(json.dumps(dict(ns=monotonic_ns(), seq=int(payload), source=address[0])), flush=True)
        else:
            interval = 0.2 if role == "h1" else 1
            sock.bind((HOSTS[role]["ip"], 0))
            for seq in range(int(SECONDS / interval)):
                stamp = monotonic_ns()
                sock.sendto(str(seq).encode(), (TARGET, PORT))
                print(json.dumps(dict(ns=stamp, seq=seq, source=HOSTS[role]["ip"])), flush=True)
                sleep(interval)


def run(directory, enabled):
    if os.geteuid() != 0 or "microsoft" not in Path("/proc/sys/kernel/osrelease").read_text().lower():
        raise RuntimeError("Use the dedicated WSL lab as root")
    config = dict(schema_version="sdn-v1", defense_enabled=enabled,
                  eligible_ports=[[h["dpid"], h["port"]] for h in HOSTS.values()],
                  telemetry=dict(poll_interval_s=1.0, reply_timeout_s=0.8),
                  thresholds=DIAGNOSTIC, mitigation={})
    manifest = dict(run_id=directory.name, clock_id=CLOCK.read_text().strip(),
                    status="incomplete", purpose="benign_mitigation_verification",
                    config=config, provenance="live_benign_probes")
    with _lab_lock():
        directory.mkdir()
        _save_manifest(directory, manifest)
        config_path = directory / "controller-config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")

        def exercise(net, _pid):
            command = [sys.executable, "-B", "-m", "lab.verify_mitigation", "--worker"]
            rx = directory / "receive.jsonl"
            with _process(net.get("h4"), command + ["receive"], rx) as receiver:
                for _ in range(20):
                    if rx.stat().st_size or receiver.poll() is not None:
                        break
                    sleep(0.1)
                require(rx.read_text().startswith('{"ready": true}') and receiver.poll() is None,
                        "Probe receiver did not start")
                with _process(net.get("h3"), command + ["h3"], directory / "h3.jsonl") as reference:
                    with _process(net.get("h1"), command + ["h1"], directory / "h1.jsonl") as probes:
                        require(probes.wait(timeout=24) == 0, "Affected port probe sender failed")
                    require(reference.wait(timeout=5) == 0, "Reference probe sender failed")
                require(receiver.wait(timeout=7) == 0, "Probe receiver failed")
            exercise_reconnect(net)

        try:
            with _deadline(90):
                verify(directory / "ryu.log", app=str(ROOT / "controller/ryu_app.py"),
                       topology=build_topology(), exercise=exercise, require_clean_exit=True,
                       environment=dict(os.environ, SDN_CONTROLLER_CONFIG=str(config_path),
                                        SDN_RUN_ID=directory.name, SDN_OUTPUT_DIR=str(directory),
                                        PYTHONPATH=str(ROOT)))
            records = load_complete_evidence(directory)
            if records[0]["clock_id"] != manifest["clock_id"]:
                raise ValueError("Controller clock differs from probe clock")
            manifest["status"] = "complete"
        except BaseException as exc:
            manifest["failure"] = str(exc)
            raise
        finally:
            _save_manifest(directory, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path)
    parser.add_argument("--enabled", action="store_true")
    parser.add_argument("--worker", choices=("receive", "h1", "h3"))
    args = parser.parse_args()
    if args.worker:
        _worker(args.worker)
    elif args.directory:
        setLogLevel("info")
        run(args.directory.resolve(), args.enabled)
    else:
        parser.error("directory is required")


if __name__ == "__main__":
    main()
