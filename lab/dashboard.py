"""Local live dashboard for the existing fixed four-host benign diagnostic.

Launch in WSL: sudo /opt/sdn-lab/venv/bin/python -B -m lab.dashboard --autostart
Only the standard library is used by this supervisor and its HTTP server.
"""

import argparse
from collections import deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

ROOT = Path(__file__).resolve().parents[1]
STATIC = Path(__file__).with_name("dashboard_static")
PORTS = ((1, 1), (1, 2), (2, 1), (2, 2))
HOSTS = {"h1": (1, 1), "h2": (1, 2), "h3": (2, 1), "h4": (2, 2)}
BUSY = {"starting", "running", "stopping", "finalizing"}


def decode(text):
    def reject(value):
        raise ValueError("Non-finite JSON value: " + value)
    return json.loads(text, parse_constant=reject)


class Tail:
    """Incrementally consume complete lines; never modify the source file."""
    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.pending = b""
        self.dropping = False

    def read(self):
        try:
            with self.path.open("rb") as stream:
                if os.fstat(stream.fileno()).st_size < self.offset:
                    raise ValueError("Observed log truncation: " + str(self.path))
                stream.seek(self.offset)
                chunk = stream.read(1024 * 1024)
                self.offset += len(chunk)
        except FileNotFoundError:
            return []
        lines = (self.pending + chunk).split(b"\n")
        self.pending = lines.pop()
        if self.dropping:
            if not lines:
                self.pending = b""
                return []
            lines.pop(0)
            self.dropping = False
        if len(self.pending) > 4 * 1024 * 1024:
            self.pending = b""
            self.dropping = True
            raise ValueError("A live-view record exceeded 4 MiB; raw evidence retained")
        return [line.decode("utf-8", errors="strict") for line in lines]


class LiveView:
    def __init__(self, directory, console):
        self.directory = directory
        self.tails = {name: Tail(directory / name) for name in
                      ("controller.jsonl", "h1.jsonl", "h3.jsonl", "receive.jsonl")}
        self.console_tail = Tail(console)
        self.console = deque(maxlen=80)
        self.events = deque(maxlen=50)
        self.history = deque(maxlen=60)
        self.features = {}
        self.switches = {}
        self.actions = {}
        self.inventory_holds = {}
        self.seen = -1
        self.last_heartbeat = None
        self.heartbeat_ns = None
        self.origin_ns = None
        self.decision = None
        self.tables = {}
        self.sent = {"h1": set(), "h3": set()}
        self.received = {"h1": set(), "h3": set()}
        self.warnings = set()

    def event(self, record):
        seq = record["event_seq"]
        if type(seq) is not int or seq != self.seen + 1:
            self.warnings.add("Live event sequence gap; final validation is required")
        self.seen = seq
        stamp, kind, d = record["event_ns"], record["kind"], record["data"]
        if self.origin_ns is None:
            self.origin_ns = stamp
        if kind == "features":
            current_epoch = self.switches.get(d["dpid"], {}).get("connection_epoch")
            previous = self.features.get((d["dpid"], d["port_no"]), {})
            if ((current_epoch is None or d["connection_epoch"] == current_epoch) and
                    d["cycle_id"] >= previous.get("cycle_id", -1)):
                self.features[d["dpid"], d["port_no"]] = d
        elif kind == "table_sample":
            self.tables[d["dpid"]] = d
        elif kind == "heartbeat":
            self.last_heartbeat = time.monotonic()
            self.heartbeat_ns = stamp
            self.history.append(dict(t=(stamp-self.origin_ns)/1e9, **self.rates()))
            if d.get("log_loss_count") or d.get("omitted_reply_rows") or d.get("evidence_writer_failed"):
                self.warnings.add("Controller reports evidence loss or writer failure")
        elif kind == "decision":
            self.decision = d
        elif kind == "datapath_state":
            dpid, epoch = d["dpid"], d["connection_epoch"]
            if epoch >= self.switches.get(dpid, {}).get("connection_epoch", -1):
                self.switches[dpid] = d
                self.inventory_holds[dpid] = {1, 2}
                # Prior measurements cease to describe the new connection.
                self.features = {key: value for key, value in self.features.items() if key[0] != dpid}
        elif kind == "mitigation":
            key = d["action_id"]
            old = self.actions.get(key, {})
            action = dict(old, **d)
            action["held"] = d["status"] not in {"removed", "absent"}
            if d["status"] == "verified":
                action["verified_ns"] = stamp
            if d["status"] in {"removed", "absent"}:
                action["removed_ns"] = stamp
            self.actions[key] = action
        elif kind == "mitigation_recovery":
            if d["connection_epoch"] == self.switches.get(d["dpid"], {}).get("connection_epoch"):
                if d["status"] == "confirmed_empty":
                    self.inventory_holds[d["dpid"]] = set()
                elif d["status"] == "surviving_rules":
                    self.inventory_holds[d["dpid"]] = {port for port, _cookie in d["rules"]}
                elif d["status"] in {"unresolved", "check_failed"}:
                    self.inventory_holds.setdefault(d["dpid"], {1, 2})
        if kind in {"datapath_state", "mitigation", "mitigation_recovery", "openflow_error"}:
            self.events.append(dict(t=(stamp-self.origin_ns)/1e9, kind=kind, data=d))

    def rates(self):
        rows = [self.features.get(key, {}) for key in PORTS]
        # Only aggregate a single complete cycle, never blend stale port windows.
        cycles = {row.get("cycle_id") for row in rows}
        result = {}
        for valid, field, label in (("dp_valid", "dp_rx_pps", "pps"),
                                    ("dp_valid", "dp_rx_bps", "bps"),
                                    ("cp_valid", "cp_packet_in_pps", "packet_ins")):
            good = len(cycles) == 1 and None not in cycles and all(
                row.get(valid) is True and type(row.get(field)) in (int, float) for row in rows)
            result[label] = sum(row[field] for row in rows) if good else None
        return result

    def poll(self):
        for name, tail in self.tails.items():
            try:
                lines = tail.read()
            except (OSError, ValueError) as exc:
                self.warnings.add(str(exc))
                continue
            for line in lines:
                try:
                    row = decode(line)
                    if name == "controller.jsonl":
                        if row.get("run_id") != self.directory.name:
                            raise ValueError("Wrong run identity in live log")
                        self.event(row)
                    elif name in {"h1.jsonl", "h3.jsonl"}:
                        self.sent[name[:2]].add(row["seq"])
                    elif "source" in row:
                        host = {"10.0.0.1": "h1", "10.0.0.3": "h3"}.get(row["source"])
                        if host:
                            self.received[host].add(row["seq"])
                except (ValueError, KeyError, TypeError) as exc:
                    self.warnings.add("Live-view parse error: " + str(exc))
        try:
            self.console.extend(self.console_tail.read())
        except (OSError, ValueError) as exc:
            self.warnings.add(str(exc))

    def snapshot(self, enabled, running):
        stale = running and self.last_heartbeat is not None and time.monotonic()-self.last_heartbeat > 3
        ports = []
        for host, key in HOSTS.items():
            row = self.features.get(key, {})
            held = enabled and (key[1] in self.inventory_holds.get(key[0], ()) or any(
                (a["dpid"], a["port_no"]) == key and a["held"] for a in self.actions.values()))
            active = any((a["dpid"], a["port_no"]) == key and a["status"] == "verified"
                         for a in self.actions.values())
            ports.append(dict(host=host, dpid=key[0], port=key[1], held=bool(held), active=active,
                              pps=row.get("dp_rx_pps") if row.get("dp_valid") else None,
                              bps=row.get("dp_rx_bps") if row.get("dp_valid") else None,
                              packet_ins=row.get("cp_packet_in_pps") if row.get("cp_valid") else None,
                              quality_flags=row.get("quality_flags", [])))
        return dict(ports=ports, switches={str(k): v for k, v in self.switches.items()},
                    tables={str(k): v for k, v in self.tables.items()}, rates=self.rates(),
                    decision=self.decision, history=list(self.history), events=list(self.events),
                    actions=list(self.actions.values()), console=list(self.console), stale=stale,
                    probes={h: dict(sent=len(self.sent[h]), received=len(self.received[h] & self.sent[h]))
                            for h in self.sent}, warnings=sorted(self.warnings))


def validate_run(directory):
    """Reuse the project's strict finalization and response-cost evaluator."""
    from lab.evaluate import mitigation_rows, diagnostic_costs
    rows = mitigation_rows(directory)
    costs = diagnostic_costs(directory, rows)
    result = dict(provenance="live_benign_diagnostic", evidence_validated=True,
                  costs=costs, stages=rows)
    path = directory / "dashboard-summary.json"
    with path.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, allow_nan=False, indent=2)
        stream.write("\n")
    return result


def preflight():
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise RuntimeError("Launch with sudo in the dedicated Ubuntu WSL lab")
    if "microsoft" not in Path("/proc/sys/kernel/osrelease").read_text().lower():
        raise RuntimeError("Use the existing dedicated WSL lab")
    ovs = subprocess.run(["ovs-vsctl", "--timeout=3", "list-br"], capture_output=True, text=True, timeout=5)
    if ovs.returncode:
        raise RuntimeError("OVS is unavailable. Run: sudo service openvswitch-switch start")
    if ovs.stdout.strip():
        raise RuntimeError("OVS already has bridges. Finish the other lab run before starting this demo")
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", 6653))
        except OSError as exc:
            raise RuntimeError("Ryu port 6653 is already in use") from exc


class RunManager:
    def __init__(self, output_root, view_only=False):
        self.root = output_root.resolve()
        self.view_only = view_only
        self.lock = threading.RLock()
        self.current = None
        self.process = None
        self.thread = None
        self.closing = False
        self.archive = deque(maxlen=30)
        self.token = secrets.token_urlsafe(32)

    def start(self, enabled):
        if type(enabled) is not bool:
            raise ValueError("defense_enabled must be a boolean")
        with self.lock:
            if self.view_only:
                raise RuntimeError("Read-only preview. Launch in Ubuntu to run Mininet")
            if self.closing or (self.current and self.current["status"] in BUSY):
                raise RuntimeError("A simulation is already running or shutting down")
            preflight()
            run_id = datetime.now(timezone.utc).strftime("demo-%Y%m%d-%H%M%S-") + secrets.token_hex(3)
            directory = self.root / run_id
            console = self.root / (run_id + ".console.log")
            args = [sys.executable, "-B", "-u", "-m", "lab.dashboard_worker", str(directory)]
            if enabled:
                args.append("--enabled")
            with console.open("xb") as stream:
                process = subprocess.Popen(args, cwd=str(ROOT), stdout=stream, stderr=subprocess.STDOUT,
                                           start_new_session=True)
            run = dict(run_id=run_id, enabled=enabled, directory=str(directory), status="starting",
                       started_utc=datetime.now(timezone.utc).isoformat(), started=time.monotonic(),
                       stopped=False, error=None, result=None, returncode=None,
                       view=LiveView(directory, console))
            self.current, self.process = run, process
            self.thread = threading.Thread(target=self._monitor, args=(run, process), daemon=False)
            self.thread.start()
            return run_id

    def _monitor(self, run, process):
        try:
            while True:
                with self.lock:
                    run["view"].poll()
                    if run["status"] == "starting" and run["view"].last_heartbeat:
                        run["status"] = "running"
                if process.poll() is not None:
                    break
                time.sleep(0.3)
            with self.lock:
                run["view"].poll()
                run["returncode"] = process.returncode
                run["status"] = "finalizing"
            if run["stopped"]:
                # Interrupted recordings remain incomplete, even if a marker exists.
                status = "stopped"
            elif process.returncode != 0:
                raise RuntimeError("Runner exited with code {}. See terminal log below".format(process.returncode))
            else:
                run["result"] = validate_run(Path(run["directory"]))
                status = "complete"
            with self.lock:
                run["status"] = status
        except Exception as exc:
            with self.lock:
                run["status"], run["error"] = "failed", str(exc)
        finally:
            with self.lock:
                run["finished"] = time.monotonic()
                self.archive.appendleft(run)

    def stop(self):
        with self.lock:
            if not self.current or self.current["status"] not in {"starting", "running", "stopping"}:
                raise RuntimeError("No running simulation to stop")
            if not self.current["stopped"]:
                self.current["stopped"] = True
                self.current["status"] = "stopping"
                self.current["stop_requested"] = time.monotonic()
                if self.process.poll() is None:
                    self.process.terminate()  # Runner alone; its finally blocks own cleanup.

    def snapshot(self, run_id=None):
        with self.lock:
            run = self.current
            if run_id:
                run = next((r for r in self.archive if r["run_id"] == run_id),
                           self.current if self.current and self.current["run_id"] == run_id else None)
                if run is None:
                    raise ValueError("Unknown dashboard run")
            data = dict(view_only=self.view_only, token=self.token, current=None,
                        recent=[dict(run_id=r["run_id"], enabled=r["enabled"], status=r["status"])
                                for r in self.archive])
            if run:
                data["current"] = {k: v for k, v in run.items() if k not in {"view", "started", "finished", "stop_requested"}}
                data["current"].update(elapsed_s=(run.get("finished", time.monotonic())-run["started"]),
                                       live=run["view"].snapshot(run["enabled"], run["status"] in BUSY))
                if run["status"] == "stopping" and time.monotonic()-run["stop_requested"] > 15:
                    data["current"]["error"] = "Cleanup is taking longer than expected; another run remains blocked"
            return data

    def close(self):
        with self.lock:
            self.closing = True
            if self.current and self.current["status"] in {"starting", "running"}:
                self.stop()
        if self.thread:
            self.thread.join(timeout=20)
            if self.thread.is_alive():
                print("Waiting for the owned runner's bounded watchdog/cleanup; no force-kill was sent", flush=True)
                # The worker has the original 90 s watchdog. Keep supervision alive.
                self.thread.join()


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    server_version = "SDNLocal/1"

    def log_message(self, *_args):
        pass

    def host_allowed(self):
        return self.headers.get("Host") in {"localhost:"+str(self.server.server_port),
                                            "127.0.0.1:"+str(self.server.server_port)}

    def send(self, code, content, content_type="application/json"):
        if not isinstance(content, bytes):
            content = json.dumps(content, allow_nan=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        try:
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if not self.host_allowed():
            return self.send(403, {"error": "Loopback host required"})
        url = urlsplit(self.path)
        if url.path == "/api/state":
            try:
                selected = parse_qs(url.query).get("run", [None])[0]
                return self.send(200, self.server.manager.snapshot(selected))
            except ValueError as exc:
                return self.send(404, {"error": str(exc)})
        assets = {"/": ("index.html", "text/html; charset=utf-8"),
                  "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                  "/style.css": ("style.css", "text/css; charset=utf-8")}
        if url.path not in assets:
            return self.send(404, {"error": "Not found"})
        filename, mime = assets[url.path]
        self.send(200, (STATIC / filename).read_bytes(), mime)

    def do_POST(self):
        origin = self.headers.get("Origin")
        valid_origin = {"http://localhost:"+str(self.server.server_port),
                        "http://127.0.0.1:"+str(self.server.server_port)}
        if (not self.host_allowed() or origin not in valid_origin or
                not secrets.compare_digest(self.headers.get("X-SDN-Token", ""), self.server.manager.token)):
            return self.send(403, {"error": "Local page token and origin required"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1024 or self.headers.get("Content-Type") != "application/json":
                raise ValueError("Expected a small JSON request")
            body = decode(self.rfile.read(size))
            if urlsplit(self.path).path == "/api/start":
                if type(body) is not dict or set(body) != {"defense_enabled"}:
                    raise ValueError("Supply only defense_enabled")
                self.server.manager.start(body["defense_enabled"])
            elif urlsplit(self.path).path == "/api/stop" and body == {}:
                self.server.manager.stop()
            else:
                raise ValueError("Unknown control")
            self.send(200, {"ok": True})
        except ValueError as exc:
            self.send(400, {"error": str(exc)})
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            self.send(409, {"error": str(exc)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--output-root", type=Path, default=Path("/tmp/sdn-dashboard-runs"))
    parser.add_argument("--autostart", action="store_true", help="Start an enabled benign diagnostic on launch")
    parser.add_argument("--view-only", action="store_true", help="Preview the UI without controlling a lab")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Port must be 1024–65535")
    root = args.output_root
    if not args.view_only:
        import fcntl
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.is_symlink() or root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
            parser.error("Output root must be an owned, private real directory (mode 700)")
        lock = (root / ".dashboard.lock").open("a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("Another dashboard already owns this results directory")
    manager = RunManager(root, args.view_only)
    server = DashboardServer(("127.0.0.1", args.port), Handler)
    server.manager = manager
    def shutdown(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    print("SDN dashboard: http://localhost:{} (Ctrl+C to stop)".format(args.port), flush=True)
    print("Fresh live benign diagnostic; fixed topology: h1–h4, s1–s2", flush=True)
    if args.autostart:
        try:
            manager.start(True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            print("Autostart failed: {}. Resolve it, then click Start in the browser.".format(exc), flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        manager.close()
        server.server_close()


if __name__ == "__main__":
    main()
