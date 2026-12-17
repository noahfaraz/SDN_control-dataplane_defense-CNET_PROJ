"""Fixed-endpoint benign workloads for the isolated Mininet experiment."""

import http.client
import json
import re
import shutil
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import subprocess
import sys
from time import monotonic_ns, sleep

from lab.topology import HOSTS

SERVER_IP = HOSTS["h4"]["ip"]
HTTP_PORT = 8080
IPERF_PORT = 5201
HTTP_BODY = b"x" * 8192


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(HTTP_BODY)))
        self.end_headers()
        self.wfile.write(HTTP_BODY)

    def log_message(self, *_args):
        pass


def _http_client(count, interval=0):
    total = 0
    for index in range(count):
        conn = http.client.HTTPConnection(SERVER_IP, HTTP_PORT, timeout=1.0)
        try:
            conn.request("GET", "/")
            response = conn.getresponse()
            payload = response.read(len(HTTP_BODY) + 1)
            if response.status != 200 or payload != HTTP_BODY:
                raise RuntimeError("Unexpected HTTP response")
            total += len(payload)
        finally:
            conn.close()
        if interval and index + 1 < count:
            sleep(interval)
    print(json.dumps({"requests": count, "received_bytes": total}))


@contextmanager
def _process(host, args, logfile):
    with logfile.open("xb") as stream:
        proc = host.popen(args, stdout=stream, stderr=stream)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)


def exercise(net, scenario, directory, emit, rng, check):
    """Run two intensity levels and return only after all owned processes stop."""
    server = net.get("h4")

    def measure(name, protocol, source, args, timeout, **settings):
        check()
        log = directory / (name + ".log")
        with _process(net.get(source), args, log) as client:
            start = monotonic_ns()
            emit("workload_start", name=name, protocol=protocol, source=source,
                 destination="h4", source_ip=HOSTS[source]["ip"], destination_ip=SERVER_IP,
                 dpid=HOSTS[source]["dpid"], in_port=HOSTS[source]["port"],
                 observed_ns=start, settings=settings, log=log.name)
            code = client.wait(timeout=timeout)
            end = monotonic_ns()
        result = {}
        if code == 0:
            raw = log.read_text(encoding="utf-8")
            if protocol in ("HTTP", "iPerf3"):
                result = json.loads(raw)
                if protocol == "iPerf3" and "error" in result:
                    raise RuntimeError(result["error"])
            else:
                match = re.search(r"(\d+) packets transmitted, (\d+) received", raw)
                if not match:
                    raise RuntimeError("Missing ping counts")
                result = dict(zip(("sent_packets", "received_packets"), map(int, match.groups())))
        emit("workload_stop", name=name, observed_ns=end, returncode=code, observations=result)
        if code:
            raise RuntimeError(f"{name} failed, see {log}")
        check()

    if scenario == "A0":
        args = [sys.executable, "-B", "-m", "lab.traffic", "--http-server"]
        with _process(server, args, directory / "http-server.log") as service:
            sleep(0.5)
            if service.poll() is not None:
                raise RuntimeError("HTTP server exited before workloads")
            for count, interval in ((4, "0.5"), (12, "0.2")):
                source = rng.choice(("h1", "h2", "h3"))
                measure(f"icmp-{count}", "ICMP", source,
                        ["ping", "-q", "-c", str(count), "-i", interval, "-W", "1", SERVER_IP],
                        8, count=count, interval_s=float(interval))
                measure(f"http-{count}", "HTTP", source,
                        [sys.executable, "-B", "-m", "lab.traffic", "--http-client", str(count)], 15, requests=count)
                sleep(1)
    iperf = shutil.which("iperf3")
    if iperf is None:
        emit("workload_skipped", protocol="iPerf3", reason="binary unavailable")
        if scenario == "A1":
            with _process(server, [sys.executable, "-B", "-m", "lab.traffic", "--http-server"],
                          directory / "http-server.log") as service:
                sleep(0.5)
                if service.poll() is not None:
                    raise RuntimeError("HTTP throughput receiver exited")
                measure("http-throughput", "HTTP", "h1",
                        [sys.executable, "-B", "-m", "lab.traffic", "--http-throughput"],
                        16, requests=120, request_interval_s=0.05,
                        max_payload_bps=1_310_720)
        return
    # This is ordinary transport throughput measurement with an explicit low cap.
    rate = "1M" if scenario == "A0" else "4M"
    with _process(server, [iperf, "-s", "-1", "-B", SERVER_IP, "-p", str(IPERF_PORT)],
                  directory / "iperf-server.log") as service:
        sleep(0.5)
        if service.poll() is not None:
            raise RuntimeError("iPerf3 server exited before the measurement")
        measure("iperf-throughput", "iPerf3", "h1",
                [iperf, "-c", SERVER_IP, "-p", str(IPERF_PORT), "-b", rate, "-t", "6", "-J"],
                14, configured_rate=rate, duration_s=6)
        if service.wait(timeout=3):
            raise RuntimeError("iPerf3 receiver did not exit cleanly")


if __name__ == "__main__":
    if sys.argv[1:] == ["--http-server"]:
        with HTTPServer((SERVER_IP, HTTP_PORT), _Handler) as server:
            server.serve_forever()
    elif len(sys.argv) == 3 and sys.argv[1] == "--http-client" and sys.argv[2] in ("4", "12"):
        _http_client(int(sys.argv[2]))
    elif sys.argv[1:] == ["--http-throughput"]:
        _http_client(120, 0.05)
    else:
        raise SystemExit("Expected an internal benign HTTP worker command")
