"""The fixed topology already used by the benign reconnect smoke test."""

from lab.verify_telemetry import SmokeTopology


HOSTS = {
    "h1": {"ip": "10.0.0.1", "dpid": 1, "port": 1},
    "h2": {"ip": "10.0.0.2", "dpid": 1, "port": 2},
    "h3": {"ip": "10.0.0.3", "dpid": 2, "port": 1},
    "h4": {"ip": "10.0.0.4", "dpid": 2, "port": 2},
}
TOPOLOGY_ID = "linear-2-switch-4-host"


def build_topology():
    return SmokeTopology()
