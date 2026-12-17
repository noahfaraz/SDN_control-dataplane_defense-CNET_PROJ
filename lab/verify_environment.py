"""Verify the dedicated lab with stock Ryu and a benign Mininet topology."""

import argparse
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from functools import partial

from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import LinearTopo


def output(*args):
    return subprocess.check_output(args, text=True, timeout=8).strip()


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def verify(log_path, *, app='ryu.app.simple_switch_13', topology=None,
           environment=None, exercise=None, require_clean_exit=False):
    require(not output('ovs-vsctl', 'list-br'), 'Use an empty, dedicated lab OVS instance')
    require(not output('ss', '-Hlt', 'sport', '=', ':6653'), 'Controller port 6653 is already listening')
    target = 'tcp:127.0.0.1:6653'
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(('127.0.0.1', 6653))

    manager = Path(sys.executable).with_name('ryu-manager')
    with log_path.open('x', encoding='utf-8') as log:
        controller = subprocess.Popen(
            [str(manager), '--verbose', '--ofp-listen-host', '127.0.0.1',
             '--ofp-tcp-listen-port', '6653', app],
            stdout=log, stderr=subprocess.STDOUT, env=environment,
        )
        net = None
        try:
            for _ in range(50):
                require(controller.poll() is None, f'Ryu exited. See {log_path}')
                listeners = output('ss', '-Hlt', 'sport', '=', ':6653').splitlines()
                if listeners:
                    require(
                        {row.split()[3] for row in listeners} == {'127.0.0.1:6653'},
                        f'Unexpected controller bind: {listeners}',
                    )
                    print('Ryu listener: 127.0.0.1:6653', flush=True)
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError(f'Ryu listener timed out. See {log_path}')

            net = Mininet(
                topo=topology if topology is not None else LinearTopo(k=2, n=2),
                controller=None, build=False,
                switch=partial(OVSSwitch, protocols='OpenFlow13', failMode='secure', inband=False),
            )
            net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
            net.build()
            net.start()
            connections = {}
            for switch in net.switches:
                conn = output('ovs-vsctl', 'get', 'Bridge', switch.name, 'controller').strip('[]')
                output('ovs-vsctl', 'set', 'Controller', conn, 'connection_mode=out-of-band')
                connections[switch.name] = conn
            require(net.waitConnected(timeout=12), 'Both switches must connect to Ryu')

            for host in net.hosts:
                routes4 = json.loads(host.cmd('ip -j -4 route show table all'))
                routes6 = json.loads(host.cmd('ip -j -6 route show table all'))
                require(not any(r.get('dst') == 'default' for r in routes4 + routes6),
                        f'{host.name} has a default route')
                links = json.loads(host.cmd('ip -j link show'))
                require({link['ifname'] for link in links} == {'lo', host.defaultIntf().name},
                        f'{host.name} has an extra interface')
            print('All four hosts have only lab interfaces and no IPv4/IPv6 default route', flush=True)
            for switch in net.switches:
                name = switch.name
                expected = {intf.name for intf in switch.intfList() if intf.link}
                require(set(output('ovs-vsctl', 'list-ports', name).splitlines()) == expected,
                        f'{name} has unexpected data ports')
                require(output('ovs-vsctl', 'get', 'Bridge', name, 'protocols') == '[OpenFlow13]',
                        f'{name} protocol configuration differs')
                require(output('ovs-vsctl', 'get-fail-mode', name) == 'secure',
                        f'{name} is not in secure fail mode')
                conn = connections[name]
                require(output('ovs-vsctl', 'get', 'Controller', conn, 'target').strip('"') == target,
                        f'{name} has an unexpected controller target')
                require(output('ovs-vsctl', 'get', 'Bridge', name,
                               'other_config:disable-in-band').strip('"') == 'true',
                        f'{name} has not disabled in-band forwarding')
                require(output('ovs-vsctl', 'get', 'Controller', conn,
                               'connection_mode').strip('"') == 'out-of-band',
                        f'{name} lacks out-of-band control')
                require(output('ovs-vsctl', 'get', 'Controller', conn, 'is_connected') == 'true',
                        f'{name} controller connection unavailable')
                reply = output('ovs-ofctl', '-O', 'OpenFlow13', 'show', name).splitlines()[0]
                require('OF1.3' in reply and f'dpid:{switch.dpid}' in reply, f'Unexpected features: {reply}')
                print(f'{name}: {reply}, controller connected, ports {sorted(expected)}', flush=True)

            loss = net.pingAll(timeout='2')
            require(loss == 0, f'Mininet ping loss was {loss}%')
            for switch in net.switches:
                flows = output('ovs-ofctl', '-O', 'OpenFlow13', 'dump-flows', switch.name)
                require('CONTROLLER:' in flows and re.search(r'n_packets=[1-9]\d*.*actions=output:', flows),
                        f'{switch.name} lacks exercised Ryu forwarding rules')
                print(f'{switch.name}: table miss and exercised forwarding rules verified', flush=True)
            features = re.findall(
                r'switch features ev .*\bversion=0x0*4\b.*\bdatapath_id=(\d+)',
                log_path.read_text(encoding='utf-8'),
            )
            require({int(dpid) for dpid in features} == {int(s.dpid, 16) for s in net.switches},
                    f'Ryu did not log OpenFlow 1.3 features for both switches. See {log_path}')
            print('Ryu confirmed OpenFlow 1.3 (0x04) for both datapaths', flush=True)
            if exercise is not None:
                exercise(net, controller.pid)
        finally:
            try:
                if net is not None:
                    net.stop()
            finally:
                if controller.poll() is None:
                    controller.terminate()
                    try:
                        controller.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        controller.kill()
                        controller.wait(timeout=5)
        if require_clean_exit:
            require(controller.returncode == 0, f'Controller did not finalize cleanly. See {log_path}')
        require(not output('ovs-vsctl', 'list-br'), 'Unexpected leftover OVS bridge')
        require(not output('ss', '-Hlt', 'sport', '=', ':6653'), 'Ryu listener remains after cleanup')
        print('Verified cleanup of both bridges and Ryu listener', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ryu-log', type=Path, required=True)
    setLogLevel('info')
    verify(parser.parse_args().ryu_log)
