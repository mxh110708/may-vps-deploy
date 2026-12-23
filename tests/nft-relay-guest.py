"""Real PREROUTING/FORWARD/POSTROUTING, in a disposable guest only."""

import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

if not (
    Path('/etc/may-inbound-fixture').read_text().strip()
    == sys.argv[1]
    == Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()
    and socket.gethostname() == 'may-inbound-fixture'
):
    raise RuntimeError('not isolated')


def run(*args):
    return subprocess.check_output(args, text=True)


def remote(name, request=None, fail=False):
    env = dict(
        os.environ,
        VPS_PARAM_NFT_RELAY='true',
        VPS_PARAM_NFT_WRITE='true' if request and request['Action'] != 'inspect' else 'false',
        VPS_PARAM_TCP_PORTS='22,31099',
        VPS_PARAM_UDP_PORTS='31111',
        VPS_PARAM_EXTRA=json.dumps(request),
    )
    cmd = 'source /tmp/maytest/firewall-tools.sh; source "/tmp/maytest/$1.sh"'
    p = subprocess.run(['bash', '-c', cmd, '_', name], env=env, text=True, capture_output=True)
    if fail != bool(p.returncode):
        raise RuntimeError(name + p.stderr[-1000:] + p.stdout[-300:])
    if request and not fail:
        return json.loads(base64.b64decode(p.stdout.split('VPSMANAGER_EXTRA_STATE_B64=')[1].splitlines()[0]))


def relay(action, expected='Absent', fail=False):
    return remote('network-extras', dict(Kind='nft', Action=action, Expected=expected, Config=config), fail)


for ns, net in [('client', 1), ('peer', 2)]:
    run('ip', 'netns', 'add', ns)
    run('ip', 'link', 'add', ns, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', ns)
    run('ip', 'addr', 'add', f'10.190.{net}.1/24', 'dev', ns)
    run('ip', 'link', 'set', ns, 'up')
    run('ip', '-n', ns, 'addr', 'add', f'10.190.{net}.2/24', 'dev', 'eth0')
    run('ip', '-n', ns, 'link', 'set', 'eth0', 'up')

run('nft', 'add', 'table', 'ip', 'unrelated')
# Keep management available while installing the real default-drop firewall.
remote('nftables-apply')
before = Path('/etc/nftables.conf').read_bytes()
config = dict(
    Address='10.190.1.1',
    Rules=[
        dict(Protocol=p, Port=31001, Target='10.190.2.2', Destination=31002, Source='10.190.1.2/32')
        for p in ('tcp', 'udp')
    ],
)
run('sysctl', '-w', 'net.ipv4.ip_forward=0')
relay('apply', fail=True)
run('sysctl', '-w', 'net.ipv4.ip_forward=1')
config['Rules'][0]['Port'] = 31099
relay('apply', fail=True)
config['Rules'][0]['Port'] = 31001
config['Rules'][0]['Target'] = '127.0.0.1'
relay('apply', fail=True)
config['Rules'][0]['Target'] = '10.190.2.2'
state = relay('apply')
assert state['Active'] and state['IPv4Forwarding'] and relay('inspect') == state
relay('remove', 'bad', True)
remote('firewall-preflight')
remote('nftables-apply')
assert relay('inspect') == state
run('ip', '-n', 'client', 'addr', 'add', '10.190.1.3/24', 'dev', 'eth0')
server = """
import socket
t=socket.socket()
u=socket.socket(type=socket.SOCK_DGRAM)
for s in (t,u):
    s.bind(('10.190.2.2',31002))
    s.settimeout(10)
t.listen()
print('ready',flush=True)
conn,addr=t.accept()
assert addr[0]=='10.190.2.1'
conn.sendall(conn.recv(30))
data,addr=u.recvfrom(30)
assert addr[0]=='10.190.2.1'
u.sendto(data,addr)
"""
client = """
import socket,sys
for typ in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
    s=socket.socket(type=typ)
    s.settimeout(.8)
    s.bind((sys.argv[1],0))
    try:
        s.connect(('10.190.1.1',31001))
        s.sendall(b'probe')
        assert s.recv(30)==b'probe'
    except OSError:
        assert sys.argv[2]=='deny'
    else:
        assert sys.argv[2]=='allow'
    s.close()
"""
peer = subprocess.Popen(['ip', 'netns', 'exec', 'peer', 'python3', '-c', server], stdout=subprocess.PIPE)
assert peer.stdout.readline().strip() == b'ready'
for addr, mode in [('10.190.1.3', 'deny'), ('10.190.1.2', 'allow')]:
    run('ip', 'netns', 'exec', 'client', 'python3', '-c', client, addr, mode)
assert peer.wait(12) == 0
run('nft', 'add', 'rule', 'inet', 'filter', 'forward', 'counter', 'drop')
relay('remove', state['Hash'], True)
run('nft', '-f', '/etc/nftables.conf')
assert relay('remove', state['Hash'])['Hash'] == 'Absent'
remote('firewall-preflight')
assert (
    Path('/etc/nftables.conf').read_bytes().split(b'table inet filter {')[-1]
    == before.split(b'table inet filter {')[-1]
)
run('nft', 'list', 'table', 'ip', 'unrelated')
for source in ('10.190.1.0/24', '0.0.0.0/0'):
    config['Rules'][0]['Source'] = source
    state = relay('apply')
    remote('firewall-preflight')
    relay('remove', state['Hash'])
# Same two veth links and echo target for both paths. Warm the socket unit once.
bulk_server = """
import socket
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('10.190.2.2',31003))
s.listen()
s.settimeout(15)
print('ready',flush=True)
for _ in range(12):
    sock,addr=s.accept()
    assert addr[0]=='10.190.2.1'
    with sock:
        sock.settimeout(15)
        while data:=sock.recv(262144):
            sock.sendall(data)
"""
bulk_client = """
import json,socket,time,threading
block=b'a'*262144
result={'kernel':[],'proxyd':[]}
ports=[('kernel',31003),('proxyd',31099)]
for i in range(6):
    for name,port in ports[::1 if i%2==0 else -1]:
        with socket.create_connection(('10.190.1.1',port),timeout=10) as sock:
            def send():
                for _ in range(256):sock.sendall(block)
            t=threading.Thread(target=send)
            start=time.perf_counter()
            t.start()
            remaining=256*len(block)
            while remaining:
                data=sock.recv(min(len(block),remaining))
                assert data and data==block[:len(data)]
                remaining-=len(data)
            t.join()
            elapsed=time.perf_counter()-start
            if i:result[name].append(round(256*len(block)*8/elapsed/1e9,2))
print(json.dumps(result))
"""
config['Rules'] = [
    dict(Protocol='tcp', Port=31003, Target='10.190.2.2', Destination=31003, Source='10.190.1.2/32')
]
state = relay('apply')
with subprocess.Popen(
    ['ip', 'netns', 'exec', 'peer', 'python3', '-c', bulk_server], stdout=subprocess.PIPE
) as bulk:
    assert bulk.stdout.readline().strip() == b'ready'
    with subprocess.Popen(
        [
            'systemd-socket-activate',
            '-l',
            '10.190.1.1:31099',
            '/usr/lib/systemd/systemd-socket-proxyd',
            '10.190.2.2:31003',
        ],
        stderr=subprocess.DEVNULL,
    ) as proxy:
        try:
            rates = json.loads(run('ip', 'netns', 'exec', 'client', 'python3', '-c', bulk_client))
        finally:
            proxy.terminate()
    assert bulk.wait(timeout=20) == 0
assert relay('remove', state['Hash'])['Hash'] == 'Absent'
print(json.dumps(dict(nft='passed', tcp_gbps=rates)))
