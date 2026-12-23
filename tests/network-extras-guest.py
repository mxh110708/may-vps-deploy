"""Synthetic services inside an identity-checked disposable VM only."""
from pathlib import Path
import json
import socket
import ssl
import sys
import threading
import subprocess
import time

assert Path('/etc/may-inbound-fixture').read_text().strip() == sys.argv[1] == Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()
assert socket.gethostname() == 'may-inbound-fixture'
scope = dict(__name__='fixture')
exec(Path('/tmp/maytest/network-extras.py').read_text(), scope)
run, cmd = scope['execute'], scope['command']
report = {}


def serve(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain('/tmp/c.pem', '/tmp/k.pem')
    with socket.socket() as s:
        s.bind(('127.0.0.1', port))
        s.listen()
        while True:
            c, _ = s.accept()
            try:
                with ctx.wrap_socket(c, server_side=True) as tls:
                    tls.sendall(str(port).encode())
            except OSError:
                c.close()


def test(kind, settings, check):
    try:
        state = run(dict(Action='apply', Kind=kind, Config=settings, Expected='Absent'))
        assert state['Active']
        try:
            run(dict(Action='remove', Kind=kind, Expected='wrong'))
        except ValueError:
            pass
        else:
            raise RuntimeError('stale removal')
        check(state)
        assert run(dict(Action='remove', Kind=kind, Expected=state['Hash']))['Hash'] == 'Absent'
        report[kind] = 'passed'
    except Exception as e:
        import traceback
        report[kind] = repr(traceback.extract_tb(e.__traceback__)[-5:])[:500] + str(e)[:180]
        if kind in ('sni', 'wire'):
            journal = cmd('journalctl', '-u', 'may-extra-' + kind + '.service', '-n', '14', '--no-pager', '-o', 'cat')
            import re
            report[kind] += re.sub(r'[A-Za-z0-9+/]{38,}=?', '<key>', journal)[-1100:]
        else:
            report[kind] += repr(cmd('tc', '-j', 'qdisc', 'show', 'dev', 'trial0'))
        if isinstance(e, subprocess.CalledProcessError):
            report[kind] += e.stderr[:300]


cmd('openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-x509', '-days', '1',
    '-subj', '/CN=test.example', '-keyout', '/tmp/k.pem', '-out', '/tmp/c.pem')
for target in (31001, 31002):
    threading.Thread(target=serve, args=(target,), daemon=True).start()
time.sleep(.3)


def check_sni(state):
    ctx = ssl.create_default_context(cafile='/tmp/c.pem')
    ctx.check_hostname = False
    time.sleep(.5)
    for name, expected in [('one.test', 31001), ('two.test', 31002), ('unknown.test', None)]:
        try:
            with socket.create_connection(('127.0.0.1', 31443), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname=name) as tls:
                    assert tls.recv(128) == str(expected).encode()
        except OSError:
            if expected:
                raise


test('sni', dict(Port=31443, Routes=[dict(Domain='one.test', Target=31001), dict(Domain='two.test', Target=31002)]), check_sni)
key = cmd('wg', 'genkey')
pub = cmd('wg', 'pubkey', data=key+'\n')


def check_wire(state):
    assert cmd('wg', 'show', 'mayclient', 'public-key') == state['Server']
    cmd('ip', 'netns', 'add', 'testpeer')
    cmd('ip', 'link', 'add', 'peer0', 'type', 'wireguard')
    cmd('wg', 'set', 'peer0', 'private-key', '/dev/stdin', 'peer', state['Server'],
        'endpoint', '127.0.0.1:31831', 'allowed-ips', '10.77.23.1/32', data=key+'\n')
    cmd('ip', 'link', 'set', 'peer0', 'netns', 'testpeer')
    cmd('ip', '-n', 'testpeer', 'addr', 'add', '10.77.23.2/30', 'dev', 'peer0')
    cmd('ip', '-n', 'testpeer', 'link', 'set', 'peer0', 'up')
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.bind(('10.77.23.1', 31113))
        s.settimeout(4)
        cmd('ip', 'netns', 'exec', 'testpeer', 'python3', '-c',
            'import socket,time;s=socket.socket(type=socket.SOCK_DGRAM);s.sendto(b"proof",("10.77.23.1",31113));time.sleep(.3)')
        body, addr = s.recvfrom(256)
        assert body == b'proof' and addr[0] == '10.77.23.2'
    assert int(cmd('wg', 'show', 'mayclient', 'latest-handshakes').split()[1]) > 0


test('wire', dict(Port=31831, Network='10.77.23.0/30', PublicKey=pub), check_wire)
cmd('ip', 'link', 'add', 'trial0', 'type', 'veth', 'peer', 'name', 'trial1')
cmd('ip', 'link', 'set', 'trial0', 'up')
cmd('ip', 'netns', 'add', 'receiver')
cmd('ip', 'link', 'set', 'trial1', 'netns', 'receiver')
cmd('ip', 'addr', 'add', '192.0.2.1/30', 'dev', 'trial0')
cmd('ip', '-n', 'receiver', 'addr', 'add', '192.0.2.2/30', 'dev', 'trial1')
cmd('ip', '-n', 'receiver', 'link', 'set', 'trial1', 'up')


def check_shape(state):
    for source, cap in [(31443, 25), (31444, 100)]:
        peer = subprocess.Popen(['ip', 'netns', 'exec', 'receiver', 'python3', '-c',
            'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);'
            's.bind(("192.0.2.2",32001));s.listen();print("ready",flush=True);c,_=s.accept();'
            'assert len(c.makefile("rb").read(4194304))==4194304;c.sendall(b"ok")'], stdout=subprocess.PIPE)
        assert peer.stdout.readline().strip() == b'ready'
        with socket.socket() as conn:
            conn.settimeout(10)
            conn.bind(('192.0.2.1', source))
            conn.connect(('192.0.2.2', 32001))
            start = time.perf_counter()
            conn.sendall(b'x' * 4194304)
            assert conn.recv(2) == b'ok'
            rate = 4194304*8/1e6/(time.perf_counter()-start)
            report['measured_' + str(cap)] = round(rate, 2)
            assert cap*.7 < rate < cap*1.15
        assert peer.wait(timeout=5) == 0
    import re
    with socket.socket(type=socket.SOCK_DGRAM) as listener:
        listener.bind(('192.0.2.1', 32319))
        cmd('ip', 'netns', 'exec', 'receiver', 'python3', '-c',
            'import socket;s=socket.socket(type=socket.SOCK_DGRAM);'
            's.connect(("192.0.2.1",32319));[s.send(b"x"*1200) for _ in range(18000)]')
    stats = cmd('tc', '-s', 'filter', 'show', 'dev', 'trial0', 'parent', 'ffff:')
    report['ingress_policed'] = any(int(x) > 0 for x in re.findall(r'dropped (\d+)', stats))
    assert report['ingress_policed']


test('shape', dict(Device='trial0', Total=100, Ingress=50, Rules=[dict(Port=31443, Protocol='tcp', Mbps=25)]), check_shape)
print(json.dumps(report))
