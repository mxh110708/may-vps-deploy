"""Opt-in S1 proof. Run by stdin ONLY inside a fresh Debian inbound-vm-fixture guest."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True,
                          timeout=15, check=True).stdout


def core(name):
    return str(next(Path('/usr/local/lib/may-inbound-cores').glob('*/' + name)))


def port_open(port):
    try:
        with socket.create_connection((HOST, port), timeout=.25):
            return True
    except OSError:
        return False


@contextlib.contextmanager
def running(engine, config, port):
    path = ROOT / (str(port) + '.json')
    path.write_text(json.dumps(config))
    with (ROOT / (str(port) + '.log')).open('w') as log:
        proc = subprocess.Popen([core(engine), 'run', '-c', str(path)], stdout=log, stderr=log)
        try:
            for _ in range(80):
                if proc.poll() is not None:
                    raise RuntimeError(f'{engine} failed on fixture port {port}')
                if port_open(port):
                    break
                time.sleep(.05)
            else:
                raise RuntimeError('fixture did not start')
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
            path.unlink(missing_ok=True)


def serve(tls=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('cert.pem', 'key.pem')
    context.set_alpn_protocols(['h2', 'http/1.1'])
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, 30443 if tls else 30080))
    listener.listen()

    def loop():
        while True:
            stream, _ = listener.accept()
            with stream:
                try:
                    stream.settimeout(4)
                    if tls:
                        with context.wrap_socket(stream, server_side=True) as handshake:
                            handshake.recv(1)
                    else:
                        with stream.makefile('rb') as reader:
                            if reader.read(len(UP)) == UP:
                                stream.sendall(DOWN)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()


def exchange(port):
    # An authenticated round trip must return the exact independent test body.
    try:
        with socket.create_connection((HOST, port), timeout=9) as s, s.makefile('rb') as reader:
            s.sendall(bytes([5, 1, 0]))
            require(reader.read(2) == bytes([5, 0]), 'local test client failed')
            s.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(HOST) + (30080).to_bytes(2, 'big'))
            head = reader.read(4)
            if len(head) != 4 or head[1] != 0:
                return False
            reader.read({1: 4, 4: 16}[head[3]] + 2)
            s.sendall(UP)
            return reader.read(len(DOWN)) == DOWN
    except OSError:
        return False


def server(kind, users, port, stats):
    if kind == 'xray':
        inbound = dict(tag='test', protocol='vless', listen=HOST, port=port,
                       settings=dict(decryption='none', clients=[
                           dict(id=IDS[u], email=u, flow='xtls-rprx-vision') for u in users]),
                       streamSettings=dict(network='raw', security='reality', realitySettings=dict(
                           target=HOST + ':30443', serverNames=[NAME], privateKey=PRIVATE, shortIds=['01234567'])))
        cfg = dict(inbounds=[inbound], outbounds=[dict(protocol='freedom')])
        if stats:
            cfg.update(api=dict(tag='stats', listen=HOST + ':31090', services=['StatsService']),
                       stats={}, policy=dict(levels={'0': dict(statsUserUplink=True, statsUserDownlink=True)}))
        return cfg
    return dict(inbounds=[dict(type='anytls', listen=HOST, listen_port=port,
                                users=[dict(name=u, password=IDS[u]) for u in users],
                                tls=dict(enabled=True, certificate_path='cert.pem', key_path='key.pem'))],
                outbounds=[dict(type='direct')])


def client(kind, user, port):
    tls = dict(enabled=True, server_name=NAME)
    if kind == 'xray':
        tls.update(utls=dict(enabled=True, fingerprint='chrome'),
                   reality=dict(enabled=True, public_key=PUBLIC, short_id='01234567'))
        outbound = dict(type='vless', uuid=IDS[user], flow='xtls-rprx-vision')
    else:
        tls.update(certificate_path='cert.pem')
        outbound = dict(type='anytls', password=IDS[user])
    outbound.update(tls=tls, server=HOST, server_port=port)
    return dict(inbounds=[dict(type='socks', listen=HOST, listen_port=30100)], outbounds=[outbound])


def check_user(kind, user, port, expected=True):
    with running('sing-box', client(kind, user, port), 30100):
        ok = exchange(30100)
        require(ok == expected, f'{kind} {user} expected={expected}')


def identity(kind):
    result = {}
    with running(kind, server(kind, IDS, 31000, True), 31000):
        check_user(kind, 'alpha', 31000)
        if kind == 'xray':
            time.sleep(.5)
            counters = json.loads(command(core('xray'), 'api', 'statsquery', '--server=' + HOST + ':31090'))
            data = {r['name']: int(r.get('value', 0)) for r in counters['stat']}
            result['stats'] = [data.get('user>>>alpha>>>traffic>>>' + side, 0) for side in ('uplink', 'downlink')]
            require(all(result['stats']) and not any('beta' in k and v for k, v in data.items()), 'misattributed user bytes')
        else:
            trial = server(kind, IDS, 31001, False)
            Path('api.json').write_text(json.dumps(trial))
            command(core(kind), 'check', '-c', 'api.json')
            trial['experimental'] = {'v2ray_api': {'listen': HOST + ':31091', 'stats': {'enabled': True, 'users': list(IDS)}}}
            Path('api.json').write_text(json.dumps(trial))
            proc = subprocess.run([core(kind), 'check', '-c', 'api.json'], capture_output=True, text=True, timeout=8)
            Path('api.json').unlink()
            result['stats_config_accepted'] = proc.returncode == 0
            result['v2ray_api_build_tag'] = 'with_v2ray_api' in command(core(kind), 'version')
        check_user(kind, 'beta', 31000)
    with running(kind, server(kind, ['beta'], 31000, False), 31000):
        check_user(kind, 'beta', 31000)
        check_user(kind, 'alpha', 31000, False)
        check_user(kind, 'beta', 31000)
    result['revoked_new_sessions_only'] = True
    return result


def read_counts():
    rules = json.loads(command('nft', '-j', 'list', 'table', 'inet', 'may_s1'))['nftables']
    return {item['rule']['comment']: op['counter']['bytes'] for item in rules if 'rule' in item
            for op in item['rule']['expr'] if 'counter' in op}


def rules(block):
    lines = ['table inet may_s1 {', 'chain measure { type filter hook output priority 0; policy accept;']
    for kind, port in PORTS.items():
        for field, direction in [('dport', 'up'), ('sport', 'down')]:
            lines.append(f'oifname "lo" tcp {field} {port} counter comment "{kind}-{direction}"')
        if block:
            lines.append(f'oifname "lo" tcp dport {port} reject with tcp reset')
    return '\n'.join(lines + ['}', '}', ''])


def dedicated(kind):
    port = PORTS[kind]
    with running(kind, server(kind, ['alpha'], port, False), port):
        before = read_counts()
        check_user(kind, 'alpha', port)
        time.sleep(.25)
        after = read_counts()
        delta = [after[kind + '-' + side] - before[kind + '-' + side] for side in ('up', 'down')]
        require(delta[0] >= len(UP) and delta[1] >= len(DOWN), 'missing dedicated counters')
        require(not any(after[k] != before[k] for k in after if not k.startswith(kind)), 'other listener charged')
        command('nft', 'add', 'rule', 'inet', 'may_s1', 'measure', 'oifname', 'lo', 'tcp',
                'dport', str(port), 'reject', 'with', 'tcp', 'reset')
        check_user(kind, 'alpha', port, False)
        return delta


def test(stage, marker):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    state = ROOT / 'checkpoint.json'
    if stage == 'after':
        previous = json.loads(state.read_text())
        require(previous['boot'] != boot and previous['marker'] == marker, 'different boot required')
        require(command('systemctl', 'is-active', 'may-s1-fixture.service').strip() == 'active', 'boot guard missing')
        require(hashlib.sha256(state.read_bytes()).hexdigest() == Path('digest').read_text(), 'snapshot changed')
        require('reject' in command('nft', 'list', 'table', 'inet', 'may_s1'), 'block lost')
        for kind, port in PORTS.items():
            with socket.socket() as listener:
                listener.bind((HOST, port))
                listener.listen()
                require(not port_open(port), 'local guard failed after reboot')
        return dict(new_boot=True, recovered_checkpoint=previous['counts'], boot_guard_verified=True)
    serve(tls=True)
    serve()
    result = {kind: identity(kind) for kind in PORTS}
    command('nft', '-f', '-', data=rules(False))
    for kind in PORTS:
        result[kind]['wire_delta'] = dedicated(kind)
    checkpoint = read_counts()
    state.write_text(json.dumps(dict(boot=boot, marker=marker, counts=checkpoint)))
    Path('digest').write_text(hashlib.sha256(state.read_bytes()).hexdigest())
    Path('guard.nft').write_text(rules(True))
    Path('/etc/systemd/system/may-s1-fixture.service').write_text(
        '[Unit]\nDescription=Disposable meter test only\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/usr/sbin/nft -f /root/may-s1-test/guard.nft\n[Install]\nWantedBy=multi-user.target\n')
    command('systemctl', 'enable', 'may-s1-fixture.service')
    return dict(cores=result, payload=[len(UP), len(DOWN)], checkpoint=checkpoint)


if __name__ == '__main__':
    phase, fixture = sys.argv[1:]
    require(phase in ('before', 'after') and str(uuid.UUID(fixture)) == fixture and
            Path('/etc/may-inbound-fixture').read_text().strip() == fixture and
            Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == fixture and
            socket.gethostname() == 'may-inbound-fixture', 'disposable guest required')
    HOST, NAME = '127.0.0.1', 'test.example'
    ROOT = Path('/root/may-s1-test')
    os.umask(0o077)
    ROOT.mkdir(exist_ok=True)
    os.chdir(ROOT)
    PORTS = {'xray': 31201, 'sing-box': 31202}
    IDS = {name: str(uuid.uuid4()) for name in ('alpha', 'beta')}
    UP, DOWN = secrets.token_bytes(32768), secrets.token_bytes(65536)
    if phase == 'before':
        command('openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-x509', '-days', '1',
                '-subj', '/CN=' + NAME, '-addext', 'subjectAltName=DNS:' + NAME,
                '-keyout', 'key.pem', '-out', 'cert.pem')
        PRIVATE, PUBLIC = [line.split(':')[-1].strip() for line in command(core('xray'), 'x25519').splitlines()[:2]]
    print(json.dumps(test(phase, fixture)))
