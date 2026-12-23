"""Opt-in, independently owned server listeners and link shaping."""
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile

ROOT = Path('/etc/may-network-extras')
UNITS = Path('/etc/systemd/system')


def require(condition):
    if not condition:
        raise ValueError('invalid or occupied network resource')


def command(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, timeout=30, check=True).stdout.strip()


def port(number):
    require(type(number) is int and 1 <= number <= 65535)
    return number


def sni(settings):
    require(set(settings) == {'Port', 'Routes'} and 1 <= len(settings['Routes']) <= 32)
    listen = port(settings['Port'])
    lines = ['global', '    maxconn 2048', 'defaults', '    mode tcp', '    timeout connect 5s',
             '    timeout client 1h', '    timeout server 1h', 'frontend shared', f'    bind 0.0.0.0:{listen}',
             '    tcp-request inspect-delay 5s', '    tcp-request content accept if { req.ssl_hello_type 1 }']
    backends = []
    seen = set()
    for i, rule in enumerate(settings['Routes']):
        name, target = rule['Domain'], port(rule['Target'])
        require(set(rule) == {'Domain', 'Target'} and target != listen and name not in seen and
                len(name) <= 253 and '.' in name and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                                                       for part in name.split('.')))
        seen.add(name)
        lines.append(f'    use_backend dst{i} if {{ req.ssl_sni -i {name} }}')
        backends += [f'backend dst{i}', f'    server local 127.0.0.1:{target}']
    return '\n'.join(lines + backends) + '\n'


def wire(settings, private):
    require(set(settings) == {'Port', 'PublicKey', 'Network'})
    network = ipaddress.IPv4Network(settings['Network'])
    require(network.prefixlen == 30 and any(network.subnet_of(ipaddress.IPv4Network(n)) for n in
            ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
    for key in (private, settings['PublicKey']):
        value = base64.b64decode(key, validate=True)
        require(len(value) == 32 and any(value) and base64.b64encode(value).decode() == key)
    return ('[Interface]\nAddress = ' + str(network[1]) + '/30\nPrivateKey = ' + private +
            '\nListenPort = ' + str(port(settings['Port'])) + '\n\n[Peer]\nPublicKey = ' +
            settings['PublicKey'] + '\nAllowedIPs = ' + str(network[2]) + '/32\n')


def speed(number):
    require(type(number) is int and 1 <= number <= 100000)
    return f'{number}mbit'


def shapes(settings):
    dev = settings['Device']
    require(set(settings) <= {'Device', 'Total', 'Rules', 'Ingress'} and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', dev)
            and dev != 'lo' and len(settings['Rules']) <= 64)
    total = speed(settings['Total'])
    ops = [['qdisc', 'add', 'dev', dev, 'root', 'handle', '7a10:', 'htb', 'default', '2'],
           ['class', 'add', 'dev', dev, 'parent', '7a10:', 'classid', '7a10:1', 'htb', 'rate', total, 'ceil', total]]
    # Per-class ceilings. Equal minimum shares divide the parent budget, including default traffic.
    share = str(max(1, settings['Total'] * 1000 // (len(settings['Rules']) + 1))) + 'kbit'
    seen = set()
    for i, rule in enumerate([None] + settings['Rules'], 2):
        cid = f'7a10:{i:x}'
        cap = total if not rule else speed(rule['Mbps'])
        rate = share if not rule or rule['Mbps'] * 1000 >= int(share[:-4]) else cap
        ops.append(['class', 'add', 'dev', dev, 'parent', '7a10:1', 'classid', cid, 'htb', 'rate', rate, 'ceil', cap])
        ops.append(['qdisc', 'add', 'dev', dev, 'parent', cid, 'fq'])
        if rule is None:
            continue
        require(set(rule) == {'Protocol', 'Port', 'Mbps'} and rule['Mbps'] <= settings['Total'])
        match = (rule['Protocol'], port(rule['Port']))
        require(match not in seen and match[0] in ('tcp', 'udp'))
        seen.add(match)
        for family in ('ip', 'ipv6'):
            ops.append(['filter', 'add', 'dev', dev, 'protocol', family, 'parent', '7a10:', 'pref',
                        str(i * 2 + int(family == 'ipv6')), 'flower', 'ip_proto', match[0],
                        'src_port', str(match[1]), 'classid', cid])
    inbound = settings.get('Ingress', 0)
    if inbound:
        ops.append(['qdisc', 'add', 'dev', dev, 'handle', 'ffff:', 'ingress'])
        ops.append(['filter', 'add', 'dev', dev, 'parent', 'ffff:', 'protocol', 'all', 'pref', '1',
                    'matchall', 'action', 'police', 'rate', speed(inbound), 'burst',
                    f'{max(64, inbound * 2)}k', 'conform-exceed', 'drop/ok'])
    return ops


def disk(path):
    info = path.lstat()
    require(path.is_file() and not path.is_symlink() and not info.st_uid and info.st_nlink == 1 and not info.st_mode & 0o022)
    return path.read_text()


def sha(data):
    return hashlib.sha256(data.encode()).hexdigest()


def tc_state(dev):
    rows = []
    for kind in ('qdisc', 'class', 'filter'):
        args = ['tc', '-j', kind, 'show', 'dev', dev]
        if kind == 'filter':
            args.extend(['parent', '7a10:'])
        text = command(*args) if kind == "qdisc" else command("tc", *args[2:])
        if kind != 'filter':
            require(text and '7a10:' in text)
        rows.append(text)
    if any(x.get('kind') == 'ingress' for x in json.loads(rows[0])):
        rows.append(command('tc', 'filter', 'show', 'dev', dev, 'parent', 'ffff:'))
    return sha(json.dumps(rows, sort_keys=True))


def create_file(path, text, mode=0o600):
    with path.open('x') as f:
        os.fchmod(f.fileno(), mode)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


def execute(request):
    kind = request['Kind']
    action = request['Action']
    require(kind in ('sni', 'wire', 'shape') and action in ('inspect', 'apply', 'remove'))
    os.umask(0o077)
    folder = Path('/run/may-extra-shape') if kind == 'shape' else ROOT / kind
    unit = UNITS / ('may-extra-' + kind + '.service')
    config = folder / ('mayclient.conf' if kind == 'wire' else 'config')
    record = folder / 'state.json'
    for path in (ROOT, folder, unit, Path(str(unit) + '.d')):
        require(not path.is_symlink() and path.resolve() == path)
        if path.is_dir():
            require(not path.stat().st_uid and not path.stat().st_mode & 0o022)
    require(not Path(str(unit) + '.d').exists())
    if folder.exists():
        state = json.loads(disk(record))
        require(state['Kind'] == kind and state['Owner'] == 'May.Network.v1')
        expected = {record}
        if kind == 'shape':
            dev = state['Config']['Device']
            shapes(state['Config'])
            require(state['Boot'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
                    tc_state(dev) == state['Tc'])
            active = True
        else:
            expected.add(config)
            require(sha(disk(config)) == state['ConfigHash'] and sha(disk(unit)) == state['UnitHash'])
            require(command('systemctl', 'show', '-p', 'FragmentPath', '--value', unit.name) == str(unit))
            active = subprocess.run(['systemctl', 'is-active', '--quiet', unit.name]).returncode == 0
        require(set(folder.iterdir()) == expected)
        digest = sha(disk(record))
        if action == 'inspect':
            return dict(Hash=digest, Active=active, Config=state['Config'], Server=state.get('Server', ''))
        require(action == 'remove' and request['Expected'] == digest)
        if kind == 'shape':
            if state['Config'].get('Ingress'):
                command('tc', 'qdisc', 'del', 'dev', dev, 'ingress')
            command('tc', 'qdisc', 'del', 'dev', dev, 'root', 'handle', '7a10:')
        else:
            command('systemctl', 'disable', '--now', unit.name)
            require(subprocess.run(['systemctl', 'is-active', '--quiet', unit.name]).returncode != 0)
            unit.unlink()
            command('systemctl', 'daemon-reload')
            config.unlink()
        record.unlink()
        folder.rmdir()
        return dict(Hash='Absent', Active=False)
    require(not unit.exists())
    if action == 'inspect':
        return dict(Hash='Absent', Active=False)
    require(action == 'apply' and request['Expected'] == 'Absent')
    settings = request['Config']
    state = dict(Kind=kind, Owner='May.Network.v1', Config=settings)
    if kind == 'shape':
        ops = shapes(settings)
        dev = settings['Device']
        # Never replace an administrator's explicit qdisc, including existing HTB trees.
        live = json.loads(command('tc', '-j', 'qdisc', 'show', 'dev', dev))
        require(len(live) == 1 and live[0]['handle'] == '0:' and live[0]['kind'] in ('noqueue', 'fq', 'fq_codel', 'pfifo_fast'))
    else:
        require(not any((Path(prefix) / unit.name).exists() for prefix in ('/run/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system')))
        if kind == 'sni':
            content = sni(settings)
            for row in settings['Routes']:
                with socket.create_connection(('127.0.0.1', row['Target']), timeout=2):
                    pass
            service = ('DynamicUser=yes\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
                       'NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
                       'ExecStart=/usr/sbin/haproxy -db -f ' + str(config))
        else:
            require(shutil.which('wg-quick') and not Path('/sys/class/net/mayclient').exists())
            private = command('wg', 'genkey')
            content = wire(settings, private)
            state['Server'] = command('wg', 'pubkey', data=private + '\n')
            network = ipaddress.IPv4Network(settings['Network'])
            for route in json.loads(command('ip', '-j', '-4', 'route', 'show', 'table', 'all')):
                if route.get('dst', 'default') != 'default':
                    require(not network.overlaps(ipaddress.IPv4Network(route['dst'], strict=False)))
            service = ('Type=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/wg-quick up ' + str(config) +
                       '\nExecStop=/usr/bin/wg-quick down ' + str(config))
        with socket.socket(type=socket.SOCK_STREAM if kind == 'sni' else socket.SOCK_DGRAM) as probe:
            probe.bind(('0.0.0.0', settings['Port']))
        unit_text = ('[Unit]\nDescription=May managed ' + kind + '\nAfter=network-online.target\n[Service]\n' +
                     service + '\n[Install]\nWantedBy=multi-user.target\n')
    if kind != 'shape' and not ROOT.exists():
        ROOT.mkdir(mode=0o755)
        ROOT.chmod(0o755)
    folder.mkdir(mode=0o755 if kind == 'sni' else 0o700)
    if kind == 'sni':
        folder.chmod(0o755)
    created = []
    shaped = ingress = False
    try:
        if kind == 'shape':
            for op in ops:
                command('tc', *op)
                shaped = True
                ingress |= op[-1] == 'ingress'
            state['Tc'] = tc_state(dev)
            state['Boot'] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        else:
            create_file(config, content, 0o644 if kind == 'sni' else 0o600)
            created.append(config)
            if kind == 'sni':
                command('haproxy', '-c', '-f', str(config))
            create_file(unit, unit_text, 0o644)
            created.append(unit)
            command('systemctl', 'daemon-reload')
            command('systemctl', 'enable', '--now', unit.name)
            command('systemctl', 'is-active', unit.name)
            if kind == 'wire':
                require(command('wg', 'show', 'mayclient', 'peers') == settings['PublicKey'])
            state.update(UnitHash=sha(unit_text), ConfigHash=sha(content))
        create_file(record, json.dumps(state, sort_keys=True))
        created.append(record)
        return execute(dict(Kind=kind, Action='inspect'))
    except Exception:
        if ingress:
            command('tc', 'qdisc', 'del', 'dev', dev, 'ingress')
        if shaped:
            command('tc', 'qdisc', 'del', 'dev', dev, 'root', 'handle', '7a10:')
        if unit in created:
            command('systemctl', 'disable', '--now', unit.name)
            unit.unlink()
            command('systemctl', 'daemon-reload')
        for path in reversed(created):
            if path != unit:
                path.unlink()
        folder.rmdir()
        raise


def main():
    with os.fdopen(os.open('/run/may-network-extras.lock', os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result = execute(json.loads(os.environ['VPS_PARAM_EXTRA']))
        print('VPSMANAGER_EXTRA_STATE_B64=' + base64.b64encode(json.dumps(result).encode()).decode())
        print('VPSMANAGER_EXTRA_OK')


if __name__ == '__main__':
    main()
