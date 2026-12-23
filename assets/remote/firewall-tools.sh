#!/usr/bin/env bash
# Limit maintenance and recovery to the application's inet/filter table.
may_firewall() {
  python3 - "$@" <<'PY'
import hashlib, ipaddress, json, os, re, subprocess, sys, tarfile
from pathlib import Path
action = sys.argv[1]
config = Path('/etc/nftables.conf')

def wireguard_peer_rules(slot):
    value = json.loads(os.environ.get('VPS_PARAM_WIREGUARD_RULE' + ('_2' if slot else ''), 'null'))
    if value is None: return []
    # Only generated peer fields are consumed; no user-provided nft expressions.
    if not isinstance(value, dict): raise SystemExit('Invalid WireGuard firewall record.')
    try:
        endpoint = ipaddress.ip_address(value['Endpoint'])
        local, peer = (ipaddress.ip_address(value[k]) for k in ('LocalAddress', 'PeerAddress'))
        port = value['ListenPort']
    except (KeyError, ValueError, TypeError): raise SystemExit('Invalid WireGuard firewall addresses.')
    if type(port) is not int or not 1024 <= port <= 65535 or local.version != 4 or peer.version != 4 or local == peer or not local.is_private or not peer.is_private or endpoint.is_loopback or endpoint.is_unspecified or endpoint.is_multicast: raise SystemExit('Invalid WireGuard firewall scope.')
    prefix = 'ip6' if endpoint.version == 6 else 'ip'
    return [prefix+' saddr '+str(endpoint)+' udp dport '+str(port)+' accept', 'iifname "maywg'+str(slot)+'" ip saddr '+str(peer)+' ip daddr '+str(local)+' accept']

def wireguard_rules(): return wireguard_peer_rules(0) + wireguard_peer_rules(1)

if action == 'render-wireguard':
    print('\n'.join('    '+rule for rule in wireguard_rules()), end=''); raise SystemExit(0)

def hysteria_redirects():
    mappings = json.loads(os.environ.get('VPS_PARAM_HYSTERIA_REDIRECTS', '[]'))
    if not isinstance(mappings, list) or len(mappings) > 16: raise SystemExit('Invalid Hysteria redirect catalogue.')
    lines, claimed = [], set()
    for value in mappings:
        if not isinstance(value, dict) or set(value) != {'Address', 'Port', 'Ports'}: raise SystemExit('Invalid Hysteria redirect fields.')
        port, ports = value['Port'], value['Ports']
        if type(port) is not int or not 1 <= port <= 65535 or not isinstance(ports, list) or not 2 <= len(ports) <= 256 or any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(set(ports)) != len(ports) or port not in ports or claimed.intersection(ports): raise SystemExit('Invalid or overlapping Hysteria redirect ports.')
        claimed.update(ports)
        try: address = ipaddress.ip_address(value['Address'])
        except (ValueError, TypeError): raise SystemExit('Invalid Hysteria redirect address.')
        if address.is_loopback or address.is_multicast or address.version == 6 and (address.ipv4_mapped or address.scope_id): raise SystemExit('Unsupported Hysteria redirect address.')
        members = ','.join(map(str, sorted(p for p in ports if p != port)))
        families = (4, 6) if address == ipaddress.ip_address('::') else (address.version,)
        for family in families:
            scope = 'meta nfproto ipv'+str(family) if address.is_unspecified else ('ip' if family == 4 else 'ip6')+' daddr '+str(address)
            target='redirect to :'+str(port) if address.is_unspecified else 'dnat '+('ip' if family==4 else 'ip6')+' to '+(str(address) if family==4 else '['+str(address)+']')+':'+str(port)
            lines.append('    '+scope+' udp dport { '+members+' } counter '+target)
    return '' if not lines else '  chain may_hysteria_hopping {\n    type nat hook prerouting priority -100; policy accept;\n'+'\n'.join(lines)+'\n  }\n'

if action == 'render-hysteria':
    print(hysteria_redirects(), end=''); raise SystemExit(0)
def regular(path):
    if path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents):
        raise SystemExit('Linked or missing firewall file.')
def table(text):
    match = re.search(r'(?ms)^table inet filter\s*\{(?!\s*\}).*\}\s*$', text)
    if not match: raise SystemExit('Unsupported managed firewall layout.')
    prefix = '\n'.join(line for line in text[:match.start()].splitlines() if line.strip() and not line.startswith('#'))
    if prefix not in ('', 'flush ruleset', 'table inet filter {}\nflush table inet filter', 'table inet filter {}\nflush table inet filter\ndelete table inet filter'):
        raise SystemExit('Unmanaged firewall commands; review required.')
    return match.group()
def canonical(text):
    text = re.sub(r'(?m)^\s*#.*$', '', table(text))
    def source(match):
        networks = []
        for value in match[2].strip('{} ').split(','):
            value = value.strip()
            if '-' in value:
                first, last = value.split('-', 1)
                networks.extend(ipaddress.summarize_address_range(ipaddress.ip_address(first.strip()), ipaddress.ip_address(last.strip())))
            else:
                networks.append(ipaddress.ip_network(value, strict=False))
        return match[1] + ','.join(str(n) for n in ipaddress.collapse_addresses(networks))
    text = re.sub(r'(\bip6?\s+saddr\s+)(\{[^}\n]+\}|[0-9a-fA-F.:/]+(?:-[0-9a-fA-F.:]+)?)', source, text)
    text = re.sub(r'priority filter\b', 'priority 0', text)
    text = re.sub(r'ct status 0x20\b','ct status dnat',text)
    text = re.sub(r'ct state 0x2 counter','ct state established counter',text)
    text = re.sub(r'priority srcnat\b', 'priority 100', text)
    text = re.sub(r'priority dstnat\b', 'priority -100', text)
    text = re.sub(r'meta nfproto 2\b', 'meta nfproto ipv4', text)
    text = re.sub(r'meta nfproto 10\b', 'meta nfproto ipv6', text)
    text = re.sub(r'counter packets [0-9]+ bytes [0-9]+', 'counter', text)
    text = re.sub(r'ip protocol 1\b', 'ip protocol icmp', text)
    text = re.sub(r'ip6 nexthdr 58\b', 'ip6 nexthdr ipv6-icmp', text)
    def states(match):
        known = {1: 'invalid', 2: 'established', 4: 'related'}
        values = [known.get(int(value, 16), value) for value in match[1].split(',')]
        expression = values[0] if len(values) == 1 else '{ '+', '.join(values)+' }'
        return 'ct state '+expression+' '+match[2]
    text = re.sub(r'ct state (0x[0-9a-f]+(?:,0x[0-9a-f]+)*) (accept|drop)', states, text)
    text = re.sub(r'ct state (established,related|related,established)', 'ct state { established, related }', text)
    if any(value not in ('lo', 'maywg0', 'maywg1') for value in re.findall(r'"([^"\n]*)"', text)): raise SystemExit('Unsupported firewall string expression.')
    def address(match):
        try: return str(ipaddress.ip_address(match.group()))
        except ValueError: return match.group()
    text = re.sub(r'[0-9a-fA-F]*:[0-9a-fA-F:]+', address, text)
    def members(match):
        values = [v.strip().strip('"') for v in match.group(1).split(',')]
        return ','.join(sorted(values))
    text = re.sub(r'\{\s*([\w.:, -]+)\s*\}', members, text)
    # Only adjacent accept rules are interchangeable. Never move a rule across
    # a drop, a chain boundary or the privileged loopback exception.
    def sortable(line): return re.search(r'\baccept\s*$', line) and not re.search(r'\biifname\b', line)
    lines, block = [], []
    def flush():
        ports, other = set(), []
        for line in block:
            match = re.fullmatch(r'tcp dport ([0-9, ]+) accept', line)
            if match: ports.update(int(p) for p in match[1].split(','))
            else: other.append(line)
        if ports: other.append('tcp dport '+','.join(map(str, sorted(ports)))+' accept')
        lines.extend(sorted(other)); block.clear()
    for line in (line.strip() for line in text.splitlines() if line.strip()):
        if sortable(line): block.append(line)
        else: flush(); lines.append(line)
    flush(); text = '\n'.join(lines)
    return re.sub(r'[\s;"\']+', '', text)
def runtime():
    value = subprocess.run(['nft', '-s', '-nn', 'list', 'table', 'inet', 'filter'], capture_output=True, text=True, check=True).stdout
    return canonical(value)
def identity():
    regular(config)
    return {'File': hashlib.sha256(config.read_bytes()).hexdigest(), 'Table': hashlib.sha256(runtime().encode()).hexdigest()}
def matches(state):
    current = identity()
    return all(current[key] in (state['Original'][key], state.get('Applied', {}).get(key)) for key in current)
def scoped(text):
    # Flushing removes rules but keeps base chains and their hooks. Recreate
    # the verified owned table atomically so disabled NAT chains disappear too;
    # other tables and conntrack entries remain outside this operation.
    return '#!/usr/sbin/nft -f\n# Managed by May VPS Manager.\ntable inet filter {}\nflush table inet filter\ndelete table inet filter\n\n' + table(text)

def baseline_identity():
    if config.exists(): regular(config)
    elif config.is_symlink() or any(p.is_symlink() for p in config.parents): raise SystemExit('Linked firewall configuration.')
    tables = json.loads(subprocess.run(['nft', '-j', 'list', 'tables'], capture_output=True, text=True, check=True).stdout)
    present = any(item.get('table', {}).get('family') == 'inet' and item.get('table', {}).get('name') == 'filter' for item in tables['nftables'])
    return {'File': hashlib.sha256(config.read_bytes()).hexdigest() if config.exists() else None,
            'Table': hashlib.sha256(runtime().encode()).hexdigest() if present else None}

def baseline_matches(state):
    current = baseline_identity()
    return state.get('Version') == 2 and state.get('Kind') == 'Deployment' and all(current[key] in (state['Original'][key], state.get('BeforeApply', {}).get(key), state.get('Applied', {}).get(key)) for key in current)

def baseline_action():
    root = Path(sys.argv[2])
    if not re.fullmatch(r'/root/may-vps-manager-transaction-baselines/[a-f0-9]{32}', str(root)) or root.is_symlink() or any(p.is_symlink() for p in root.parents): raise SystemExit('Invalid deployment firewall scope.')
    regular(root/'baseline.complete')
    statefile = root/'firewall-state.json'
    if action == 'deployment-intent':
        candidate = Path(sys.argv[3]); regular(candidate)
        current = baseline_identity()
        if not statefile.exists():
            if current['Table'] is not None: raise SystemExit('A firewall appeared after fresh-machine audit; refusing to replace it.')
            regular(root/'files.tar.gz')
            with tarfile.open(root/'files.tar.gz') as archive:
                matches = [member for member in archive.getmembers() if member.name == 'etc/nftables.conf']
                if len(matches) > 1 or matches and not matches[0].isfile(): raise SystemExit('Invalid initial firewall snapshot.')
                original = hashlib.sha256(archive.extractfile(matches[0]).read()).hexdigest() if matches else None
            if current['File'] != original:
                # APT may add its default conffile after the baseline on a
                # minimal VPS. Accept only the package's untouched conffile.
                conffiles = subprocess.run(['dpkg-query', '-W', '-f=${Conffiles}', 'nftables'], capture_output=True, text=True, check=True).stdout
                md5 = re.findall(r'^ /etc/nftables\.conf ([a-f0-9]{32})(?:\s|$)', conffiles, re.M)
                if original is not None or current['File'] is None or len(md5) != 1 or hashlib.md5(config.read_bytes()).hexdigest() != md5[0]: raise SystemExit('Initial firewall configuration changed externally.')
            state = {'Version': 2, 'Kind': 'Deployment', 'Original': {'File': original, 'Table': None}, 'BeforeApply': current}
        else:
            regular(statefile); state = json.loads(statefile.read_text())
            if not baseline_matches(state): raise SystemExit('Deployment firewall changed externally.')
        content = scoped(candidate.read_text()); candidate.write_bytes(content.encode())
        state['Applied'] = {'File': hashlib.sha256(content.encode()).hexdigest(), 'Table': hashlib.sha256(canonical(content).encode()).hexdigest()}
        temporary = statefile.with_suffix('.new')
        if temporary.exists() or temporary.is_symlink(): raise SystemExit('Firewall intent path occupied.')
        with temporary.open('x') as output: json.dump(state, output)
        os.chmod(temporary, 0o600); os.replace(temporary, statefile)
    elif action in ('deployment-check', 'deployment-clear'):
        regular(statefile); state = json.loads(statefile.read_text())
        if not baseline_matches(state): raise SystemExit('Deployment firewall changed externally; restore refused.')
        if action == 'deployment-clear' and baseline_identity()['Table'] is not None:
            subprocess.run(['nft', 'delete', 'table', 'inet', 'filter'], check=True, capture_output=True)
    else: raise SystemExit('Unknown deployment firewall operation.')

if action.startswith('deployment-'):
    baseline_action(); raise SystemExit(0)

# Persist the strictly typed definition inside the managed table. Server-side
# re-renders and transaction snapshots therefore have a single source of truth.
def relay_parts(spec):
    def valid(ok):
        if not ok:
            raise SystemExit('Invalid IPv4 relay definition.')

    valid(
        isinstance(spec, dict)
        and set(spec) == {'Address', 'Rules'}
        and isinstance(spec['Rules'], list)
        and 1 <= len(spec['Rules']) <= 64
    )

    def address(raw):
        valid(isinstance(raw, str))
        ip = ipaddress.IPv4Address(raw)
        valid(
            not (ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved or int(ip) < 2**24)
        )
        return str(ip)

    local = address(spec['Address'])
    payload = json.dumps(spec, sort_keys=True, separators=(',', ':'))
    pre = [
        '  # may-relay-v1 ' + payload,
        '  chain may_relay_in {',
        '    type nat hook prerouting priority -101; policy accept;',
    ]
    post = ['  chain may_relay_out {', '    type nat hook postrouting priority 100; policy accept;']
    forwarding, seen = [], set()
    for row in spec['Rules']:
        valid(isinstance(row, dict) and set(row) == {'Protocol', 'Port', 'Target', 'Destination', 'Source'})
        proto, port, dest = row['Protocol'], row['Port'], row['Destination']
        valid(proto in ('tcp', 'udp') and all(type(x) is int and 1 <= x <= 65535 for x in (port, dest)))
        valid((proto, port) not in seen)
        seen.add((proto, port))
        target = address(row['Target'])
        valid(target != local and isinstance(row['Source'], str))
        net = ipaddress.IPv4Network(row['Source'])
        valid(str(net) == row['Source'])
        src = (
            ''
            if not net.prefixlen
            else 'ip saddr ' + str(net.network_address if net.prefixlen == 32 else net) + ' '
        )
        pre.append(f'    {src}ip daddr {local} {proto} dport {port} counter dnat ip to {target}:{dest}')
        # Both directions must have the requested original tuple and NAT status.
        match = f'ct status dnat ct original ip daddr {local} ct original proto-dst {port} '
        out = f'{src}ip daddr {target} {proto} dport {dest} {match}'
        back = '' if not src else src.replace('saddr', 'daddr')
        forwarding.extend(
            [
                f'    {out}counter accept',
                f'    {back}ip saddr {target} {proto} sport {dest} {match}ct state established counter accept',
            ]
        )
        post.append(f'    {out}masquerade')
    return '\n'.join(forwarding) + '\n', '\n'.join(pre + ['  }'] + post + ['  }']) + '\n'


def relay_spec(text):
    lines = [line for line in text.splitlines() if line.startswith('  # may-relay-v1 ')]
    if not lines and 'may_relay_' not in text:
        return None
    if len(lines) != 1:
        raise SystemExit('Missing or ambiguous relay definition.')
    spec = json.loads(lines[0].split('may-relay-v1 ')[1])
    for part in relay_parts(spec):
        if text.count(part) != 1:
            raise SystemExit('Relay rules differ from definition.')
    return spec


def relay_insert(text, spec):
    if not spec:
        return text
    # Refuse to divert a newly assigned local service, including UDP port hopping.
    reserved = {
        proto: set(os.environ.get('VPS_PARAM_' + proto.upper() + '_PORTS', '').split(','))
        for proto in ('tcp', 'udp')
    }
    for item in json.loads(os.environ.get('VPS_PARAM_HYSTERIA_REDIRECTS', '[]')):
        reserved['udp'].update(map(str, item['Ports']))
    for name in ('WIREGUARD_RULE', 'WIREGUARD_RULE_2'):
        peer = json.loads(os.environ.get('VPS_PARAM_' + name, 'null'))
        if peer:
            reserved['udp'].add(str(peer['ListenPort']))
    for ports in reserved.values():
        ports.add(os.environ.get('VPS_PARAM_RESTRICTED_PORT', ''))
    for row in spec['Rules']:
        if str(row['Port']) in reserved[row['Protocol']]:
            raise SystemExit('Relay overlaps local service or management port.')
    forward, chains = relay_parts(spec)
    anchor = 'type filter hook forward priority 0;'
    if text.count(anchor) != 1:
        raise SystemExit('Expected managed forwarding policy.')
    pos = text.index('\n', text.index('policy drop;', text.index(anchor))) + 1
    end = text.rindex('\n', pos, text.index('chain output {', pos)) + 1
    return text[:pos] + forward + text[pos:end] + chains + text[end:]


if action == 'relay-preserve':
    candidate = Path(sys.argv[2])
    regular(candidate)
    if config.exists() and config.is_file() and not config.is_symlink():
        active = relay_spec(config.read_text())
        if active:
            candidate.write_text(relay_insert(candidate.read_text(), active))
    raise SystemExit(0)

def verify_archive():
    if 'VPS_PARAM_TCP_PORTS' not in os.environ: return
    ports = [int(p) for p in os.environ['VPS_PARAM_TCP_PORTS'].split(',')]
    if len(ports) < 2 or any(not 1 <= p <= 65535 for p in ports): raise SystemExit('Invalid archived firewall ports.')
    rules = ['iifname "lo" accept', 'ct state invalid drop', 'ct state established,related accept', 'tcp dport { '+','.join(map(str, ports))+' } accept']
    udp = [int(p) for p in os.environ.get('VPS_PARAM_UDP_PORTS', '').split(',') if p]
    if any(not 1 <= p <= 65535 for p in udp): raise SystemExit('Invalid archived UDP ports.')
    if udp: rules.append('udp dport { '+','.join(map(str, udp))+' } accept')
    restricted = os.environ.get('VPS_PARAM_RESTRICTED_PORT', '')
    if restricted:
        if not restricted.isdigit() or not 1 <= int(restricted) <= 65535: raise SystemExit('Invalid restricted port.')
        for key, prefix, family in [('ALLOWED_IPV4S', 'ip', 4), ('ALLOWED_IPV6S', 'ip6', 6)]:
            values = [ipaddress.ip_address(p) for p in os.environ.get('VPS_PARAM_'+key, '').split(',') if p]
            if any(p.version != family for p in values): raise SystemExit('Invalid trusted family.')
            if values:
                for protocol in ('tcp', 'udp'): rules.append(prefix+' saddr { '+','.join(map(str, values))+' } '+protocol+' dport '+restricted+' accept')
    rules += wireguard_rules()
    rules += ['udp sport 67 udp dport 68 accept', 'udp sport 547 udp dport 546 accept', 'ip protocol icmp accept', 'ip6 nexthdr ipv6-icmp accept']
    expected = 'table inet filter {\n  chain input {\n type filter hook input priority 0;\n policy drop;\n'+'\n'.join(rules)+'\n}\nchain forward {\n type filter hook forward priority 0; policy drop;\n}\nchain output {\n type filter hook output priority 0; policy accept;\n}\n'+hysteria_redirects()+'}'
    expected=relay_insert(expected,relay_spec(config.read_text()))
    if canonical(config.read_text()) != canonical(expected): raise SystemExit('Firewall differs from the managed archive; review required.')

def relay_action():
    import base64, tempfile

    request = json.loads(os.environ['VPS_PARAM_EXTRA'])
    op = request['Action']
    if (
        request['Kind'] != 'nft'
        or op not in ('inspect', 'apply', 'remove')
        or 'VPS_PARAM_TCP_PORTS' not in os.environ
    ):
        raise SystemExit('Invalid managed relay operation.')
    regular(config)
    info = config.stat()
    if info.st_uid or info.st_mode & 0o022 or info.st_nlink != 1:
        raise SystemExit('Unsafe firewall ownership.')
    before = config.read_text()
    if '# Managed by May VPS Manager.' not in before or 'flush ruleset' in before:
        raise SystemExit('Managed nftables required.')
    spec = relay_spec(before)
    verify_archive()
    if canonical(before) != runtime():
        raise SystemExit('Firewall drift detected.')

    def digest(item):
        return hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest() if item else 'Absent'

    forwarding = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1'

    def ready(item):
        if not item or not forwarding:
            return False
        interfaces = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'up']))
        return any(a['local'] == item['Address'] for dev in interfaces for a in dev.get('addr_info', []))

    if op != 'inspect':
        if os.environ.get('VPS_PARAM_NFT_WRITE') != 'true':
            raise SystemExit('Missing write lock.')
        if request['Expected'] != digest(spec) or (op == 'apply') != (spec is None):
            raise SystemExit('Relay version changed.')
        if op == 'apply':
            spec = request['Config']
            after = relay_insert(before, spec)
            if not ready(spec):
                raise SystemExit('Need a local address and pre-enabled IPv4 forwarding.')
            for row in spec['Rules']:
                proto = row['Protocol']
                occupied = subprocess.check_output(
                    ['ss', '-H', '-ln' + proto[0], 'sport = :' + str(row['Port'])]
                )
                if occupied.strip():
                    raise SystemExit('Relay port occupied.')
                route = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'get', row['Target']]))
                if not route or route[0].get('type', 'unicast') != 'unicast' or route[0].get('dev') == 'lo':
                    raise SystemExit('Relay target must be remote.')
        else:
            after = before
            for part in relay_parts(spec):
                after = after.replace(part, '')
            spec = None
        after = scoped(after)

        def apply(text, check=False):
            subprocess.run(
                ['nft'] + (['-c'] if check else []) + ['-f', '-'], input=text, text=True, check=True
            )

        def persist(text):
            with tempfile.NamedTemporaryFile(dir=config.parent, delete=False, mode='w') as f:
                os.fchown(f.fileno(), info.st_uid, info.st_gid)
                os.fchmod(f.fileno(), info.st_mode & 0o777)
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.replace(f.name, config)

        apply(after, True)
        if config.read_text() != before or runtime() != canonical(before):
            raise SystemExit('Concurrent change.')
        apply(after)
        try:
            if runtime() != canonical(after) or config.read_text() != before:
                raise RuntimeError('Relay verification failed.')
            persist(after)
        except BaseException:
            apply(scoped(before))
            raise
    reply = dict(Hash=digest(spec), Active=ready(spec), Config=spec, IPv4Forwarding=forwarding)
    print('VPSMANAGER_EXTRA_STATE_B64=' + base64.b64encode(json.dumps(reply).encode()).decode())
    print('VPSMANAGER_EXTRA_OK')


if action == 'relay':
    relay_action()
    raise SystemExit(0)

if action == 'check':
    regular(config)
    verify_archive()
    if canonical(config.read_text()) != runtime(): raise SystemExit('Managed firewall runtime has drifted; review required.')
    print('VPSMANAGER_FIREWALL_SCOPE_OK')
elif action == 'snapshot':
    destination = Path(sys.argv[2]); regular(config)
    verify_archive()
    if canonical(config.read_text()) != runtime(): raise SystemExit('Managed firewall runtime has drifted; review required.')
    destination.write_text(json.dumps({'Version': 1, 'Original': identity()}))
elif action == 'intent':
    statefile, candidate = map(Path, sys.argv[2:]); regular(statefile); regular(candidate)
    state = json.loads(statefile.read_text())
    if not matches(state): raise SystemExit('Firewall changed after review.')
    content = scoped(candidate.read_text()); candidate.write_bytes(content.encode())
    state['Applied'] = {'File': hashlib.sha256(content.encode()).hexdigest(), 'Table': hashlib.sha256(canonical(content).encode()).hexdigest()}
    statefile.write_text(json.dumps(state))
elif action == 'restore':
    statefile, backup, output = map(Path, sys.argv[2:]); regular(statefile); regular(backup)
    state = json.loads(statefile.read_text())
    if not matches(state): raise SystemExit('Firewall changed externally; restore refused.')
    if hashlib.sha256(backup.read_bytes()).hexdigest() != state['Original']['File']: raise SystemExit('Firewall backup changed.')
    output.write_bytes(scoped(backup.read_text()).encode())
else:
    raise SystemExit('Unknown firewall operation.')
PY
}
