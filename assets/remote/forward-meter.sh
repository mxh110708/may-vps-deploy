#!/usr/bin/env bash
set -euo pipefail
python3 -I - <<'PY'
import base64
import json
import os
import re
import subprocess
from pathlib import Path

request = json.loads(os.environ['VPS_PARAM_METER'])
proto, port, family = request['Protocol'], request['Port'], request['Family']
identifier, stamp = request['Id'], request['Stamp']
action = request['Action']
if (proto not in ('tcp', 'udp') or family not in ('IPv4', 'IPv6') or
        type(port) is not int or not 1 <= port <= 65535 or
        not re.fullmatch('[a-f0-9]{32}', identifier) or not re.fullmatch('[a-f0-9]{64}', stamp) or
        action not in ('start', 'read', 'stop')):
    raise ValueError('invalid meter')
table = 'may_fwd_' + proto + '_' + identifier


def nft(*args, text=None):
    return subprocess.run(['nft', *args], input=text, text=True, capture_output=True,
                          check=True, timeout=10).stdout


exists = 'table inet ' + table in nft('list', 'tables').splitlines()
if action == 'start':
    if exists:
        raise ValueError('meter already exists')
    nf = family.lower()
    nft('-f', '-', text=f"""table inet {table} {{
 chain upstream {{ type filter hook input priority 25; policy accept;
  meta nfproto {nf} {proto} dport {port} counter comment "may-up-{stamp}"
 }}
 chain downstream {{ type filter hook output priority 25; policy accept;
  meta nfproto {nf} {proto} sport {port} counter comment "may-down-{stamp}"
 }}
}}
""")
    exists = True
result = dict(Present=exists, Boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
if exists:
    items = json.loads(nft('-j', 'list', 'table', 'inet', table))['nftables']
    rules = [r['rule'] for r in items if 'rule' in r]
    if len(rules) != 2 or len([r for r in items if 'chain' in r]) != 2:
        raise ValueError('unexpected meter contents')
    for key, side, field in [('Up', 'up', 'dport'), ('Down', 'down', 'sport')]:
        row, = [r for r in rules if r.get('comment') == 'may-' + side + '-' + stamp]
        if not any(expr.get('match', {}).get('right') == port and
                   expr['match']['left'].get('payload') == {'protocol': proto, 'field': field} for expr in row['expr']):
            raise ValueError('meter binding changed')
        result[key], = [expr['counter']['bytes'] for expr in row['expr'] if 'counter' in expr]
    if action == 'stop':
        nft('delete', 'table', 'inet', table)
        result['Present'] = False
print('VPSMANAGER_METER_RESULT_B64=' + base64.b64encode(json.dumps(result).encode()).decode())
print('VPSMANAGER_METER_OK')
PY
