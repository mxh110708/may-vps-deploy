"""Single managed TCP listener. No sockets, public API or client credentials."""
import calendar
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from zoneinfo import ZoneInfo

ROOT = Path('/var/lib/may-budget')
UNITS = Path('/etc/systemd/system')
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def require(ok):
    if not ok:
        raise ValueError('budget state mismatch')


def cmd(*args, data=None):
    return subprocess.run(args, input=data, text=True, check=True, capture_output=True, timeout=12).stdout


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not info.st_uid and not info.st_mode & 0o022)
    return path.read_text()


def write(path, value, mode=0o600):
    if path.exists():
        regular(path)
    require(not path.is_symlink())
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w') as f:
        os.fchmod(f.fileno(), mode)
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pack(doc):
    return json.dumps(doc, sort_keys=True, separators=(',', ':'))


def checksum(doc):
    return hashlib.sha256(pack(doc).encode()).hexdigest()


def period(now, policy):
    if not policy['Day']:
        return 'total'
    local = dt.datetime.fromtimestamp(now, ZoneInfo(policy['Zone']))
    month = local.replace(day=1)
    if local.day < min(policy['Day'], calendar.monthrange(local.year, local.month)[1]):
        month -= dt.timedelta(days=1)
    return month.strftime('%Y-%m')


def check_target(p):
    model = json.loads(regular(Path('/etc/may-inbounds/model.json')))['Model']
    row, = [i for i in model['Inbounds'] if i['Id'] == p['Inbound']]
    require(row['Protocol'] in ('Reality', 'AnyTLS') and row['Listener']['Port'] == p['Port'])
    require(len(row['UserIds']) == 1 and p['Port'] >= 1024 and
            sum(i['Listener']['Port'] == p['Port'] for i in model['Inbounds']) == 1)
    return row


def rules(table, port, replace=False):
    # Two monotonically increasing wire counters. The lease is closed on boot.
    prefix = f'delete table inet {table}\n' if replace else ''
    cmd('nft', '-f', '-', data=prefix + f"""table inet {table} {{
 set permit {{ type inet_service; flags timeout; }}
 chain inbound {{ type filter hook input priority -25; policy accept;
  tcp dport {port} tcp dport @permit counter accept comment "up"
  tcp dport {port} reject with tcp reset
 }}
 chain outbound {{ type filter hook output priority -25; policy accept;
  tcp sport {port} tcp sport @permit counter accept comment "down"
  tcp sport {port} tcp flags & rst == rst accept
  tcp sport {port} reject with tcp reset
 }}
}}
""")


def lease(table, port, allow, enforced=True):
    change = f'flush set inet {table} permit\n'
    if allow:
        ttl = ' timeout 30s' if enforced else ''
        change += f'add element inet {table} permit {{ {port}{ttl} }}\n'
    cmd('nft', '-f', '-', data=change)


def sample(s, raw, now):
    p = s['Policy']
    cycle = period(now, p)
    delta = [a-b for a, b in zip(raw, s['Raw'])]
    if min(delta) < 0 or now < s['Unix'] or cycle < s['Period']:
        s['Fault'] = 'counter-or-clock'
        delta = [0, 0]
    if cycle != s['Period'] and not s.get('Fault'):
        s['Used'] = 0
        s['Period'] = cycle
    s['Raw'] = raw
    days = s.setdefault('Days', {})
    local = dt.datetime.fromtimestamp(now, ZoneInfo(p['Zone'])).date()
    # Never apportion a long gap across calendar days. Totals stay monotonic.
    day = days.setdefault(local.isoformat(), [0, 0, 0])
    if now - s['Unix'] > 60 or s.get('Fault') or s.pop('BootGap', False):
        day[2] = 1
    day[0] += delta[0]
    day[1] += delta[1]
    for stamp in list(days):
        if stamp < (local - dt.timedelta(days=400)).isoformat():
            del days[stamp]
    s['Up'] += delta[0]
    s['Down'] += delta[1]
    s['Used'] += sum(delta)
    s['Seq'] += 1
    s['Unix'] = now
    over = p['Limit'] and s['Used'] >= p['Limit']
    expired = p['Expiry'] and now >= p['Expiry']
    s['Reason'] = s.get('Fault') or ('expired' if expired else 'quota' if over else 'open')


def run(req, source):
    key = req['Inbound']
    require(re.fullmatch('[0-9a-f]{32}', key))
    name = 'may-budget-' + key
    table = 'may_b_' + key
    root = ROOT / key
    unit = UNITS / (name + '.service')
    timer = UNITS / (name + '.timer')
    drop = UNITS / ('may-inbound-' + key + '.service.d')
    pre = drop / '50-may-budget.conf'
    helper = root / 'guard.py'
    path = root / 'state.json'
    alarm = root / 'fault'
    svc = '[Service]\nType=oneshot\nExecStart=/usr/bin/python3 -I ' + str(helper) + ' tick\n'
    clock = ('[Timer]\nOnBootSec=5s\nOnUnitActiveSec=10s\nAccuracySec=1s\n'
             '[Install]\nWantedBy=timers.target\n')
    startup = '[Service]\nExecStartPre=+/usr/bin/python3 -I ' + str(helper) + ' boot\n'
    action = req['Action']
    require(action in ('read', 'apply', 'remove', 'tick', 'boot'))
    if action == 'apply':
        policy = req['Policy']
        require(type(policy['Enforce']) is bool and type(req['Reset']) is bool and
                type(policy['Day']) is int and 0 <= policy['Day'] <= 31 and
                type(policy['Limit']) is int and policy['Limit'] >= 0 and policy['Expiry'] >= 0)
        ZoneInfo(policy['Zone'])
    if not root.exists():
        if action == 'read':
            require(not any(x.exists() for x in (unit, timer, drop)))
            return {'Revision': 0}
        require(action == 'apply' and req['Expected'] == 0 and not any(x.exists() for x in (unit, timer, drop)))
        require(not any(table in line for line in cmd('nft', 'list', 'tables').splitlines()))
        row = check_target(req)
        require(row['UserIds'] == [req['User']] and (row['Protocol'] == 'AnyTLS' or not policy['Enforce']))
        if row['Enabled']:
            require(cmd('systemctl', 'is-active', 'may-inbound-' + key + '.service').strip() == 'active')
        ROOT.mkdir(exist_ok=True, mode=0o700)
        require(ROOT.resolve() == ROOT and not ROOT.stat().st_uid and not ROOT.stat().st_mode & 0o022)
        root.mkdir(mode=0o700)
    require(root.resolve() == root and not root.stat().st_uid and not root.stat().st_mode & 0o022)
    with os.fdopen(os.open(root / 'lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'w') as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        now = int(time.time())
        initial = not path.exists()
        was_open = False
        if initial:
            require(action == 'apply' and req['Expected'] == 0 and list(root.iterdir()) == [root / 'lock'])
            s = dict(Revision=0, Inbound=key, Port=req['Port'], Grant=req['Grant'], Boot=BOOT,
                     Unix=now, Seq=0, Up=0, Down=0, Raw=[0, 0], Used=0, Period=period(now, req['Policy']))
        else:
            for file, expected in ((unit, svc), (timer, clock), (pre, startup), (helper, source)):
                require(regular(file) == expected)
            doc = json.loads(regular(path))
            s = doc['state']
            require(checksum(s) == doc['hash'] and s['Inbound'] == key)
            if action == 'read':
                require(s['Grant'] == req['Grant'] and not alarm.exists())
                require(cmd('systemctl', 'is-active', timer.name).strip() == 'active')
                return s
            check_target(s)
            was_open = s['Reason'] == 'open' or not s['Policy']['Enforce']
        if action in ('apply', 'remove'):
            require(req['Grant'] == s['Grant'] and req['Port'] == s['Port'] and req['Expected'] == s['Revision'])
            current = check_target(req)
            require(current['UserIds'] == [req['User']])
            if action == 'apply':
                require(current['Protocol'] == 'AnyTLS' or not policy['Enforce'])
        port = s['Port']
        if initial or BOOT != s['Boot']:
            if not initial:
                s['Gap'] = True
                s['BootGap'] = True
            s['Raw'] = [0, 0]
            s['Boot'] = BOOT
            rules(table, port, table in cmd('nft', 'list', 'tables'))
            if initial or not s['Policy']['Enforce']:
                lease(table, port, True, False)
        data = json.loads(cmd('nft', '-j', 'list', 'table', 'inet', table))['nftables']
        values = {r['rule']['comment']: v['counter']['bytes'] for r in data if 'rule' in r
                  for v in r['rule']['expr'] if 'counter' in v}
        raw = [values['up'], values['down']]
        if not initial and action in ('apply', 'remove'):
            sample(s, raw, now)
            s['Seq'] -= int(action == 'apply')
        if action == 'remove':
            require(not check_target(s)['Enabled'])
            cmd('systemctl', 'disable', '--now', timer.name)
            pre.unlink()
            drop.rmdir()
            cmd('nft', 'delete', 'table', 'inet', table)
            unit.unlink()
            timer.unlink()
            cmd('systemctl', 'daemon-reload')
            (root / 'mode').unlink()
            helper.unlink()
            path.unlink()
            alarm.unlink(missing_ok=True)
            (root / 'lock').unlink()
            root.rmdir()
            return dict(s, Revision=0, Reason='removed')
        if action == 'apply':
            p = req['Policy']
            require(0 <= p['Day'] <= 31 and p['Limit'] >= 0 and p['Expiry'] >= 0)
            if not initial and not req['Reset']:
                require((p['Day'], p['Zone']) == (s['Policy']['Day'], s['Policy']['Zone']))
            s['Policy'] = p
            s['Revision'] += 1
            if req['Reset']:
                s['Used'] = 0
                s['Period'] = period(now, p)
            if initial:
                write(helper, source)
                write(unit, svc, 0o644)
                write(timer, clock, 0o644)
                drop.mkdir(mode=0o755)
                write(pre, startup, 0o644)
        if alarm.exists():
            s['Fault'] = 'inspection-required'
        sample(s, raw, now)
        if action == 'apply':
            write(root / 'mode', 'enforce' if s['Policy']['Enforce'] else 'observe')
        write(path, pack(dict(state=s, hash=checksum(s))))
        if initial:
            cmd('systemctl', 'daemon-reload')
            cmd('systemctl', 'enable', '--now', timer.name)
        lease(table, port, s['Reason'] == 'open' or not s['Policy']['Enforce'], s['Policy']['Enforce'])
        if action != 'boot' and was_open and s['Reason'] != 'open' and s['Policy']['Enforce']:
            # End existing sessions on this one dedicated process. Never start a stopped listener.
            cmd('systemctl', '--no-block', 'try-restart', 'may-inbound-' + key + '.service')
        return s


def local():
    helper = Path(__file__)
    key = helper.parent.name
    try:
        run(dict(Inbound=key, Action=sys.argv[1]), regular(helper))
    except Exception:
        write(helper.parent / 'fault', 'inspection-required')
        if regular(helper.parent / 'mode') == 'observe':
            return
        if re.fullmatch('[0-9a-f]{32}', key):
            table = 'may_b_' + key
            try:
                lease(table, 0, False)
            except Exception:
                # No trustworthy counter table. Stop only this managed listener.
                cmd('systemctl', '--no-block', 'stop', 'may-inbound-' + key + '.service')
        raise


if __name__ == '__main__':
    os.umask(0o077)
    local()
