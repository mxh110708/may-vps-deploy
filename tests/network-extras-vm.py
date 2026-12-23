"""Explicit offline tests only; no remote target argument."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import time
import uuid

PROJECT = Path(__file__).resolve().parents[1]
PINS = json.loads((PROJECT / 'tests/extra-vm-assets.json').read_text())


def verified(folder, name, suffix):
    path = folder / (name + suffix)
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != PINS[name][1]:
        raise RuntimeError('Unverified test asset ' + name)
    return path


def guest(root, args):
    spec = json.loads((root / 'manifest.private.json').read_text())
    if spec['SyntheticOnly'] is not True or spec['Debian'] != args.debian:
        raise RuntimeError('Unexpected guest')
    tag = str(uuid.UUID(spec['FixtureId']))
    ssh = ['ssh', '-i', str(root / 'id_ed25519'), '-p', str(int(spec['ManagementPort'])),
           '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(root / 'known_hosts'),
           '-o', 'ConnectTimeout=4', '-o', 'BatchMode=yes', 'root@127.0.0.1']

    def run(command, data=None):
        proc = subprocess.run(ssh + [command], input=data, capture_output=True, timeout=180)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode()[-2000:])
        return proc.stdout

    if run('cat /etc/may-inbound-fixture').decode().strip() != tag or run('cat /sys/class/dmi/id/product_uuid').decode().strip().lower() != tag:
        raise RuntimeError('Not the disposable guest')
    if args.mode == 'nft':
        run('mkdir -m700 /tmp/maytest')
        for name in ('firewall-tools','firewall-preflight','nftables-apply','network-extras'):
            run('cat > /tmp/maytest/' + name + '.sh', (PROJECT/'assets/remote'/(name+'.sh')).read_bytes())
        script = 'nft-relay-guest.py'
    elif args.mode == 'bench':
        for name in ('realm', 'gost'):
            with tarfile.open(verified(args.assets, name, '.tgz')) as archive:
                data = archive.extractfile(name).read()
            run('umask 077; cat > /tmp/' + name + ' && chmod 700 /tmp/' + name, data)
        run('umask 077; cat > /tmp/udp-forward-worker.py', (PROJECT / 'scripts/udp-forward-worker.py').read_bytes())
        script = 'relay-benchmark-guest.py'
    else:
        memory = io.BytesIO()
        with tarfile.open(fileobj=memory, mode='w') as tar:
            for name in PINS.keys() - {'realm', 'gost'}:
                tar.add(verified(args.assets / 'debs', name, '.deb'), arcname=name + '.deb')
            tar.add(PROJECT / 'scripts/network-extras.py', arcname='network-extras.py')
        run('set -e; mkdir -m700 /tmp/maytest; cd /tmp/maytest; tar xf -; '
            'for i in *.deb; do dpkg-deb -x "$i" stage; done; cp -a stage/usr/. /usr/; ldconfig', memory.getvalue())
        script = 'network-extras-guest.py'
    report = json.loads(run('python3 - ' + tag, (PROJECT / 'tests' / script).read_bytes()))
    print(json.dumps(report, indent=2))
    if args.mode == 'bench':
        if any(len(report[k]) != 3 or any('error' in trial for trial in report[k])
               for k in ('deploy', 'gost', 'realm', 'nftables')):
            raise RuntimeError('Incomplete comparison')
    elif args.mode == 'nft':
        if report.get('nft') != 'passed' or any(
                len(report['tcp_gbps'][path]) != 5 or min(report['tcp_gbps'][path]) <= 0
                for path in ('kernel', 'proxyd')):
            raise RuntimeError('Incomplete nftables test')
    elif not all(report.get(k) == 'passed' for k in ('sni', 'wire', 'shape')) or not report.get('ingress_policed'):
        raise RuntimeError('Incomplete network checks')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=['bench', 'extras', 'nft'], required=True)
    parser.add_argument('--debian', type=int, choices=[12, 13], required=True)
    for key in ('assets', 'runtime', 'core-archive', 'xray-archive', 'offline-packages'):
        parser.add_argument('--' + key, type=Path, required=True)
    args = parser.parse_args()
    root = PROJECT.parent / '.codex-tmp' / ('deploy-extra-' + uuid.uuid4().hex)
    if root.exists() or root.parent.is_symlink() or sys.flags.optimize:
        raise RuntimeError('Need a fresh isolated directory and Python assertions')
    proc = subprocess.Popen([sys.executable, PROJECT / 'tests/inbound-vm-fixture.py', '--project', PROJECT,
                             '--debian', str(args.debian), '--output', root, '--runtime', args.runtime,
                             '--core-archive', args.core_archive, '--xray-archive', args.xray_archive,
                             '--offline-packages', args.offline_packages])
    try:
        for _ in range(240):
            if proc.poll() is not None:
                raise RuntimeError('Guest failed')
            if (root / 'manifest.private.json').is_file():
                guest(root, args)
                return
            time.sleep(1)
        raise RuntimeError('Guest timeout')
    finally:
        if root.is_dir() and not root.is_symlink():
            (root / 'stop').touch()
        proc.wait(timeout=240)


if __name__ == '__main__':
    main()
