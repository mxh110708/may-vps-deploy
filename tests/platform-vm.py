"""Opt-in isolated cloud image tests. All inputs are local, with no SSH target."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

project = Path(__file__).resolve().parents[1]
cache = project.parent / '.codex-tmp'
bin = cache / 'deploy-round11-lifecycle/qemu/usr/bin'
here = project / '.tmp/extend'
if len(sys.argv) != 2:
    raise SystemExit('usage: platform-vm.py noble|bookworm|trixie')
platform = sys.argv[1]
if sys.flags.optimize or platform not in ('trixie', 'bookworm', 'noble'):
    raise SystemExit('requires assertions and a supported fixture')
arm = platform != 'noble'
extra = here.parent / 'platform'
tag = str(uuid.uuid4())
folder = cache / ('ext-platform-' + tag)
if cache.is_symlink():
    raise SystemExit('Unsafe fixture path')
folder.mkdir(mode=0o700)
os.chdir(folder)
os.environ['LD_LIBRARY_PATH'] = (
    str(here / 'qemu/usr/lib/x86_64-linux-gnu') + ':' + str(bin.parent / 'lib/x86_64-linux-gnu')
)


def cmd(args, **kw):
    out = subprocess.run(args, capture_output=True, **kw)
    if out.returncode:
        raise RuntimeError(out.stderr[-450:])
    return out.stdout.decode()


if arm:
    disk = here / 'debian-arm.qcow2'
    if platform == 'trixie':
        disk = extra / 'debian-13-genericcloud-arm64.qcow2'
        assert (
            hashlib.sha512(disk.read_bytes()).hexdigest()
            == 'd9edec26f04bb196caa6d49e351be5b2b1e34db01cfb954b4a70da605b4c64e2128b7520c8ca25e226da2c504ca56c35df186c3ee62368aa62b5a615c283135c'
        )
    else:
        assert (
            hashlib.sha512(disk.read_bytes()).hexdigest()
            == '6222af86c153874ab682f2b9f440934eff3f15a4cc1e0066f85339d05bd3a9f871de21935fe4be91a16b4738e3edf3659f0c4ebe5e722f4f96cd44842af8828c'
        )
    args = [
        here / 'qemu/usr/bin/qemu-system-aarch64',
        '-machine',
        'virt',
        '-cpu',
        'max',
        '-accel',
        'tcg,thread=multi',
        '-bios',
        here / 'qemu/usr/share/qemu-efi-aarch64/QEMU_EFI.fd',
        '-L',
        bin.parent / 'share/qemu',
    ]
else:
    disk = here / 'ubuntu.img'
    expected = '998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60'
    assert hashlib.sha256(disk.read_bytes()).hexdigest() == expected
    args = [
        bin / 'qemu-system-x86_64',
        '-enable-kvm',
        '-cpu',
        'host',
        '-vga',
        'none',
        '-bios',
        bin.parent / 'share/seabios/bios-256k.bin',
        '-L',
        bin.parent / 'share/qemu',
    ]
Path('meta-data').write_text('instance-id: ' + tag + '\nlocal-hostname: may-platform\n')
Path('user-data').write_text(
    f'''#cloud-config
ssh_pwauth: false
write_files:
  - path: /etc/may-test-id
    content: {tag}
runcmd:
  - [ bash, -c, "mkdir /mnt/may; mount -o ro /dev/vdc /mnt/may && bash /mnt/may/test {tag} > /dev/console 2>&1 || echo VM_ERROR >/dev/console" ]
'''
)
cmd(
    [
        bin / 'genisoimage',
        '-q',
        '-output',
        'seed.iso',
        '-volid',
        'cidata',
        '-joliet',
        '-rock',
        'user-data',
        'meta-data',
    ]
)
cmd([bin / 'qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', disk, 'disk.qcow2', '5G'])
files = ['test', 'traffic.py', 'old', 'new']
Path('test').write_text((project / 'tests/platform-guest.sh').read_text())
Path('traffic.py').write_text((project / 'tests/platform-traffic.py').read_text())
for file in (project / 'assets/remote').glob('*.sh'):
    Path(file.name).write_text(file.read_text())
    files.append(file.name)
manifest = json.loads((project / 'tests/platform-vm-assets.json').read_text())[platform]
for name, (_, digest) in manifest.items():
    src = extra / platform / (name + '.deb')
    assert hashlib.sha256(src.read_bytes()).hexdigest() == digest
    files.append(src)
arch = 'arm64' if arm else 'amd64'
current = json.loads((project / 'config/versions.json').read_text())['sing_box']
for stage, version, root, digest in [
    (
        'old',
        '1.14.4',
        extra,
        (
            '436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26'
            if arm
            else '699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968'
        ),
    ),
    ('new', current['version'], here if arm else project / '.tmp/s1', current['assets'][arch]['sha256']),
]:
    src = root / f'sing-box-{version}-linux-{arch}.tar.gz'
    assert hashlib.sha256(src.read_bytes()).hexdigest() == digest
    files.append(src)
    Path(stage).write_text(
        f'VPS_PARAM_VERSION={version} VPS_PARAM_ASSET_NAME={src.name} VPS_PARAM_SHA256={digest}\n'
    )
cmd([bin / 'genisoimage', '-q', '-output', 'cores.iso', '-volid', 'maycores', '-rock', *files])
args += [
    '-uuid',
    tag,
    '-m',
    '1200',
    '-smp',
    '2',
    '-display',
    'none',
    '-monitor',
    'none',
    '-serial',
    'file:serial.log',
    '-drive',
    'file=disk.qcow2,if=virtio,format=qcow2',
    '-drive',
    'file=seed.iso,if=virtio,format=raw',
    '-netdev',
    'user,id=net0,restrict=on',
    '-device',
    'virtio-net-pci,netdev=net0,romfile=',
    '-device',
    'virtio-rng-pci',
]
args += ['-drive', 'file=cores.iso,if=virtio,format=raw,readonly=on']
with Path('log').open('wb') as log:
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=log)
print('started', folder.name, flush=True)
try:
    for _ in range(660):
        if proc.poll() is not None:
            raise RuntimeError(Path('log').read_text()[-450:])
        result = Path('serial.log').read_text(errors='replace') if Path('serial.log').exists() else ''
        if 'VM_ERROR' in result:
            raise RuntimeError(result.split('VM_ERROR')[0][-570:])
        if 'PLATFORM_OK' in result:
            break
        time.sleep(2)
    else:
        raise RuntimeError('No check result: ' + result[-450:])
    report = {
        k: base64.b64decode(result.split('VPSMANAGER_' + k + '_B64=')[1].splitlines()[0]).decode()
        for k in ('OS_ID', 'OS_VERSION', 'ARCH')
    }
    report['traffic'] = re.findall(r'TRAFFIC_OK ([.0-9]+)', result)
    assert report['traffic'] == ['1.14.4', current['version'], '1.14.4']
    assert report['OS_ID'] == ('debian' if arm else 'ubuntu')
    assert report['ARCH'] == ('aarch64' if arm else 'x86_64')
    assert report['OS_VERSION'] == dict(bookworm='12', trixie='13', noble='24.04')[platform]
    for marker in (
        'DEPLOYMENT_BASELINE_OK',
        'BOOTSTRAP_OK',
        'BASE_OK',
        'CUTOVER_CONFIRMED',
        'SNAPSHOT_DELETE_OK',
        'FIREWALL_SCOPE_OK',
        'PROXY_CORE_UPDATED',
        'MANUAL_RESTORE_APPLIED',
        'PROXY_UPGRADE_FAILURE_B64=Y2hlY2tzdW0=',
    ):
        assert 'VPSMANAGER_' + marker in result, marker
    assert result.count('VPSMANAGER_FINAL_OK') >= 4
    report['baseline_and_commit'] = True
    report['ssh_both_ports_and_users'] = True
    report['checksum_rejected'] = True
    print(report)
    (extra / (platform + '.json')).write_text(json.dumps(report, indent=2))
finally:
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=25)
    print('stopped guest')
