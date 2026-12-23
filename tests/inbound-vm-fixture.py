"""Explicit disposable Debian fixture for --inbounds-vm; never production."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import time
import uuid
import ipaddress
import secrets
import zipfile
import re


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--core-archive', required=True, type=Path)
    parser.add_argument('--xray-archive', required=True, type=Path)
    parser.add_argument('--project', required=True, type=Path)
    parser.add_argument('--debian', required=True, type=int, choices=(12, 13))
    parser.add_argument('--quic', action='store_true')
    parser.add_argument('--access', action='store_true')
    parser.add_argument('--s1-meter', action='store_true',
                        help='Run the isolated S1 meter proof, reboot this guest and exit.')
    parser.add_argument('--offline-packages', type=Path)
    args = parser.parse_args()
    if args.access:
        args.s1_meter = True
    if args.s1_meter and (args.quic or not args.offline_packages):
        parser.error('--s1-meter requires offline dependencies and a standalone guest')
    root = args.output.resolve()
    if os.geteuid() != 0 or not Path('/dev/kvm').exists() or '/Pywork/.codex-tmp/' not in str(root):
        raise RuntimeError('Use the explicit WSL KVM fixture and a fresh workspace output directory.')
    root.mkdir(exist_ok=False, parents=True)
    versions = json.loads((args.project/'config/versions.json').read_text())
    core = versions['sing_box']; archive_hash = core['assets']['amd64']['sha256']
    content = args.core_archive.read_bytes()
    if hashlib.sha256(content).hexdigest() != archive_hash:
        raise RuntimeError('Official core archive differs from its fixed digest.')
    xray_content=args.xray_archive.read_bytes();xray=versions['xray']
    if hashlib.sha256(xray_content).hexdigest()!=xray['assets']['amd64']['sha256']: raise RuntimeError('Official Xray archive differs from its fixed digest.')
    qemu = args.runtime/'qemu'
    env = dict(os.environ, LD_LIBRARY_PATH=str(qemu/'usr/lib/x86_64-linux-gnu'), QEMU_MODULE_DIR=str(qemu/'usr/lib/x86_64-linux-gnu/qemu'))

    def command(argv, **kwargs):
        result = subprocess.run([str(v) for v in argv], capture_output=True, text=True, **kwargs)
        if result.returncode:
            raise RuntimeError('Disposable fixture failed: '+result.stderr[-1800:]+result.stdout[-800:])
        return result

    ports = set()
    def port():
        while True:
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0)); value = listener.getsockname()[1]
            if value not in ports:
                ports.add(value); return value

    identity = str(uuid.uuid4()); key = root/'id_ed25519'
    command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key])
    (root/'meta-data').write_text('instance-id: may-inbounds-'+identity+'\nlocal-hostname: may-inbound-fixture\n')
    package_config='' if args.offline_packages else 'packages: [nftables, python3, iproute2]\n'
    (root/'user-data').write_text('#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys:\n  - '+key.with_suffix('.pub').read_text().strip()+'\n'+package_config+'write_files:\n  - path: /etc/may-inbound-fixture\n    permissions: "0600"\n    content: '+identity+'\n  - path: /etc/ssh/sshd_config.d/30-may-test-ports.conf\n    content: |\n      Port 22\n      Port 2222\nruncmd:\n  - [systemctl, restart, ssh]\n')
    command([qemu/'usr/bin/genisoimage', '-quiet', '-output', root/'seed.iso', '-volid', 'cidata', '-joliet', '-rock', root/'user-data', root/'meta-data'], env=env)
    command([qemu/'usr/bin/qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', args.runtime/'images'/f'debian-{args.debian}-genericcloud-amd64.qcow2', root/'disk.qcow2', '5G'], env=env)
    ssh_port, rescue = port(), port(); applications = {str(n):port() for n in range(22000, 22008)}
    forwarding = f'user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22,hostfwd=tcp:127.0.0.1:{rescue}-:2222'+''.join(f',hostfwd=tcp:127.0.0.1:{host}-:{guest}' for guest, host in applications.items())
    udp_address='';udp_ports={}
    if args.quic:
        addresses=json.loads(command(['ip','-j','-4','address','show']).stdout)
        udp_address=next(a['local'] for device in addresses if device.get('ifname')!='lo' for a in device.get('addr_info',[]) if a.get('scope')=='global' and ipaddress.ip_address(a['local']).is_private)
        if not ipaddress.ip_address(udp_address).is_private: raise RuntimeError('QUIC fixture requires a private WSL interface.')
        for number in range(22000,22008):
            with socket.socket(type=socket.SOCK_DGRAM) as probe:probe.bind((udp_address,0));udp_ports[str(number)]=probe.getsockname()[1]
        forwarding+=''.join(f',hostfwd=udp:{udp_address}:{host}-:{guest}' for guest,host in udp_ports.items())
    direct = []
    if args.debian == 13:
        boot = json.loads((args.runtime/'images/direct-boot.json').read_text())
        direct = ['-kernel', str(args.runtime/'images/debian-13-vmlinuz'), '-initrd', str(args.runtime/'images/debian-13-initrd'), '-append', 'root=PARTUUID='+boot['partuuid']+' ro console=ttyS0,115200']
    argv = [str(qemu/'usr/bin/qemu-system-x86_64'), '-enable-kvm', '-cpu', 'host', *direct, '-m', '768', '-smp', '2', '-uuid', identity, '-bios', str(qemu/'usr/share/seabios/bios-256k.bin'), '-L', str(qemu/'usr/share/qemu'), '-display', 'none', '-vga', 'none', '-monitor', 'none', '-serial', 'file:'+str(root/'serial.log'), '-drive', 'file='+str(root/'disk.qcow2')+',if=virtio,format=qcow2', '-drive', 'file='+str(root/'seed.iso')+',media=cdrom,readonly=on', '-device', 'virtio-rng-pci', '-netdev', forwarding, '-device', 'virtio-net-pci,netdev=net0,romfile=']
    process = subprocess.Popen(argv, env=env, stdout=(root/'qemu.log').open('w'), stderr=subprocess.STDOUT)
    tunnel=None
    try:
        ssh = ['ssh','-i',str(key),'-p',str(ssh_port),'-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(root/'known_hosts'),'-o','ConnectTimeout=3','-o','BatchMode=yes','root@127.0.0.1']
        for _ in range(100):
            if process.poll() is not None: raise RuntimeError('Disposable QEMU exited.')
            if subprocess.run(ssh+['true'],capture_output=True,timeout=6).returncode == 0: break
            time.sleep(2)
        else: raise RuntimeError('Disposable SSH startup timed out.')
        command(ssh+['cloud-init status --wait'],timeout=420)
        proof = command(ssh+["python3 -c \"from pathlib import Path; print(Path('/etc/may-inbound-fixture').read_text().strip()); print(Path('/sys/class/dmi/id/product_uuid').read_text().strip())\""]).stdout.lower().split()
        if proof != [identity,identity]: raise RuntimeError('Fixture identity mismatch; no mutation allowed.')
        if args.offline_packages:
            source=args.offline_packages.resolve()
            if '/Pywork/.codex-tmp/' not in str(source) or source.is_symlink(): raise RuntimeError('Workspace-only disposable dependencies required.')
            files=json.loads((source/'checksums.json').read_text())
            if not isinstance(files,dict) or not 1<=len(files)<=32: raise RuntimeError('Invalid offline dependency manifest.')
            bundle=root/'dependencies.tar'
            with tarfile.open(bundle,'w') as archive:
                for name,digest in files.items():
                    if not re.fullmatch(r'[A-Za-z0-9_.+%:~\-]+\.deb',name) or not re.fullmatch(r'[a-f0-9]{64}',digest): raise RuntimeError('Invalid dependency entry.')
                    package=source/name
                    if package.is_symlink() or not package.is_file() or package.stat().st_size>20000000 or hashlib.sha256(package.read_bytes()).hexdigest()!=digest: raise RuntimeError('Offline dependency checksum mismatch.')
                    archive.add(package,arcname=name)
            command(['scp','-q','-P',str(ssh_port),'-i',str(key),'-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(root/'known_hosts'),bundle,'root@127.0.0.1:/tmp/may-fixture-dependencies.tar'],timeout=60)
            command(ssh+['mkdir /tmp/may-fixture-dependencies && tar -xf /tmp/may-fixture-dependencies.tar -C /tmp/may-fixture-dependencies && dpkg -i /tmp/may-fixture-dependencies/*.deb'],timeout=120)
            command(ssh+['command -v nft && command -v python3 && command -v ip'],timeout=10)
        with tarfile.open(fileobj=io.BytesIO(content)) as archive:
            binary = archive.extractfile(next(m for m in archive.getmembers() if m.isfile() and m.name.endswith('/sing-box'))).read()
        with zipfile.ZipFile(io.BytesIO(xray_content)) as archive:xray_binary=archive.read('xray')
        for engine,version,checksum,data in [('sing-box',core['version'],archive_hash,binary),('xray',xray['version'],xray['assets']['amd64']['sha256'],xray_binary)]:
            directory = '/usr/local/lib/may-inbound-cores/'+checksum
            metadata = json.dumps({'Managed':'MayInboundCore.v1','Version':version,'ArchiveSha256':checksum,'BinarySha256':hashlib.sha256(data).hexdigest()}).encode()
            setup = 'set -euo pipefail\numask 077\ninstall -d -m 0755 '+directory+'\n'
            setup += "base64 -d > "+directory+"/core.json <<'MAY_SYNTHETIC_CORE'\n"+base64.b64encode(metadata).decode()+"\nMAY_SYNTHETIC_CORE\n"
            command(ssh+['bash -s'],input=setup,timeout=100)
            # Stream core-sized data rather than retaining it in Bash parsing.
            binary_file=root/engine; binary_file.write_bytes(data)
            command(['scp','-q','-P',str(ssh_port),'-i',str(key),'-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(root/'known_hosts'),binary_file,'root@127.0.0.1:'+directory+'/'+engine],timeout=100)
            command(ssh+['chmod 0755 '+directory+'/'+engine+' && chmod 0644 '+directory+'/core.json'])
        if args.s1_meter:
            script = Path(__file__).with_name('s1-meter-guest.py').read_text(encoding='utf-8')

            if args.access:
                helpers = Path(__file__).with_name('budget-guest.py').read_text(encoding='utf-8')
                source = (Path(args.project) / 'scripts/access-budget.py').read_text(encoding='utf-8').rstrip()
                forward = (args.project / 'assets/remote/forward-meter.sh').read_text(encoding='utf-8')
                script = 'FORWARD_SCRIPT = ' + repr(forward) + '\n' + 'BUDGET_SOURCE = ' + repr(source) + '\n' + helpers + '\n' + script
                script = script.replace('print(json.dumps(test(phase, fixture)))',
                                        "if phase == 'after': IDS['alpha'] = json.loads(Path('dedicated.json').read_text())['inbounds'][0]['users'][0]['password']\n    print(json.dumps(budget_test(phase)))")

            def measure(stage):
                result = command(ssh + ['python3 - ' + stage + ' ' + identity], input=script, timeout=120)
                return json.loads(result.stdout)

            before = measure('before')
            # Reboot only the fresh identity-checked guest. Require the original SSH host key.
            ssh[ssh.index('StrictHostKeyChecking=accept-new')] = 'StrictHostKeyChecking=yes'
            subprocess.run(ssh + ['systemctl reboot'], capture_output=True, timeout=20)
            time.sleep(4)
            for _ in range(60):
                probe = subprocess.run(ssh + ['cat /sys/class/dmi/id/product_uuid'],
                                       capture_output=True, text=True, timeout=10)
                if probe.returncode == 0 and probe.stdout.strip().lower() == identity:
                    break
                time.sleep(2)
            else:
                raise RuntimeError('Guest did not return after reboot.')
            after = measure('after')
            if not args.access and before['checkpoint'] != after['recovered_checkpoint']:
                raise RuntimeError('Meter checkpoint changed across reboot.')
            evidence = dict(debian=args.debian, xray=xray['version'], sing_box=core['version'],
                            before=before, after=after)
            (root/'meter-proof.json').write_text(json.dumps(evidence, indent=2))
            print('PASS: isolated access' if args.access else 'PASS: isolated S1 loopback, revocation and restart checks', flush=True)
            return
        manifest = {'Version':1,'SyntheticOnly':True,'Debian':args.debian,'FixtureId':identity,'Name':'Inbound','Address':'10.0.2.15','ManagementPort':ssh_port,'RescuePort':rescue,'Applications':applications,'UdpAddress':udp_address,'UdpApplications':udp_ports,'KeyFile':command(['wslpath','-w',key]).stdout.strip(),'Pid':process.pid}
        if args.quic:
            from quic_vm_tunnel import start
            manifest['DatagramTunnelToken']=secrets.token_hex(24);tunnel=start(manifest);manifest['DatagramTunnelPort']=tunnel.server_address[1]
        (root/'manifest.private.json').write_text(json.dumps(manifest,indent=2))
        print('READY: Debian '+str(args.debian)+' disposable inbound fixture',flush=True)
        for _ in range(3600):
            if (root/'stop').exists(): break
            if process.poll() is not None: raise RuntimeError('Disposable guest exited unexpectedly.')
            time.sleep(1)
    finally:
        if tunnel is not None:tunnel.shutdown();tunnel.server_close()
        if process.poll() is None:
            process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=10)
        print('STOPPED: disposable QEMU process; host and production routes untouched.',flush=True)


if __name__ == '__main__':main()
