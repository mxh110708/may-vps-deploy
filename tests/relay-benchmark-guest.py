"""Transient loopback comparison. Only in a marked disposable inbound fixture."""
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

if not (Path('/etc/may-inbound-fixture').read_text().strip() == sys.argv[1] ==
        Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() and
        socket.gethostname() == 'may-inbound-fixture'):
    raise RuntimeError('Disposable guest required')

host = '127.0.0.1'
payload = b'B' * 65536
results = {}


def echo(conn):
    with conn:
        while data := conn.recv(65536):
            conn.sendall(data)


def serve(udp):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as listener:
        listener.bind((host, 31500))
        if not udp:
            listener.listen(128)
        while True:
            if udp:
                data, peer = listener.recvfrom(4096)
                listener.sendto(data, peer)
            else:
                conn, _ = listener.accept()
                threading.Thread(target=echo, args=(conn,), daemon=True).start()


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, timeout=8, check=True).stdout


def trial(name, port):
    addr = (host, port)
    remote = host + ':31500'
    local = host + ':' + str(port)
    jobs = []
    created = False
    table = 'test_relay_' + str(port)
    def start(*args):
        jobs.append(subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    try:
        if name == 'nftables':
            run('nft', '-f', '-', data=f"""table ip {table} {{
 chain local {{ type nat hook output priority -100; policy accept;
 ip daddr {host} tcp dport {port} dnat to {remote}
 ip daddr {host} udp dport {port} dnat to {remote}
 }}
}}
""")
        created = True
        if name == 'deploy':
            start('systemd-socket-activate', '-l', local, '/usr/lib/systemd/systemd-socket-proxyd', '--connections-max=256', remote)
            start('systemd-socket-activate', '-d', '-l', local, '/usr/bin/python3', '-I', '/tmp/udp-forward-worker.py',
                  '--target', host, '--port', '31500', '--timeout', '30', '--maximum', '1024', '--allowed', '127.0.0.1/32')
        if name == 'realm':
            start('/tmp/realm', '-l', local, '-r', remote, '-u')
        if name == 'gost':
            start('/tmp/gost', '-L=tcp://' + local + '/' + remote, '-L=udp://' + local + '/' + remote)
        time.sleep(.6)
        def connect(_):
            begin = time.perf_counter()
            with socket.create_connection(addr, timeout=3) as client:
                client.sendall(b'x')
                if client.recv(1) != b'x':
                    raise ValueError('response')
            return (time.perf_counter() - begin) * 1000
        connect(0)
        def cpu():
            return sum(sum(map(int, Path(f'/proc/{j.pid}/stat').read_text().rsplit(')', 1)[1].split()[11:13]))
                       for j in jobs) / os.sysconf('SC_CLK_TCK')
        baseline = cpu()
        lat = sorted(connect(i) for i in range(60))
        with ThreadPoolExecutor(16) as pool:
            concurrent = sorted(pool.map(connect, range(100)))
        with socket.create_connection(addr, timeout=5) as s:
            s.settimeout(10)
            reader = s.makefile('rb')
            def send():
                for _ in range(1024):
                    s.sendall(payload)
            begin = time.perf_counter()
            sender = threading.Thread(target=send)
            sender.start()
            for _ in range(1024):
                if reader.read(len(payload)) != payload:
                    raise ValueError('stream')
            sender.join()
            elapsed = time.perf_counter() - begin
            reader.close()
        with socket.socket(type=socket.SOCK_DGRAM) as u:
            u.connect(addr)
            u.settimeout(.5)
            u.send(b'warmup')
            if u.recv(1024) != b'warmup':
                raise ValueError('udp')
            u.settimeout(.05)
            loss = 0
            for i in range(500):
                packet = i.to_bytes(2, 'big') + payload[:1198]
                u.send(packet)
                try:
                    loss += int(u.recv(2048) != packet)
                except TimeoutError:
                    loss += 1
        rss = sum(int(Path(f'/proc/{j.pid}/status').read_text().split('VmRSS:')[1].split()[0]) for j in jobs)
        return dict(ms=round(statistics.median(lat), 3), p95=round(lat[56], 3), burst_p95=round(concurrent[94], 3),
                    mbps=round(64*2**20*8/elapsed/1e6, 1), lost=loss,
                    cpu_s=round(cpu()-baseline, 3) if jobs else None, rss_kib=rss if jobs else None)
    finally:
        for j in jobs:
            j.terminate()
            j.wait(timeout=5)
        if name == 'nftables' and created:
            run('nft', 'delete', 'table', 'ip', table)


for mode in (False, True):
    threading.Thread(target=serve, args=(mode,), daemon=True).start()
for i in range(3):
    order = ['deploy', 'realm', 'gost', 'nftables']
    for j, engine in enumerate(order[i:]+order[:i]):
        try:
            outcome = trial(engine, 31501+i*4+j)
        except Exception as exc:
            outcome = dict(error=str(getattr(exc, "stderr", None) or exc)[:350])
        results.setdefault(engine, []).append(outcome)
print(json.dumps(results))
