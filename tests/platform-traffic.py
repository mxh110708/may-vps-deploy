"""Probe a disposable Shadowsocks landing via an independent sing-box client."""

import json
import os
from pathlib import Path
import socket
import subprocess
import time

if not Path('/etc/may-test-id').is_file() or socket.gethostname() != 'may-platform':
    raise SystemExit('guest only')
server = json.loads(os.environ['VPS_PARAM_CONFIG_JSON'])['inbounds'][0]
client = dict(
    type='shadowsocks',
    server='127.0.0.1',
    server_port=24444,
    method=server['method'],
    password=server['password'],
)
listener = dict(
    type='direct', listen='127.0.0.1', listen_port=24445, override_address='127.0.0.1', override_port=24446
)
Path('client.json').write_text(json.dumps(dict(inbounds=[listener], outbounds=[client])))
proc = subprocess.Popen(['sing-box', 'run', '-c', 'client.json'])
try:
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for sock in (tcp, udp):
            sock.bind(('127.0.0.1', 24446))
            sock.settimeout(10)
        tcp.listen()
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError('client failed')
            try:
                conn = socket.create_connection(('127.0.0.1', 24445), timeout=10)
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        else:
            raise TimeoutError('client startup')
        data = os.urandom(64)
        with conn:
            conn.sendall(data)
            with tcp.accept()[0] as peer:
                peer.settimeout(10)
                peer.sendall(peer.recv(len(data), socket.MSG_WAITALL))
            if conn.recv(len(data), socket.MSG_WAITALL) != data:
                raise RuntimeError('TCP mismatch')
        with socket.socket(type=socket.SOCK_DGRAM) as sender:
            sender.settimeout(10)
            sender.sendto(data, ('127.0.0.1', 24445))
            packet, source = udp.recvfrom(512)
            udp.sendto(packet, source)
            if sender.recv(512) != data:
                raise RuntimeError('UDP mismatch')
finally:
    proc.terminate()
    proc.wait(timeout=10)
