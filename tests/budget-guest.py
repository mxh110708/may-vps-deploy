"""Appended to s1-meter-guest.py only for a disposable, identity-checked guest."""


def forward_counts():
    import base64
    deltas = {}
    for proto in ('tcp', 'udp'):
        def capture(action):
            os.environ['VPS_PARAM_METER'] = json.dumps(dict(Protocol=proto, Port=31208, Family='IPv4',
                                                            Id='f'*32, Stamp='e'*64, Action=action))
            response = command('bash', '-s', data=FORWARD_SCRIPT)
            return json.loads(base64.b64decode(response.splitlines()[0].split('=', 1)[1]))
        require(capture('start')['Present'], 'counter start')
        kind = socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM
        with socket.socket(type=kind) as listener, socket.socket(type=kind) as client_socket:
            listener.settimeout(3)
            client_socket.settimeout(3)
            listener.bind((HOST, 31208))
            if proto == 'tcp':
                listener.listen()
            client_socket.connect((HOST, 31208))
            client_socket.send(b'x' * 100)
            if proto == 'tcp':
                accepted, _ = listener.accept()
                with accepted:
                    accepted.recv(100)
                    accepted.send(b'y' * 200)
            else:
                _, peer = listener.recvfrom(100)
                listener.sendto(b'y' * 200, peer)
            client_socket.recv(200)
        data = capture('read')
        require(data['Up'] >= 100 and data['Down'] >= 200, 'forward wire counters')
        deltas[proto] = [data['Up'], data['Down']]
        require(not capture('stop')['Present'] and not capture('read')['Present'], 'counter cleanup')
    return deltas


def lifecycle(kind):
    for allowed, prohibited in [(['alpha', 'beta', 'self'], []),
                                (['new', 'beta', 'self'], ['alpha']),
                                (['beta', 'self'], ['alpha', 'new']),
                                (['new', 'beta', 'self'], ['alpha']),
                                (['beta', 'self'], ['alpha', 'new'])]:
        with running(kind, server(kind, allowed, 31000, False), 31000):
            for name in allowed:
                check_user(kind, name, 31000)
            for name in prohibited:
                check_user(kind, name, 31000, False)
    return 'rotation, pause, resume, revoke, controls passed'


def budget_test(stage):
    scope = {'__name__': 'budget'}
    exec(BUDGET_SOURCE, scope)
    key = 'a' * 32
    name = 'may-inbound-' + key + '.service'
    guard = Path('/var/lib/may-budget') / key
    control = Path('/etc/may-inbounds/model.json')
    port = 31202
    cmd = scope['cmd']
    # Multiple periods, leap day and timezone; a clock rollback cannot grant a fresh cycle.
    probe = dict(Raw=[0, 0], Up=0, Down=0, Seq=0, Used=80, Unix=1709193599,
                 Period='2024-01', Policy=dict(Limit=100, Day=31, Zone='America/Los_Angeles',
                                              Expiry=0, Enforce=True))
    scope['sample'](probe, [11, 23], 1709193600)
    require(probe['Period'] == '2024-02' and probe['Used'] == 34, 'local month boundary')
    scope['sample'](probe, [20, 30], 1709193601)
    require(probe['Used'] == 50, 'double monthly reset')
    scope['sample'](probe, [1, 1], 1709193599)
    require(probe['Reason'] == 'counter-or-clock' and probe['Used'] == 50, 'clock or counter rollback')
    req = dict(Inbound=key, Port=port, User='b' * 32, Grant='c' * 32, Action='apply', Expected=0,
               Policy=dict(Limit=50000, Day=0, Zone='UTC', Expiry=0, Enforce=True), Reset=False)

    def issue(action='read', **kw):
        return scope['run'](dict(req, Action=action, **kw), BUDGET_SOURCE)

    def read(reason):
        for _ in range(45):
            time.sleep(.5)
            state = issue()
            if state['Reason'] == reason:
                return state
        raise RuntimeError('reason not reached ' + reason)

    def edit(enabled):
        control.write_text(json.dumps({'Model': {'Inbounds': [
            dict(Id=key, Protocol='AnyTLS', UserIds=[req['User']], Enabled=enabled, Listener=dict(Port=port))]}}))

    serve()
    def stream():
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((HOST, 30084))
            listener.listen()
            client, _ = listener.accept()
            with client:
                while payload := client.recv(4096):
                    client.sendall(payload)
    threading.Thread(target=stream, daemon=True).start()
    if stage == 'after':
        require(not port_open(port), 'blocked port reopened across boot')
        state = read('quota')
        require(state['Gap'] and state['Boot'] == scope['BOOT'], 'boot checkpoint')
        expiry = int(time.time()) + 5
        req['Policy'].update(Limit=0, Expiry=expiry)
        issue('apply', Expected=state['Revision'], Reset=True)
        require(port_open(port), 'explicit reset did not reopen')
        read('expired')
        delay = time.time() - expiry
        require(not port_open(port) and delay < 60, 'expiry')
        check_user('sing-box', 'alpha', port, False)
        req['Policy'].update(Expiry=0)
        state = issue('apply', Expected=issue()['Revision'])
        time.sleep(2)
        check_user('sing-box', 'alpha', port)
        # Counter file corruption must fail closed even though the timer cannot parse it.
        checkpoint = (guard / 'state.json').read_text()
        (guard / 'state.json').write_text('corrupt')
        for _ in range(37):
            time.sleep(1)
            if (guard / 'fault').exists() and not port_open(port):
                break
        else:
            raise RuntimeError('corrupt checkpoint leaked')
        (guard / 'state.json').write_text(checkpoint)
        cmd('systemctl', 'stop', name)
        edit(False)
        require(issue('remove', Expected=state['Revision'])['Revision'] == 0, 'cleanup')
        return dict(reboot=True, expiry_seconds=delay, cleanup=True, corrupt_blocked=True)

    IDS.update({user: str(uuid.uuid4()) for user in ('new', 'self')})
    serve(tls=True)
    result = {kind: lifecycle(kind) for kind in PORTS}
    result['rule_bytes'] = forward_counts()
    control.parent.mkdir()
    edit(True)
    config = ROOT / 'dedicated.json'
    config.write_text(json.dumps(server('sing-box', ['alpha'], port, False)))
    (Path('/etc/systemd/system') / name).write_text(
        '[Service]\nWorkingDirectory=' + str(ROOT) + '\nExecStart=' + core('sing-box') +
        ' run -c ' + str(config) + '\n[Install]\nWantedBy=multi-user.target\n')
    cmd('systemctl', 'daemon-reload')
    cmd('systemctl', 'enable', '--now', name)
    time.sleep(.5)
    with running('sing-box', server('sing-box', ['beta'], 31205, False), 31205):
        check_user('sing-box', 'beta', 31205)
        initial = issue('apply')
        require(initial['Revision'] == 1, 'version')
        start = time.time()
        with running('sing-box', client('sing-box', 'alpha', port), 30100), socket.create_connection((HOST, 30100), timeout=18) as held:
            held.sendall(bytes([5, 1, 0]))
            require(held.recv(2) == bytes([5, 0]), 'socks handshake')
            held.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(HOST) + (30084).to_bytes(2, 'big'))
            require(held.recv(10, socket.MSG_WAITALL)[:2] == bytes([5, 0]), 'echo connect')
            held.sendall(b'proof')
            require(held.recv(5, socket.MSG_WAITALL) == b'proof', 'echo session')
            held.sendall(UP)
            require(held.recv(1) == UP[:1], 'first reply')
            status = read('quota')
            result.update(quota_seconds=time.time()-start, over=status['Used'] - req['Policy']['Limit'],
                          up=status['Up'], down=status['Down'])
            require(sum(d[0] for d in status['Days'].values()) == status['Up'] and
                    sum(d[1] for d in status['Days'].values()) == status['Down'], 'day totals')
            require(result['over'] > 0 and result['quota_seconds'] < 60, 'quota')
            require(not port_open(port), 'new session accepted')
            try:
                held.sendall(b'test')
                # Drain replies queued before the stop. The new sentinel must not echo.
                data = bytearray()
                while chunk := held.recv(4096):
                    data.extend(chunk)
                    require(len(data) < len(UP), 'old session still forwards')
            except (BrokenPipeError, ConnectionResetError):
                pass
        check_user('sing-box', 'beta', 31205)
        check_user('sing-box', 'alpha', port, False)
        req['Policy']['Limit'] = 100000000
        issue('apply', Expected=1, Reset=True)
        time.sleep(2)
        check_user('sing-box', 'alpha', port)
        check_user('sing-box', 'beta', 31205)
        result['control'] = True
        req['Policy']['Limit'] = 1
        issue('apply', Expected=2)
        read('quota')
        time.sleep(2)
        require(not port_open(port), 'pre-reboot quota')
        check_user('sing-box', 'beta', 31205)
    # Preserve the synthetic credential only in the disposable guest.
    return result
