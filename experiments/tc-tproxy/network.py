"""Run inside a fresh, offline Linux namespace. All addresses are test fixtures."""
import http.client
import json
import os
from pathlib import Path
import socket
import statistics
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time


LAB = Path(__file__).resolve().parent
BUILD = Path(os.getenv('MH_LAB_BUILD', '/build'))
LAN = os.getenv('MH_LAB_NS_PREFIX', '') + 'lan'
TARGET = os.getenv('MH_LAB_NS_PREFIX', '') + 'target'


def run(*args, **kwargs):
    return sp.run(args, check=True, **kwargs)


def target():
    def handle(conn):
        with conn:
            while chunk := conn.recv(65536):
                conn.sendall(chunk)

    def serve(s, udp):
        if udp:
            while True:
                data, addr = s.recvfrom(65535)
                s.sendto(data, addr)
        else:
            while True:
                threading.Thread(target=handle, args=(s.accept()[0],), daemon=True).start()

    def listen(addr, port, udp):
        sock = socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        sock.bind((addr, port))
        if not udp: sock.listen()
        threading.Thread(target=serve, args=(sock,udp), daemon=True).start()

    for port in (80, 443, 9443):
        listen('',port,False)
        for n in (2, 3, 5, 6, 7):
            listen(f'198.51.100.{n}',port,True)
    print('ready', flush=True)
    threading.Event().wait()


def echo(ip, port, udp=False):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.settimeout(1)
        try:
            s.connect((ip, port))
            s.sendall(b'route')
            return s.recv(5) == b'route'
        except OSError as exc:
            if os.getenv("LAB_LOG") == "debug": print(ip, port, exc, file=sys.stderr)
            return False


def stream(ip, port, mib):
    chunk = bytes(65536)
    with socket.create_connection((ip, port), timeout=5) as s:
        start = time.monotonic()
        for _ in range(mib * 16):
            s.sendall(chunk)
            remaining = len(chunk)
            while remaining:
                received = s.recv(remaining)
                if not received:
                    raise EOFError("echo closed mid-transfer")
                remaining -= len(received)
        return time.monotonic() - start


def query(name, addr):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split('.'))
    packet = struct.pack("!6H", 123, 256, 1, 0, 0, 0) + labels + b'\0' + struct.pack('!HH',1,1)
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect(('10.66.0.1',53))
        sock.send(packet)
        answer = sock.recv(2048)
    ident, flags, _, count, _, _ = struct.unpack('!6H',answer[:12])
    assert ident == 123 and flags & 15 == 0 and count == 1
    # Each fixture host has exactly one A RR, no EDNS or additional RRs.
    assert answer[-10:] == struct.pack('!IH',10,4) + socket.inet_aton(addr)
    return True


def client_loop():
    for line in sys.stdin:
        command, *args = json.loads(line)
        if command == 'dns': result = query(*args)
        elif command == 'echo': result = echo(*args)
        elif command == 'stream': result = stream(*args)
        else: raise ValueError(command)
        print(json.dumps(result), flush=True)


def api(method, path, body=None):
    conn = http.client.HTTPConnection('127.0.0.1', 19090, timeout=3)
    try:
        conn.request(method, path, json.dumps(body) if body else None)
        resp = conn.getresponse()
        assert resp.status // 100 == 2, resp.status
        return resp.read()
    finally:
        conn.close()


def setup(variant):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise RuntimeError('run this fixture in a new network namespace with only loopback')
    for name, interface, inside, outside in (
        (LAN, 'br-lan', '10.66.0.2', '10.66.0.1'),
        (TARGET, 'wan', '203.0.113.2', '203.0.113.1'),
    ):
        run('ip', 'netns', 'add', name)
        run('ip', 'link', 'add', interface, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
        run('ip', 'addr', 'add', outside + '/24', 'dev', interface)
        run('ip', 'link', 'set', interface, 'up')
        for dev in ('lo', 'eth0'):
            run('ip', '-n', name, 'link', 'set', dev, 'up')
        run('ip', '-n', name, 'addr', 'add', inside + '/24', 'dev', 'eth0')
        run('ip', '-n', name, 'route', 'add', 'default', 'via', outside)
    run('ip','route','add','default','via','203.0.113.2')
    run('ip','route','add','198.51.100.0/24','via','203.0.113.2')
    for n in (2, 3, 5, 6, 7):
        run('ip','-n',TARGET,'addr','add',f'198.51.100.{n}/32','dev','lo')
    if variant == 'tun':
        return
    run('ip','rule','add','fwmark','0x100/0x100','lookup','100')
    run('ip','route','add','local','0.0.0.0/0','dev','lo','table','100')
    # Marked source validation must still find the LAN through the main table.
    run('ip','route','add','throw','10.66.0.0/24','table','100')
    nft = (LAB/'policy.nft').read_text()
    if variant == 'nft':
        decisions = 'ip daddr @dns4_direct goto bypass\n ip daddr @dns4_capture goto capture'
        sets = 'set dns4_direct { type ipv4_addr; flags timeout; }\n set dns4_capture { type ipv4_addr; flags timeout; }'
    else:
        decisions = 'meta mark & 0x200000 != 0 goto bypass\n meta mark & 0x400000 != 0 goto capture'
        sets = ''
    run('nft','-f','-',text=True,input=nft.replace('DECISIONS',decisions).replace('DNS_SETS',sets))


def check(variant):
    setup(variant)
    config = json.loads((BUILD/'capture.json').read_text())
    if variant != 'tun':
        config['tun']['enable'] = False
        config['tproxy-port'] = 7893
        config['bind-address'] = '10.66.0.1'
    config.pop('external-ui', None)
    config.pop('external-ui-url', None)
    config['log-level'] = os.getenv('LAB_LOG', 'warning')
    config['hosts']['alias.test'] = '198.51.100.5'
    config['rule-providers']['cn-domain']['payload'].append('alias.test')
    home = Path(tempfile.mkdtemp(prefix='mh-tc-test-'))
    (home/'cn-ip.yaml').write_text('payload:\n  - 198.51.100.3/32\n')
    (home/'config.json').write_text(json.dumps(config))

    peer = sp.Popen(['ip','netns','exec',LAN,'python3',__file__,'client'], stdin=sp.PIPE, stdout=sp.PIPE, text=True)
    def client(*args):
        peer.stdin.write(json.dumps(args) + '\n')
        peer.stdin.flush()
        return json.loads(peer.stdout.readline())

    def resolve(name, ip):
        assert client('dns',name,ip)

    def select(name):
        api('PUT','/proxies/GoogleAI',{'name': name})

    def expect(label, ip, port, allowed, udp=False):
        result = client('echo',ip,port,udp)
        assert result == allowed, (label, result, allowed)
        print('PASS', label, flush=True)

    server = sp.Popen(['ip','netns','exec',TARGET,'python3',__file__,'target'], stdout=sp.PIPE,text=True)
    assert server.stdout.readline().strip() == 'ready'
    binary = os.getenv('MH_LAB_BINARY',str(BUILD/variant))
    cmd = [binary,'-d',str(home),'-f',str(home/'config.json')]
    if variant == 'tc-system':
        cmd = [str(BUILD/'loader'),'br-lan',str(BUILD/'classify.o'),*cmd]
    core = sp.Popen(cmd, env=dict(os.environ,MH_LAB_LAN='br-lan' if variant.startswith('tc') else ''))
    try:
        for _ in range(80):
            assert core.poll() is None, core.returncode
            try:
                state = json.loads(api('GET','/configs'))
                if variant == 'tun':
                    if state.get('tun',{}).get('enable') and sp.run(
                        ['nft','list','chain','inet','mihomo','capture_ports'],
                        stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode == 0: break
                elif state.get('tproxy-port') == 7893:
                    break
            except OSError: pass
            time.sleep(.1)
        else: raise TimeoutError('Mihomo controller')
        ai, download, cn = '198.51.100.5', '198.51.100.6', '198.51.100.3'
        expect('unseen common port enters MATCH REJECT',download,80,False)
        expect('unseen high port bypasses',ai,9443,True)
        resolve('ai.test', ai)
        resolve('download.test', download)
        resolve('cn-ip.test', cn)
        expect('CN prefix wins over learned capture',cn,80,True)
        expect('learned CN domain bypasses on a foreign IP',download,80,True)
        expect('DIRECT forwards high TCP',ai,9443,True)
        expect('DIRECT forwards high UDP',ai,9443,True,True)
        select('REJECT')
        expect('selector rejects high TCP',ai,9443,False)
        expect('selector rejects high UDP',ai,9443,False,True)
        expect('QUIC exception survives capture',ai,443,True,True)
        resolve('alias.test', ai)
        expect('shared IP reclassified direct',ai,80,True)
        resolve('ai.test', ai)
        expect('shared IP reclassified capture',ai,9443,False)
        # Hosts A records carry a 10 second TTL; refresh once and cross both deadlines.
        time.sleep(5.2)
        resolve('ai.test', ai)
        time.sleep(5.2)
        expect('renewal extends original deadline',ai,9443,False)
        time.sleep(5.2)
        expect('expired decision falls back to port list',ai,9443,True)
        select('DIRECT')
        # Each trial uses a new TCP connection, 64 KiB echo round trips.
        for ip, label in [(cn,'direct'), (ai,'captured')]:
            samples = []
            for _ in range(5):
                if ip == ai: resolve('ai.test', ai)
                elapsed = client('stream',ip,9443,32)
                samples.append(round(32 * 8 * 2**20 / elapsed / 1e6, 1))
            print('TCP echo payload Mbit/s', label, samples, 'median', statistics.median(samples), flush=True)
    except BaseException:
        for args in (('nft','list','table','inet','mihomo'), ('ip','rule'), ('ip','route','show','table','100'), ('ip','-br','addr')):
            sp.run(args)
        raise
    finally:
        core.terminate()
        core.wait(timeout=15)
        peer.stdin.close()
        peer.wait(timeout=5)
        server.terminate()
        server.wait(timeout=5)


if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == 'target': target()
    elif mode == 'client': client_loop()
    else:
        existing = {line.split()[0] for line in sp.check_output(['ip','netns','list'],text=True).splitlines()}
        if existing.intersection({LAN,TARGET}):
            raise SystemExit('test namespace already exists')
        try:
            check(mode)
        finally:
            for name in (LAN, TARGET):
                sp.run(['ip','netns','del',name], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
