# dsock.py status|deactivate - one request to the Tribe service over the socket its app uses (runs as the ordinary user)
import json, os, socket, sys, time
p = '/var/run/avpn/daemon.socket'
if not os.path.exists(p):
    p = '/tmp/avpn.socket'
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect(p)
    s.sendall((json.dumps({'type': sys.argv[1]}) + '\n').encode())
    if sys.argv[1] == 'status':
        buf = b''
        end = time.time() + 3
        while b'"status"' not in buf and time.time() < end:
            buf += s.recv(65536)
        for line in buf.decode('utf-8', 'replace').splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get('type') == 'status':
                print(json.dumps({k: d.get(k) for k in ('connected', 'endpoint', 'txBytes', 'rxBytes', 'date') if k in d}))
    else:
        time.sleep(1)
        print('sent ' + sys.argv[1])
except Exception as e:
    print('dsock: %s' % e)
    sys.exit(1)
