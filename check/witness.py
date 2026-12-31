#!/usr/bin/env python3
"""The witness: what an ordinary program sees while the VPN goes through its transitions.

witness.py run <log>            probes until killed: IPv4 connect (which way it left), IPv6 connect, a name lookup
witness.py report <log> <marks> per phase: packets past the tunnel, longest silence, slow names, IPv6 that lies
marks: "<epoch> <phase> <on|off|any>" - what the person wants from then on.
"""
import ctypes, random, socket, sys, threading, time

TUN = ("100.64.", "10.33.", "10.8.")
V4 = ["1.1.1.1", "9.9.9.9", "149.112.112.112", "1.0.0.1"]
V6 = "2001:4860:4847:400::"
libc = None if sys.platform == "win32" else ctypes.CDLL(None, use_errno=True)


def now():
    return time.time()


def v4(out):
    while True:
        t, ip = now(), random.choice(V4)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        try:
            s.connect((ip, 443))
            src = s.getsockname()[0]
            way = "tunnel" if src.startswith(TUN) else "DIRECT"
            out("v4", t, way, now() - t, src)
        except OSError as e:
            out("v4", t, "none", now() - t, type(e).__name__ + ":" + str(e.errno))
        s.close()
        time.sleep(max(0, 0.25 - (now() - t)))


def v6win(out):
    while True:
        t = now()
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(1.5)
        try:
            s.connect((V6, 443))
            way, e = "LIES", 0
        except OSError as x:
            way, e = ("waits" if isinstance(x, TimeoutError) else "refused"), x.errno
        out("v6", t, way, now() - t, str(e))
        s.close()
        time.sleep(0.5)


def v6(out):
    if libc is None:
        return v6win(out)
    a = bytes([28, socket.AF_INET6]) + (443).to_bytes(2, "big") + bytes(4) + socket.inet_pton(socket.AF_INET6, V6) + bytes(4)
    while True:
        t = now()
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setblocking(False)
        ctypes.set_errno(0)
        r = libc.connect(s.fileno(), a, 28)
        e = ctypes.get_errno()
        way = "LIES" if r > 0 or (r == 0 and e == 0) else "refused" if e in (51, 65, 49, 1, 13) else "waits"
        out("v6", t, way, now() - t, "%d/%d" % (r, e))
        s.close()
        time.sleep(0.5)


def name(out):
    # dns: no such name; dns4: a real name, IPv4 asked; dnsu: a real IPv4-only name asked as a browser asks (any family).
    # Every name is new, so no cache answers for the resolver. Windows waits for its other adapters on a negative answer.
    def one(kind, t):
        r = random.getrandbits
        host = "w%x.example.com" % r(40) if kind == "dns" else "%x.%d-%d-%d-%d.sslip.io" % (r(32), 20 + r(5), r(8), r(8), 1 + r(7))
        try:
            socket.getaddrinfo(host, 443, socket.AF_UNSPEC if kind == "dnsu" else socket.AF_INET, socket.SOCK_STREAM)
            res = "ok"
        except socket.gaierror as e:
            res = "ok" if kind == "dns" and e.errno == socket.EAI_NONAME else "fail"
        out(kind, t, res, now() - t, "")

    while True:
        for kind in ("dns", "dns4", "dnsu"):
            threading.Thread(target=one, args=(kind, now()), daemon=True).start()
            time.sleep(0.2)


def run(path):
    f, lock = open(path, "a", buffering=1), threading.Lock()

    def out(kind, t, res, dur, note):
        with lock:
            f.write("%.3f %s %s %.3f %s\n" % (t, kind, res, dur, note))

    for p in (v4, v6, name):
        threading.Thread(target=p, args=(out,), daemon=True).start()
    while True:
        time.sleep(1)


def report(path, marks):
    rows = [l.split() for l in open(path)]
    rows = sorted((float(r[0]), r[1], r[2], float(r[3]), r[4] if len(r) > 4 else "") for r in rows)
    ms = [l.split() for l in open(marks)]
    ms = [(float(m[0]), m[1], m[2]) for m in ms] + [(rows[-1][0] + 1, "end", "any")]
    print("%-34s %-4s %7s %8s %8s %7s %7s %6s" % ("phase", "want", "direct", "silence", "dns>1s", "dnsmax", "nodns", "v6lies"))
    for (a, ph, want), (b, _, _) in zip(ms, ms[1:]):
        w = [r for r in rows if a <= r[0] < b]
        good = "tunnel" if want == "on" else "DIRECT"
        v = [r for r in w if r[1] == "v4"]
        direct = sum(r[2] == "DIRECT" for r in v)
        gap, last = 0.0, a
        for r in v:
            if want == "any" and r[2] != "none" or r[2] == good:
                gap, last = max(gap, r[0] + r[3] - last), r[0] + r[3]
        gap = max(gap, b - last)
        d = [r for r in w if r[1] == "dns"]
        lies = sum(r[2] == "LIES" for r in w if r[1] == "v6")
        flag = " <<<" if want == "on" and (direct or lies) else ""
        print("%-34s %-4s %7s %7.1fs %8d %6.1fs %7d %6d%s" % (ph, want, "%d/%d" % (direct, len(v)), gap, sum(r[3] > 1 for r in d),
              max([r[3] for r in d] or [0]), sum(r[2] == "fail" for r in d), lies, flag))
        for k in ("dns4", "dnsu"):
            d = sorted(r[3] for r in w if r[1] == k)
            if d:
                print("      %s: %d names, median %.2fs, over 1s %d, longest %.1fs, unanswered %d" % (k, len(d), d[len(d) // 2],
                      sum(x > 1 for x in d), d[-1], sum(r[2] == "fail" for r in w if r[1] == k)))
        t0 = [r[0] - a for r in v if r[2] == "DIRECT"]
        if want == "on" and t0:
            print("      past the tunnel from +%.1fs to +%.1fs" % (min(t0), max(t0)))


if sys.argv[1] == "run":
    run(sys.argv[2])
else:
    report(sys.argv[2], sys.argv[3])
