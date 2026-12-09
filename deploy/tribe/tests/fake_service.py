# Fake "new service instance" for tribe_svc_install_check.sh (started by fake_bin/launchctl on bootstrap, in the
# background, never as root). It writes what the real service writes (service/server/localserver.cpp: its start record)
# and serves its ready probe the way the scenario says. Lifetime bound: it exits after LIFETIME_S whatever happens, and
# the check ends it by its recorded PID after every scenario.
# argv: scenario probe_path start_record ipc_socket
import os
import socket
import sys
import time

LIFETIME_S = 45
SLOW_READY_S = 20  # release 149: slow_ready - a first start as slow as an old Intel Mac's
scenario, probe, record, ipc = sys.argv[1:5]
deadline = time.monotonic() + LIFETIME_S


def write_record(stage, pid, detail=""):
    os.makedirs(os.path.dirname(record), exist_ok=True)
    tmp = record + ".tmp"
    with open(tmp, "w") as f:
        f.write("stage=%s\npid=%d\ntime_ms=1\n" % (stage, pid))
        if detail:
            f.write("detail=%s\n" % detail)
    os.replace(tmp, record)


def bind(path, listen):
    try:
        os.unlink(path)
    except OSError:
        pass
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    if listen:
        s.listen(8)
    return s


def serve(sock, reply):
    # reply None = accept and never answer (a listener whose daemon never initialised)
    sock.settimeout(0.5)
    held = []
    while time.monotonic() < deadline:
        try:
            c, _ = sock.accept()
        except socket.timeout:
            continue
        if reply is None:
            held.append(c)
            continue
        c.settimeout(2)
        data = b""
        try:
            while b"\n" not in data and len(data) < 64:
                chunk = c.recv(64)
                if not chunk:
                    break
                data += chunk
            if data.strip() == b"ready?":
                c.sendall(reply)
        except OSError:
            pass
        c.close()


if scenario == "slow_ready":
    # starting for SLOW_READY_S (the record says so, no probe yet), then ready like the real service
    write_record("starting", 4242)
    time.sleep(SLOW_READY_S)
    s = bind(probe, True)
    write_record("ready", 4242)
    serve(s, b"ready pid=4242\n")
elif scenario in ("ok", "bootstrap_once"):
    s = bind(probe, True)
    write_record("ready", 4242)
    serve(s, b"ready pid=4242\n")
elif scenario == "stale_record":
    # only another instance (pid 1111) says ready - over its record and over the probe
    s = bind(probe, True)
    write_record("ready", 1111)
    serve(s, b"ready pid=1111\n")
elif scenario == "socket_only":
    # review F1: the IPC socket path is fresh but nothing listens on it, and no instance answers
    keep = bind(ipc, False)
    time.sleep(max(0.0, deadline - time.monotonic()))
elif scenario == "ready_silent":
    # review F1: the IPC socket listens (the real service listens before its daemon initialises) and even a "ready"
    # record exists, but no round trip is answered - files are not the proof
    keep = bind(ipc, True)
    s = bind(probe, True)
    write_record("ready", 4242)
    serve(s, None)
