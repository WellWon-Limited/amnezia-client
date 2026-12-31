#!/bin/bash
# The Xray session's shape: a network with its own IPv6 (a second utun with the default route) beside a session tun that
# has no IPv6 address. Red: today's pf block alone. Green: the session tun's refusing routes. And the service's own
# socket bound to the network's interface must still find its way.
set -u
cd "$(dirname "$0")"; sw_vers -productVersion; uname -m
cc -o /tmp/c6 connect6.c
cat > /tmp/utun.py <<'PY'
import socket, time
s = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
s.connect("com.apple.net.utun_control")
print(s.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).rstrip(b"\0").decode(), flush=True)
time.sleep(600)
PY
sudo python3 /tmp/utun.py > /tmp/net & sleep 2; sudo python3 /tmp/utun.py > /tmp/ses & sleep 2
NET=$(cat /tmp/net); SES=$(cat /tmp/ses); echo "network $NET, session $SES"
sudo ifconfig "$NET" inet6 2001:db8:5::2 prefixlen 64 up; sudo route -q -n add -inet6 default -interface "$NET"
sudo ifconfig "$SES" inet 10.33.0.2 10.33.0.2 up
c6() { perl -e 'alarm 5; exec @ARGV' /tmp/c6 2001:4860:4847:400:: | sed 's/^/  /'; }
bound() { python3 - "$NET" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(41, 125, socket.if_nametoindex(sys.argv[1]))  # IPV6_BOUND_IF
try: s.connect(("2001:4860:4847:400::", 443)); s.send(b"x"); print("  bound to the network: sent from", s.getsockname()[0])
except OSError as e: print("  bound to the network: REFUSED", e)
PY
}
echo "== no rule"; c6; bound
echo "block return out inet6 flags any no state" | sudo pfctl -q -f -; sudo pfctl -q -e 2>/dev/null
echo "== red: pf block alone"; c6
sudo ifconfig "$SES" inet6 fd58:baa6:dead::1 prefixlen 128; echo "  address exit $?"
for n in ::/1 8000::/1; do sudo /sbin/route -q -n add -inet6 $n -interface "$SES" -reject; echo "  add $n exit $?"; done
echo "== green: with the refusing routes"; c6; netstat -rn -f inet6 | grep -E '^(::/1|8000::/1|default)'
sudo pfctl -q -d; echo "== the service's own socket (no pf rule against it)"; bound
for n in ::/1 8000::/1; do sudo /sbin/route -q -n delete -inet6 $n -interface "$SES" -reject; echo "  delete $n exit $?"; done
echo "== after the session"; c6; echo "  left: $(netstat -rn -f inet6 | grep -cE '^(::/1|8000::/1)')"
for n in ::/1 8000::/1; do sudo /sbin/route -q -n add -inet6 $n -interface "$SES" -reject; done
sudo pkill -f /tmp/utun.py; sleep 2; echo "== the interface died: left $(netstat -rn -f inet6 | grep -cE '^(::/1|8000::/1)')"
