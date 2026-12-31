#!/bin/bash
# What a program sees when it opens an IPv6 connection the VPN refuses: every way to refuse it, on a clean hosted Mac.
set -u
cd "$(dirname "$0")"; sw_vers -productVersion; uname -m
cc -o /tmp/c6 connect6.c
cat > /tmp/utun.py <<'PY'
import socket, struct, time, sys
s = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
s.connect("com.apple.net.utun_control")
print(s.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).rstrip(b"\0").decode(), flush=True)
time.sleep(900)
PY
sudo python3 /tmp/utun.py > /tmp/utun.name & sleep 3; IF=$(cat /tmp/utun.name); echo "interface $IF"
sudo ifconfig "$IF" inet 100.64.0.25 100.64.0.25 up; sudo ifconfig "$IF" inet6 fd58:baa6:dead::1 prefixlen 128
sudo route -q -n add -inet6 ::/1 -interface "$IF"; sudo route -q -n add -inet6 8000::/1 -interface "$IF"
sudo route -q -n add -inet 203.0.113.0/24 -interface "$IF"
cat > /tmp/d.go <<'GO'
package main
import ("fmt";"net";"os";"time")
func main() { for _, a := range os.Args[1:] { t := time.Now(); c, e := net.DialTimeout("tcp", a, 4*time.Second)
  if e != nil { fmt.Println("  go", a, "REFUSED", e, time.Since(t).Round(time.Millisecond)); continue }
  _, w := c.Write([]byte("x")); fmt.Println("  go", a, "CONNECTED (false), write:", w, time.Since(t).Round(time.Millisecond)) } }
GO
(cd /tmp && go build -o d d.go)
probe() { perl -e 'alarm 8; exec @ARGV' /tmp/c6 2001:4860:4847:400:: | sed 's/^/  /'; /tmp/d '[2001:4860:4847:400::]:443' '203.0.113.7:443'
  python3 - <<'PY'
import socket,time
for fam,a in ((socket.AF_INET6,'2001:4860:4847:400::'),(socket.AF_INET,'203.0.113.7')):
    s=socket.socket(fam,socket.SOCK_DGRAM); s.settimeout(1); t=time.time()
    try: s.sendto(b'x',(a,443)); r='sent'
    except OSError as e: r=repr(e)
    print('  udp',a,r)
PY
}
try() { echo "== $1"; printf '%s\n' "$2" | sudo pfctl -q -f - ; sudo pfctl -q -e 2>/dev/null; sudo pfctl -sr 2>/dev/null | sed 's/^/  rule: /'; probe; sudo pfctl -q -d; }
if [ -n "${ROUTE_FORM:-1}" ]; then
  today="block return out inet6 flags any no state"
  echo "== the interface route marked as refused (what the service would install)"
  for n in ::/1 8000::/1; do sudo route -q -n delete -inet6 $n; sudo route -q -n add -inet6 $n -interface "$IF" -reject; done
  netstat -rn -f inet6 | grep -E '^(::/1|8000::/1)'; probe
  try "the same with today's rule" "$today"
  echo "== the tunnel's own address and loopback still answer"
  ping6 -c1 ::1 | sed -n 2p; ping6 -c1 fd58:baa6:dead::1 | sed -n 2p
  echo "== both addresses of one name: IPv6 refused, IPv4 answers"
  curl -s -o /dev/null -m 10 --resolve 'x.test:443:[2001:4860:4847:400::],1.1.1.1' -k -w '  curl %{http_code} %{remote_ip} connect=%{time_connect} err=%{errormsg}\n' https://x.test/
  for n in ::/1 8000::/1; do sudo route -q -n delete -inet6 $n; done
  echo "  left after removal: $(netstat -rn -f inet6 | grep -cE '^(::/1|8000::/1)')"
  exit 0
fi
echo "== no rule"; probe
try "today: block return" "block return out inet6 flags any no state"
try "today, IPv4 too" "block return out inet to 203.0.113.0/24 flags any no state"
try "return, plain" "block return out inet6 all"
try "return-rst" "block return-rst out inet6 proto tcp all"
try "return-icmp6" "block return-icmp6 out inet6 all"
try "drop" "block drop out inet6 all"
echo "== route -reject, no rule"
for n in ::/1 8000::/1; do sudo route -q -n delete -inet6 $n; sudo route -q -n add -inet6 $n ::1 -reject; done; netstat -rn -f inet6 | grep -E '^(::/1|8000::/1)'; probe
try "route -reject with today's rule" "block return out inet6 flags any no state"
