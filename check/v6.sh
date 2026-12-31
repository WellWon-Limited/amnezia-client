# H-16: what a program sees when it opens an IPv6 connection with the VPN on. Sourced by mac.sh.
# A runner has no IPv6 of its own: a second utun with a default IPv6 route stands for a home network that has one.
cc -o "$W/c6" "$H/connect6.c"
cat > "$W/net6.py" <<'PY'
import socket, time
s = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
s.connect("com.apple.net.utun_control")
print(s.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).rstrip(b"\0").decode(), flush=True)
time.sleep(1100)
PY
sudo python3 "$W/net6.py" > "$W/net6.name" 2>&1 & sleep 2
N6="$(cat "$W/net6.name")"; log "a network with its own IPv6: $N6"
sudo ifconfig "$N6" inet6 2001:db8:5::2 prefixlen 64 up; sudo route -q -n add -inet6 default -interface "$N6" >/dev/null
c6() { perl -e 'alarm 5; exec @ARGV' "$W/c6" 2001:4860:4847:400:: 2>/dev/null | head -1; }
v6() { # <label> <lies|honest>
  local r; r="$(c6)"
  case "$2:$r" in lies:*connect=-1*) bad "$1: IPv6 expected to lie, but: $r";; lies:*connect=*) ok "$1: IPv6 connect lies (the fault is here)";;
    honest:*"connect=-1 (Network is unreachable)"*) ok "$1: IPv6 connect refused honestly";; *) bad "$1: IPv6: ${r:-no answer}";; esac
  echo "   routes: $(netstat -rn -f inet6 | awk '$1=="::/1"||$1=="8000::/1"{printf "%s %s %s; ",$1,$3,$4}')"; }
v6off() { local n; n="$(netstat -rn -f inet6 | grep -cE '^(::/1|8000::/1)')"; [ "$n" = 0 ] && ok "$1: no IPv6 refusal left" || bad "$1: $n IPv6 routes left"; }
