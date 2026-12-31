#!/bin/bash
# Release 159 on a clean hosted Mac: 158 installed and connected, 159 put over it, real connections, DNS after stop.
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
H="$(cd "$(dirname "$0")" && pwd)"; W="$RUNNER_TEMP/tv"; SHOT="$RUNNER_TEMP/shots"; mkdir -p "$W" "$SHOT"
APP="/Applications/Tribe VPN.app"; DOM=org.avpn.AVPN; DEST=/Library/PrivilegedHelperTools/TribeVPN; FAIL=0
S159=04a0a2b1ecc7e371c0ea06806239191b8dda443ff1fc8aa1722869f1953008f1; S158=8c3e3ac2ff50140859453e6f21cf2b84756349afa9de4aa74dcfca4ddf6180b2
log() { echo "$(date -u +%H:%M:%S) $*"; }
ok() { log "PASS: $*"; }; bad() { log "FAIL: $*"; FAIL=1; }
apid() { pgrep -f '^/Applications/Tribe VPN.app/Contents/MacOS/TribeVPN' | head -1; }
up() { python3 "$H/dsock.py" status 2>&1 | grep -o '"connected": [a-z]*'; }
trace() { curl -s -m "${1:-8}" https://www.cloudflare.com/cdn-cgi/trace | awk -F= '$1=="ip"||$1=="loc"{printf "%s=%s ",$1,$2}' | sed -E 's/(ip=[0-9]+\.[0-9]+)\.[0-9]+\.[0-9]+/\1.x.x/; s/(ip=[0-9a-f]+:[0-9a-f]+):[0-9a-f:]+/\1::x/'; }
eip() { curl -s -m 8 https://www.cloudflare.com/cdn-cgi/trace | sed -n 's/^ip=//p' | shasum | cut -c1-12; }
ring() { defaults export $DOM "$W/prefs.plist"; python3 -c 'import plistlib,sys
v=plistlib.load(open(sys.argv[1],"rb")).get("avpn.reliabilityLog") or []
print("\n".join([v] if isinstance(v,str) else map(str,v)))' "$W/prefs.plist" | awk -v f="$1" 'substr($0,1,19)>=f' | sed -E 's/ mono_ms=[0-9]+//g; s/([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}/\1.x.x/g' | grep -viE 'token|private|password|secret|uuid' | cut -c1-220; }
dns() { scutil --dns | awk '/nameserver\[/{print $3}' | sort -u | tr '\n' ' '; }
stopapp() { local p k; p="$(apid)"; [ -n "$p" ] || return 0; kill -TERM "$p"; for k in $(seq 1 24); do kill -0 "$p" 2>/dev/null || return 0; sleep 0.5; done; log "app did not quit, killed"; kill -KILL "$p"; sleep 1; }
shot() { screencapture -x "$SHOT/$1.png" 2>/dev/null; }
put() { # <build> <url> <sha>
  curl -fsS -m 240 -o "$W/$1.dmg" "$2" || { bad "download $1"; exit 1; }
  [ "$(shasum -a 256 "$W/$1.dmg" | cut -d' ' -f1)" = "$3" ] || { bad "sha $1"; exit 1; }
  mkdir -p "$W/m$1"; hdiutil attach -readonly -nobrowse "$W/$1.dmg" -mountpoint "$W/m$1" >/dev/null || { bad "mount $1"; exit 1; }
  spctl -a -t exec -vv "$W/m$1/Tribe VPN.app" 2>&1 | grep -E "accepted|rejected|source" | tr '\n' ' '; echo; }
app() { stopapp; sudo rm -rf "/Applications/Tribe VPN.app"; ditto "$W/m$1/Tribe VPN.app" "$APP"; log "app $(plutil -extract CFBundleVersion raw "$APP/Contents/Info.plist") installed"; }
svc() { sudo /bin/bash "$APP/Contents/Resources/tribe-svc-install.sh" "$APP/Contents/Resources/tribe-svc.tar.gz" >"$W/svc.out" 2>&1 || { bad "service installer"; tail -20 "$W/svc.out"; }; log "service marker $(cat $DEST/VERSION) pid $(pgrep -x Tribe-service)"; }
connect() { # <mode> <label>
  stopapp; defaults write $DOM avpn.transportMode -string "$1"; defaults write $DOM avpn.transportModeByChoice -bool true
  defaults write $DOM AvpnRestartConnect.writtenMs -int "$(perl -MTime::HiRes=time -e 'printf "%d", time*1000')"; defaults write $DOM AvpnRestartConnect.kind -string connect; defaults write $DOM AvpnRestartConnect.row -string ""
  local s k r="" e; s="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"
  for k in $(seq 1 45); do r="$(ring "$s" | grep 'attempt_result ' | tail -1)"; [ -n "$r" ] && break; sleep 1; done
  first "$2 $1"; e="$(eip)"; [ -n "$(echo "$e" | grep -v da39a3ee5e6b)" ] || { sleep 3; e="$(eip)"; }
  case "$r" in *result=connected*) if [ "$1" = xray ] && [ -z "$(pgrep -x tun2socks)" ]; then bad "$2 ($1): connected, but not by Xray: awg=[$(pgrep -x amneziawg-go)]"; ring "$s" | grep -iE "mode|transport|xray|adopt|plan|attempt" | tail -40; elif [ "$e" != "$BASE" ] && [ "$e" != da39a3ee5e6b ]; then ok "$2 ($1): connected in ${k}s, exit $(trace), tun2socks=[$(pgrep -x tun2socks)] awg=[$(pgrep -x amneziawg-go)]"; else bad "$2 ($1): says connected, exit not changed: $(trace)"; fi;;
    *) bad "$2 ($1): ${r:-no verdict} exit $(trace) service $(up) app=[$(apid)] tun2socks=[$(pgrep -x tun2socks)] awg=[$(pgrep -x amneziawg-go)]"; ring "$s" | tail -30;; esac; }
# Xray by the person's own way: the choice is stored, the app is opened, its menu's "Connect" is clicked.
[ -x "$W/ui" ] || swiftc -O -o "$W/ui" "$H/ui.swift" 2>&1 | grep -i error
# The menu "VPN" of the app's own menu bar, arrow down to the first item that can be chosen ("Connect"), Return.
click() { "$W/ui" click 152 14; sleep 1; "$W/ui" key 125; sleep 0.5; shot "menu-$RANDOM"; "$W/ui" key 36; echo "menu VPN: first item chosen"; }
first() { local k; for k in 1 2 3 4 5 6 7 8; do echo "   first requests $1: $(date -u +%H:%M:%S) $(curl -s -o /dev/null -m 4 -w 'code=%{http_code} dns=%{time_namelookup} tcp=%{time_connect} tls=%{time_appconnect} all=%{time_total} err=%{errormsg}' https://www.cloudflare.com/cdn-cgi/trace)"; sleep 0.5; done; }
xray() { # <label>
  stopapp; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 3
  defaults write $DOM AvpnOnboarding.done -bool true; defaults write $DOM avpn.transportMode -string xray; defaults write $DOM avpn.transportModeByChoice -bool true
  local s k r="" e; s="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; sleep 14; log "$(click)"
  for k in $(seq 1 45); do r="$(ring "$s" | grep 'attempt_result ' | tail -1)"; [ -n "$r" ] && break; sleep 1; done
  first "$1"; for k in 1 2 3; do e="$(eip)"; [ "$e" != da39a3ee5e6b ] && break; sleep 2; done
  if [ -n "$(echo "$r" | grep result=connected)" ] && [ -n "$(pgrep -x tun2socks)" ] && [ "$e" != "$BASE" ] && [ "$e" != da39a3ee5e6b ]; then ok "$1 (Xray by the menu): connected, tun2socks=[$(pgrep -x tun2socks)] awg=[$(pgrep -x amneziawg-go)] exit $(trace)"
  else bad "$1 (Xray by the menu): ${r:-no verdict} exit $(trace) tun2socks=[$(pgrep -x tun2socks)] awg=[$(pgrep -x amneziawg-go)]"; ring "$s" | grep -vE "api_|scan" | tail -40; shot "x-fail-$RANDOM"; fi; }
sites() { local u c; for u in https://www.google.com/generate_204 https://www.youtube.com/ https://github.com/ https://ya.ru/ https://www.cloudflare.com/; do c="$(curl -s -o /dev/null -m 12 -w '%{http_code} %{time_total}s' "$u")"; case "$c" in 2*|3*) echo "   $u $c";; *) bad "$1: $u $c";; esac; done; }
stopped() { # <label>
  stopapp; sleep 4; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 3; local d e; d="$(dns)"; e="$(eip)"
  [ "$d" = "$DNS0" ] && ok "$1: DNS back ($d)" || bad "$1: DNS now '$d', was '$DNS0'"
  case "$(trace)" in *loc=US*) true;; *) [ "$e" = "$BASE" ];; esac && ok "$1: direct exit back $(trace)" || bad "$1: exit after stop $(trace)"; }

log "macOS $(sw_vers -productVersion) $(uname -m)"; touch "$W/mark"; BASE="$(eip)"; DNS0="$(dns)"; log "direct exit $(trace) DNS $DNS0"
put 158 https://tribevpn.com/dl/TribeVPN-5.1.128-158.dmg $S158 & put 159 https://tribevpn.com/dl/TribeVPN-5.1.129-159.dmg $S159 & wait
[ -d "$W/m159/Tribe VPN.app" ] && [ -d "$W/m158/Tribe VPN.app" ] || { bad "images"; exit 1; }
app 158; svc; defaults write $DOM AvpnSettings.autoUpdate -bool false
if [ -n "$WALK_IDS" ]; then id() { python3 -c 'import json,os,sys; print(json.loads(os.environ["WALK_IDS"])[sys.argv[1]][sys.argv[2]])' "$LANE" "$1"; } # a lasting test device, see walk.sh
defaults write $DOM avpn.clientPrivKey -string "$(id priv)"; defaults write $DOM avpn.clientPubKey -string "$(id pub)"; defaults write $DOM Conf.installationUuid -string "$(id uuid)"; unset WALK_IDS; log "own device $LANE"; fi
open -a "$APP"; sleep 15; shot 1-first-run-158
. "$H/v6.sh"
connect auto "158 before the update"; v6 "158 AmneziaWG" lies
log "== update over the running, connected 158"; I0="$(stat -f %i $DEST/Tribe-service)"; app 159; svc
for k in $(seq 1 10); do pgrep -x Tribe-service >/dev/null || bad "service died after the update"; sleep 2; done
[ "$(stat -f %i $DEST/Tribe-service)" != "$I0" ] && ok "service file replaced, alive 20 s" || bad "service file not replaced"
[ "$(cat $DEST/VERSION)" = abaaebac5b324395 ] && ok "service marker is 159's" || bad "marker $(cat $DEST/VERSION)"
stopped "after the update"; v6off "after the update"
if [ -n "$XRAY_ONLY" ]; then xray 159; xray "159 again"; stopapp; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 3; connect awg "159"; stopped "159 awg"; connect awg "159 again"; log "RESULT FAIL=$FAIL"; exit $FAIL; fi
connect awg "159"; v6 "159 AmneziaWG" honest; sites "159 awg"; shot 2-awg-159; stopped "159 awg"; v6off "159 awg"
xray "159"; v6 "159 Xray" honest; sites "159 xray"; shot 3-xray-159
log "== load through Xray: 60 connections at once, 3 rounds"
for k in 1 2 3; do for i in $(seq 1 60); do curl -s -o /dev/null -m 20 -w '%{http_code}\n' "https://www.google.com/generate_204?$k$i" & done | sort | uniq -c | tr '\n' ' '; echo; done
sudo pfctl -a 'tribe/400.allowPIA' -sr 2>/dev/null | sed -E 's/([0-9]+\.[0-9]+)\.[0-9]+\.[0-9]+/\1.x.x/g' | head -5; sudo pfctl -sA 2>/dev/null | head -5
log "== quick reconnects"; for k in 1 2 3 4; do xray "159 reconnect $k"; done
connect auto "159 auto"; sites "159 auto"; v6 "159 auto" honest; stopped "159 end"; v6off "159 end"
log "== two launches at once"; stopapp; for k in 1 2; do "$APP/Contents/MacOS/TribeVPN" >/dev/null 2>&1 & sleep 0.2; done; sleep 10; [ "$(pgrep -f '^/Applications/Tribe VPN.app/Contents/MacOS/TribeVPN' | wc -l | tr -d ' ')" = 1 ] && ok "two launches: one app runs" || bad "two launches: $(apid)"; stopapp
C="$(sudo find /Library/Logs/DiagnosticReports ~/Library/Logs/DiagnosticReports -newer "$W/mark" \( -iname '*tribe*' -o -iname '*tun2socks*' -o -iname '*amneziawg*' -o -iname '*.panic' \) 2>/dev/null)"
[ -z "$C" ] && ok "no crash reports" || bad "crash reports: $C"
sudo pfctl -sr 2>/dev/null | grep -i tribe | head -3; log "RESULT FAIL=$FAIL"; exit $FAIL
