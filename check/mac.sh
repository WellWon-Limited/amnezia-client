#!/bin/bash
# Release 157 on a clean hosted Mac: 156 installed and connected, 157 put over it, real connections, DNS after stop.
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
H="$(cd "$(dirname "$0")" && pwd)"; W="$RUNNER_TEMP/tv"; SHOT="$RUNNER_TEMP/shots"; mkdir -p "$W" "$SHOT"
APP="/Applications/Tribe VPN.app"; DOM=org.avpn.AVPN; DEST=/Library/PrivilegedHelperTools/TribeVPN; FAIL=0
S157=cad095978eb318fa80422ad9c9e8b31df70bd322a0b98a6030b5251893113867; S156=387692c20991667092352aec1101611edbab9c3f49104fab2d5cfeeb8914edca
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
  e="$(eip)"; [ -n "$(echo "$e" | grep -v da39a3ee5e6b)" ] || { sleep 3; e="$(eip)"; }
  case "$r" in *result=connected*) if [ "$e" != "$BASE" ] && [ "$e" != da39a3ee5e6b ]; then ok "$2 ($1): connected in ${k}s, exit $(trace), tun2socks=[$(pgrep -x tun2socks)] awg=[$(pgrep -x amneziawg-go)]"; else bad "$2 ($1): says connected, exit not changed: $(trace)"; fi;;
    *) bad "$2 ($1): ${r:-no verdict} exit $(trace) service $(up) app=[$(apid)] tun2socks=[$(pgrep -x tun2socks)] awg=[$(pgrep -x amneziawg-go)]"; ring "$s" | tail -30;; esac; }
sites() { local u c; for u in https://www.google.com/generate_204 https://www.youtube.com/ https://github.com/ https://ya.ru/ https://www.cloudflare.com/; do c="$(curl -s -o /dev/null -m 12 -w '%{http_code} %{time_total}s' "$u")"; case "$c" in 2*|3*) echo "   $u $c";; *) bad "$1: $u $c";; esac; done; }
stopped() { # <label>
  stopapp; sleep 4; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 3; local d e; d="$(dns)"; e="$(eip)"
  [ "$d" = "$DNS0" ] && ok "$1: DNS back ($d)" || bad "$1: DNS now '$d', was '$DNS0'"
  case "$(trace)" in *loc=US*) true;; *) [ "$e" = "$BASE" ];; esac && ok "$1: direct exit back $(trace)" || bad "$1: exit after stop $(trace)"; }

log "macOS $(sw_vers -productVersion) $(uname -m)"; touch "$W/mark"; BASE="$(eip)"; DNS0="$(dns)"; log "direct exit $(trace) DNS $DNS0"
put 156 https://tribevpn.com/dl/TribeVPN-5.1.126-156.dmg $S156 & put 157 https://tribevpn.com/dl/TribeVPN-5.1.127-157.dmg $S157 & wait
[ -d "$W/m157/Tribe VPN.app" ] && [ -d "$W/m156/Tribe VPN.app" ] || { bad "images"; exit 1; }
app 156; svc; defaults write $DOM AvpnSettings.autoUpdate -bool false
open -a "$APP"; sleep 15; shot 1-first-run-156
connect auto "156 before the update"
log "== update over the running, connected 156"; I0="$(stat -f %i $DEST/Tribe-service)"; app 157; svc
for k in $(seq 1 10); do pgrep -x Tribe-service >/dev/null || bad "service died after the update"; sleep 2; done
[ "$(stat -f %i $DEST/Tribe-service)" != "$I0" ] && ok "service file replaced, alive 20 s" || bad "service file not replaced"
[ "$(cat $DEST/VERSION)" = df819ce1e6b11be8 ] && ok "service marker is 157's" || bad "marker $(cat $DEST/VERSION)"
stopped "after the update"
connect awg "157"; sites "157 awg"; shot 2-awg-157; stopped "157 awg"
connect xray "157"; sites "157 xray"; shot 3-xray-157
log "== load through Xray: 60 connections at once, 3 rounds"
for k in 1 2 3; do for i in $(seq 1 60); do curl -s -o /dev/null -m 20 -w '%{http_code}\n' "https://www.google.com/generate_204?$k$i" & done | sort | uniq -c | tr '\n' ' '; echo; done
sudo pfctl -a 'tribe/400.allowPIA' -sr 2>/dev/null | sed -E 's/([0-9]+\.[0-9]+)\.[0-9]+\.[0-9]+/\1.x.x/g' | head -5; sudo pfctl -sA 2>/dev/null | head -5
log "== quick reconnects"; for k in 1 2 3 4; do connect xray "157 reconnect $k"; done
connect auto "157 auto"; sites "157 auto"; stopped "157 end"
C="$(sudo find /Library/Logs/DiagnosticReports ~/Library/Logs/DiagnosticReports -newer "$W/mark" \( -iname '*tribe*' -o -iname '*tun2socks*' -o -iname '*amneziawg*' -o -iname '*.panic' \) 2>/dev/null)"
[ -z "$C" ] && ok "no crash reports" || bad "crash reports: $C"
sudo pfctl -sr 2>/dev/null | grep -i tribe | head -3; log "RESULT FAIL=$FAIL"; exit $FAIL
