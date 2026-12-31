#!/bin/bash
# The walk: every transition of the VPN on a clean hosted Mac, with check/witness.py as the ordinary program beside it.
# PART=a (app, tunnel, service) | b (network, service replaced). MODE=awg|xray, BUILD + SHA + URL = the build under test, BASE_* = the build it updates (phase "service update").
HERE0="$(cd "$(dirname "$0")" && pwd)"
sed '/^log "macOS/,$d' "$HERE0/mac.sh" > "$HERE0/lib.gen.sh"; . "$HERE0/lib.gen.sh"
LOG="$W/witness.log"; MARKS="$W/marks"; : > "$MARKS"
mark() { echo "$(python3 -c 'import time;print("%.3f"%time.time())') $1 $2" >> "$MARKS"; log "-- $1 (wants $2)"; }
tunup() { [ -n "$(netstat -rn -f inet | awk '$1=="0/1"||$1=="1"{print}')" ]; }
wait_up() { local k; for k in $(seq 1 "${1:-40}"); do tunup && return 0; sleep 0.5; done; bad "$2: the tunnel did not come back"; ring "$S0" | grep -E "attempt|native|intent|svc|daemon|loss|adopt" | tail -15; return 1; }
prefs() { defaults write $DOM avpn.transportMode -string "$MODE"; defaults write $DOM avpn.transportModeByChoice -bool true; defaults write $DOM AvpnOnboarding.done -bool true; defaults write $DOM AvpnSettings.autoUpdate -bool false; }
again() { # the app opens and brings the VPN back, the way it does after its own update
  defaults write $DOM AvpnRestartConnect.writtenMs -int "$(perl -MTime::HiRes=time -e 'printf "%d", time*1000')"; defaults write $DOM AvpnRestartConnect.kind -string connect; defaults write $DOM AvpnRestartConnect.row -string ""; }
start() { S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; if [ "$MODE" = xray ]; then open -a "$APP"; sleep 12; click >/dev/null; else again; open -a "$APP"; fi; wait_up 60 "$1"; }

log "macOS $(sw_vers -productVersion) $(uname -m) build $BUILD mode $MODE"; touch "$W/mark"
case "$URL" in draft:*) PATH="/opt/homebrew/bin:/usr/local/bin:$PATH" gh release download "${URL#draft:}" -R "$GITHUB_REPOSITORY" -p "*-$BUILD.dmg" -O "$W/draft.dmg" || { bad "draft download"; exit 1; }; URL="file://$W/draft.dmg";; esac
put "$BUILD" "$URL" "$SHA"; app "$BUILD"; svc; prefs; stopapp
# One lasting test device per lane (secret WALK_IDS): the server knows it and answers a replay, no new trial is spent. Until
# 31.12.2026 every machine was a new trial device: ~90 of them in two days, then the server's daily cap (429) ended the walks.
if [ -n "$WALK_IDS" ]; then L="$OS-$MODE-$(echo "$PART" | sed "s/a1/a/;s/a2/b/;s/a3/c/")"; id() { python3 -c 'import json,os,sys; print(json.loads(os.environ["WALK_IDS"])[sys.argv[1]][sys.argv[2]])' "$L" "$1"; }
defaults write $DOM avpn.clientPrivKey -string "$(id priv)"; defaults write $DOM avpn.clientPubKey -string "$(id pub)"; defaults write $DOM Conf.installationUuid -string "$(id uuid)"; log "the lane's own device: $L"; unset WALK_IDS; fi
. "$H/v6.sh"
DNS0="$(dns)"; python3 "$H/witness.py" run "$LOG" & WP=$!
mark 1-off-before off; sleep 6
mark 2-connecting any; start "first connect"
mark 3-connected on; sleep 20
echo "== the app's decisions of the first connect"; ring "$S0" | grep -vE "api_|scan|svc_logs" | tail -70 | cut -c1-230
echo "== the service"; sudo cat /var/log/AVPN/Tribe-service.log 2>/dev/null | grep -hE "renew|rebind|tunnel wait|tunnel process|uplink|Lost default|kill switch hold|under a live" | sed -E 's/([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}/\1.x.x/g' | tail -40 | cut -c1-200
case "$PART" in a?) PART=n;; esac # a1..a3: the first connect alone, repeated
if [ "$PART" = n ]; then for R in 1 2 3; do mark "3x$R-off" any; stopapp; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 4; mark "3x$R-connecting" any; start "connect $R"; mark "3x$R-connected" on; sleep 14; echo "== connect $R"; ring "$S0" | grep -vE "api_|scan|svc_logs" | tail -40 | cut -c1-230; done
elif [ "${PART:-a}" = a ]; then
mark 4-app-quit-and-back on; stopapp; sleep 4; again; open -a "$APP"; sleep 14; wait_up 20 "after quit"
mark 5-settled on; sleep 8
mark 6-app-crash on; kill -KILL "$(apid)"; sleep 12
mark 7-app-back-after-crash on; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; again; open -a "$APP"; sleep 14; wait_up 20 "after the crash"
mark 8-settled on; sleep 8
mark 9-tunnel-process-dies on; if [ "$MODE" = xray ]; then sudo pkill -KILL -x tun2socks; else sudo pkill -KILL -x amneziawg-go; fi; sleep 16; wait_up 20 "after the tunnel process died"
mark 10-settled on; sleep 8
mark 11-service-dies on; sudo pkill -KILL -x Tribe-service; sleep 20; wait_up 30 "after the service died"
mark 12-settled on; sleep 8
elif [ "$PART" = c ]; then # the default route is lost and back at once, the way a Wi-Fi flap does it
GW="$(netstat -rn -f inet | awk '$1=="default" && $4 ~ /^en/ {print $2; exit}')"; log "gateway known: $([ -n "$GW" ] && echo yes || echo no), routes $(netstat -rn -f inet | wc -l | tr -d ' ')"
for G in 0 0.01 0.02 0 0.01 0.03; do n=$((${n:-0}+1))
mark "flap-$n-$G" on; sudo route -n delete default >/dev/null; sleep "$G"; sudo route -n add default "$GW" >/dev/null; sleep 1; log "routes $(netstat -rn -f inet | wc -l | tr -d ' ') server route $(netstat -rn -f inet | grep -c '/32\|UGHS')"; sleep 33
log "settled: routes $(netstat -rn -f inet | wc -l | tr -d ' ')"; done
else # b: the network goes away under the session (8 s, then 2 s), then the service is replaced under the running app
EN="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"; EN="$(ifconfig -l | tr ' ' '\n' | grep -m1 '^en0$')"
mark 15-network-lost any; sudo ifconfig "$EN" down; sleep 8; sudo ifconfig "$EN" up
mark 16-network-back on; sleep 25; wait_up 40 "after the network came back"
mark 17-settled on; sleep 8
mark 15b-network-lost any; sudo ifconfig "$EN" down; sleep 2; sudo ifconfig "$EN" up
mark 16b-network-back on; sleep 25; wait_up 40 "after the network came back"
mark 17b-settled on; sleep 8
mark 13-service-reinstalled on; svc; sleep 20; wait_up 30 "after the service was replaced"
mark 14-settled on; sleep 8
fi
mark 18-switching-off any; stopapp; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 4
mark 19-off off; sleep 8
kill "$WP"
python3 "$H/witness.py" report "$LOG" "$MARKS"; cp "$LOG" "$MARKS" "$SHOT/"
[ "$(dns)" = "$DNS0" ] && ok "DNS back" || bad "DNS now $(dns), was $DNS0"; v6off "off"
[ -z "$(sudo pfctl -a 'tribe/100.blockAll' -sr 2>/dev/null)" ] && ok "no block left" || bad "the block is left"
C="$(sudo find /Library/Logs/DiagnosticReports ~/Library/Logs/DiagnosticReports -newer "$W/mark" \( -iname '*tribe*' -o -iname '*tun2socks*' \) 2>/dev/null)"; [ -z "$C" ] && ok "no crash reports" || log "crash reports: $C"
log "RESULT FAIL=$FAIL"; exit 0
