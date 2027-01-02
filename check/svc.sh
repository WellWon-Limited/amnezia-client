#!/bin/bash
# The Mac service updates itself (release 160): one scenario per clean hosted Mac, with check/witness.py as the ordinary
# program beside it. CASE=old (159 -> 160, the last password) | off (160 -> 161 -> 163, VPN off) | on (160 -> 161 under the VPN by
# the button, then 163 in the background) | broken (160 -> 162 whose service does not start, then repaired by 163).
HERE0="$(cd "$(dirname "$0")" && pwd)"
sed '/^log "macOS/,$d' "$HERE0/mac.sh" > "$HERE0/lib.gen.sh"; . "$HERE0/lib.gen.sh"
LOG="$W/witness.log"; MARKS="$W/marks"; : > "$MARKS"
SD="/Library/Application Support/TribeVPN"; SOCK="$SD/update.sock"; NAME="Tribe VPN"
mark() { echo "$(python3 -c 'import time;print("%.3f"%time.time())') $1 $2" >> "$MARKS"; log "-- $1 (wants $2)"; }
tunup() { [ -n "$(netstat -rn -f inet | awk '$1=="0/1"||$1=="1"{print}')" ]; }
wait_up() { local k; for k in $(seq 1 "${1:-60}"); do tunup && { log "tunnel up after ${k} half-seconds"; return 0; }; sleep 0.5; done; bad "$2: no tunnel"; tell; shot "fail-$RANDOM"; return 1; }
again() { defaults write $DOM AvpnRestartConnect.writtenMs -int "$(perl -MTime::HiRes=time -e 'printf "%d", time*1000')"; defaults write $DOM AvpnRestartConnect.kind -string connect; defaults write $DOM AvpnRestartConnect.row -string ""; }
pressed() { defaults write $DOM AvpnSvcUpdate.pressedMs -int "$(perl -MTime::HiRes=time -e 'printf "%d", time*1000')"; }
pend() { # <from> <to> <mode>: what the finisher of the app's own update leaves
  local d="$HOME/Library/Application Support/AVPN.ORG/AVPN/update"; mkdir -p "$d"; rm -f "$d/confirmed"
  printf '{"from":"%s","to":"%s","app":"%s","installed_at":%s,"attempts":0,"mode":"%s"}\n' "$1" "$2" "$APP" "$(date +%s)" "$3" > "$d/pending.json"; }
tell() { ring "$S0" | grep -E "svc|intent|attempt_result|native|restart|launch" | tail -25 | cut -c1-200; echo "   update-state: $(tr '\n' ' ' < "$SD/update-state" 2>/dev/null)"; sudo tail -25 "$SD/install.log" 2>/dev/null | cut -c1-180; }
marker() { cat "$DEST/VERSION" 2>/dev/null; }
bundled() { cat "$APP/Contents/Resources/tribe-svc.version"; }
wait_marker() { # <seconds> <label>: the installed service is this app's
  local k; for k in $(seq 1 $(( $1 * 2 ))); do [ "$(marker)" = "$(bundled)" ] && { ok "$2: the service is this app's after $((k/2)) s, release $(cat $DEST/RELEASE 2>/dev/null)"; return 0; }; sleep 0.5; done; bad "$2: service $(marker), the app brings $(bundled)"; tell; return 1; }
asks() { "$W/ui" windows | grep -E "SecurityAgent|coreauth|osascript|UserNotificationCenter|^dialog" ; } # a question on the screen, the system's or ours
quiet() { [ -z "$(asks)" ] && ok "$1: nobody is asked for anything" || { bad "$1: a question on the screen: $(asks | tr '\n' ';')"; shot "asks-$RANDOM"; }; }
wait_dialog() { local k; for k in $(seq 1 $(( $1 * 2 ))); do "$W/ui" windows | grep -q '^dialog' && { log "the dialog is there after $((k/2)) s"; sleep 1; shot "dialog-$2"; "$W/ui" windows | grep -q UserNotificationCenter && bad "$2: the system asks something too"; return 0; }; sleep 0.5; done; bad "$2: no dialog"; "$W/ui" windows | head; tell; shot "nodialog-$2"; return 1; }
clean() { # <label>: nothing of the update is left
  sleep 3; [ ! -e "$SD/update" ] && ok "$1: no staging left" || bad "$1: staging left: $(sudo ls "$SD/update")"
  grep -q '^stage=ok' "$SD/update-state" && ok "$1: record ok" || bad "$1: record $(tr '\n' ' ' < "$SD/update-state")"; }
blocked() { sudo pfctl -a 'tribe/100.blockAll' -sr 2>/dev/null | grep -q block; }
ask() { printf '%s\n' "$1" | nc -w 8 -U "$SOCK" 2>/dev/null; }
askup() { local k r; for k in $(seq 1 40); do r="$(ask "update $1")"; [ "$r" = "refused why=busy" ] || break; sleep 0.5; done; echo "$r"; }
refuses() { local r; r="$(ask "$1")"; [ "$r" = "refused why=$2" ] && ok "$3: $r" || bad "$3: '$r', expected $2"; }
later() { # <wanted reason> <label>: accepted, then refused by the check of the copy
  local k r; for k in $(seq 1 80); do r="$(ask status)"; case "$r" in *stage=refused*) break;; *stage=ok*|*stage=failed*) break;; esac; sleep 0.5; done
  case "$r" in *stage=refused*detail=$1*) ok "$2: $r";; *) bad "$2: $r, expected refused $1";; esac; [ "$(marker)" = "$M0" ] || bad "$2: the service was replaced"; }

log "macOS $(sw_vers -productVersion) $(uname -m) case $CASE"; touch "$W/mark"; BASE="$(eip)"; DNS0="$(dns)"
PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"; export PATH
# The test apps are patches against the public 159 (check/../mac-delta.sh made them): m<build>/Tribe VPN.app on the disk.
mkdir -p "$W/m159"; curl -fsS -m 240 -o "$W/159.dmg" https://tribevpn.com/dl/TribeVPN-5.1.129-159.dmg && hdiutil attach -readonly -nobrowse "$W/159.dmg" -mountpoint "$W/m159" >/dev/null || { bad "download 159"; exit 1; }
case "$CASE" in old) L="159 160";; off) L="160 161 163";; on) L="160 161 163";; broken) L="160 162 163";; slow) L="159 160 161";; esac
( cd "$W" && gh release download walk-159 -R "$GITHUB_REPOSITORY" -p "16?.zst" -p apps.sha256 ) || { bad "download the patches"; exit 1; }
command -v zstd >/dev/null || brew install -q zstd >/dev/null 2>&1
( export LC_ALL=C; cd "$W/m159/Tribe VPN.app" && find . -type f | sort | tr '\n' '\0' | xargs -0 cat; gunzip -c "$W/m159/Tribe VPN.app/Contents/Resources/tribe-svc.tar.gz" ) > "$W/base159"
zstd -q -d --long=31 --patch-from="$W/base159" "$W/160.zst" -o "$W/160.tar"; rm "$W/base159"
for b in $L; do [ "$b" = 159 ] && continue
  [ "$b" = 160 ] || zstd -q -d --long=31 --patch-from="$W/160.tar" "$W/$b.zst" -o "$W/$b.tar"
  [ "$(shasum -a 256 "$W/$b.tar" | cut -d' ' -f1)" = "$(awk -v f="$b.tar" '$2==f{print $1}' "$W/apps.sha256")" ] || { bad "the app $b is not the one that was made"; exit 1; }
  mkdir -p "$W/m$b"; tar -C "$W/m$b" -xf "$W/$b.tar"; codesign --verify --deep --strict "$W/m$b/Tribe VPN.app" || { bad "signature $b"; exit 1; }; done; rm -f "$W"/16?.tar
# The system's own password window cannot be typed into here: the right is granted without it, our dialog before it stays.
sudo security authorizationdb write system.privilege.admin allow >/dev/null 2>&1; log "admin right without the window: rc=$?"
set -- $L; app "$1"; svc; stopapp
id() { python3 -c 'import json,os,sys; print(json.loads(os.environ["WALK_IDS"])[sys.argv[1]][sys.argv[2]])' "$LANE" "$1"; }
defaults write $DOM avpn.clientPrivKey -string "$(id priv)"; defaults write $DOM avpn.clientPubKey -string "$(id pub)"; defaults write $DOM Conf.installationUuid -string "$(id uuid)"; unset WALK_IDS
defaults write $DOM avpn.transportMode -string awg; defaults write $DOM avpn.transportModeByChoice -bool true; defaults write $DOM AvpnOnboarding.done -bool true; defaults write $DOM AvpnSettings.autoUpdate -bool false
S0="$(date -u +%Y-%m-%dT%H:%M:%S)"
python3 "$H/witness.py" run "$LOG" & WP=$!
swap() { stopapp; sudo rm -rf "$APP"; ditto "$W/m$1/Tribe VPN.app" "$APP"; log "app is $(plutil -extract CFBundleVersion raw "$APP/Contents/Info.plist"), its service $(bundled), installed $(marker)"; }
up0() { mark connecting any; again; open -a "$APP"; wait_up 80 "first connect"; sleep 6; }

case "$CASE" in
old)
  up0; mark 1-connected-by-159 on; sleep 8
  mark 2-app-becomes-160 on; swap 160; pend 5.1.129 5.1.130 manual; again; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"
  if wait_dialog 40 launch; then tunup && ok "the VPN is on while the question is open" || bad "the VPN went off under the question"; sleep 8; "$W/ui" key 36; log "agreed"; fi
  wait_marker 70 "after the last password"; wait_up 60 "after the last password"; sleep 10
  mark 3-settled on; sleep 8; quiet "after the last password"; tell | grep svc
  # A start that waits for an answer: 159's service again, the VPN off, Connect by the menu. Nothing may go past the VPN.
  mark 4-off any; stopapp; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 4
  sudo /bin/bash "$W/m159/Tribe VPN.app/Contents/Resources/tribe-svc-install.sh" "$W/m159/Tribe VPN.app/Contents/Resources/tribe-svc.tar.gz" >/dev/null 2>&1; log "service $(marker)"
  S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; sleep 14; quiet "a launch nobody pressed the button for"
  mark 5-connect-pressed any; click >/dev/null; if wait_dialog 20 connect; then sleep 2; blocked && ok "the internet is blocked while the question is open" || bad "no block under the question"
    mark 6-question-open on; sleep 12; mark 7-app-killed-under-it any; kill -KILL "$(apid)"; sleep 18
    blocked && bad "the block outlived the app" || ok "the block is gone after the app"; mark 8-app-gone off; sleep 6; fi
  ;;
off)
  U="$W/m161/Tribe VPN.app"; M0="$(marker)"; log "release $(cat $DEST/RELEASE)"; ls -ld "$SD" "$SOCK"
  [ "$(stat -f '%u' "$SOCK")" = 0 ] && ok "the socket is root's" || bad "the socket's owner"
  askup "$APP"; later not_newer "the same version"
  refuses "update /etc/../Applications/x.app" bad_path "a path with .."; refuses "hello" bad_request "another word"
  cp -R "$U" "$W/t1.app"; echo >> "$W/t1.app/Contents/Resources/tribe-svc-install.sh"; askup "$(cd "$W" && pwd -P)/t1.app"; later signature "a changed script"
  cp -R "$U" "$W/t2.app"; codesign --force --deep -s - "$W/t2.app" 2>/dev/null; askup "$(cd "$W" && pwd -P)/t2.app"; later signature "signed by nobody"
  ln -s "$U" "$W/t3.app"; askup "$(cd "$W" && pwd -P)/t3.app"; later copy_ "a link instead of the app"
  sudo sysadminctl -addUser walker -password "walk-$RANDOM-$RANDOM" >/dev/null 2>&1; r="$(printf 'update %s\n' "$APP" | sudo -u walker nc -w 5 -U "$SOCK")"; [ "$r" = "refused why=caller" ] && ok "another user of this Mac: $r" || bad "another user: '$r'"
  mark 1-off off; swap 161; pressed; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; wait_marker 60 "VPN off, by the button"; quiet "VPN off, by the button"; clean "first"; tell | grep svc
  mark 2-still-off off; sleep 6; mark 3-connect any; click >/dev/null; wait_up 60 "first connect after it"; sleep 4; quiet "the first connect"; mark 4-connected on; sleep 8
  refuses "update $U" session "under a session"
  mark 5-off any; stopapp; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 4; mark 6-second-update off; swap 163; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; wait_marker 60 "the second one in this boot, in the background"; clean "second"; quiet "second"
  ;;
on)
  up0; mark 1-connected-by-160 on; sleep 8
  mark 2-app-becomes-161 on; swap 161; pressed; again; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; wait_marker 80 "VPN on, by the button"; wait_up 60 "after the update"; sleep 10; quiet "VPN on, by the button"
  mark 3-settled on; sleep 10; clean "VPN on"; tell | grep -E "svc|restart"
  mark 4-app-becomes-163-in-the-background on; M1="$(marker)"; swap 163; again; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; sleep 35
  [ "$(marker)" = "$M1" ] && ok "a background update leaves the live VPN alone" || bad "the service was replaced under the VPN"; quiet "background"
  mark 5-off-and-on-by-the-menu any; click >/dev/null; sleep 8; shot menu-off; tunup && { log "the first item did not switch it off"; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 5; }; click >/dev/null
  wait_marker 60 "the next start"; wait_up 60 "the next start"; sleep 6; mark 6-connected on; sleep 8; quiet "the next start"; tell | grep svc
  ;;
slow) # the window's first drawing holds the app past the 5 s mark of its launch (a slow Mac): everything that came due fires at once
  hang() { local k p; for k in $(seq 1 60); do p="$(apid)"; [ -n "$p" ] && break; sleep 0.1; done; sleep "${1:-1.3}"; kill -STOP "$p"; sleep 7; kill -CONT "$p"; log "the app was held for 7 s"; }
  for D in 0.6 1.3 2; do # the same first update from 159, held at other moments
    stopapp; sudo /bin/bash "$W/m159/Tribe VPN.app/Contents/Resources/tribe-svc-install.sh" "$W/m159/Tribe VPN.app/Contents/Resources/tribe-svc.tar.gz" >/dev/null 2>&1
    mark "off-$D" off; swap 160; pend 5.1.129 5.1.130 manual; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; hang "$D"; P0="$(apid)"
    if wait_dialog 40 "slow-$D"; then sleep 9; "$W/ui" key 36; log "agreed"; fi; wait_marker 70 "held at $D s, the last password"; sleep 3
    [ -n "$P0" ] && [ "$(apid)" = "$P0" ] && ok "held at $D s: the app is alive after the answer" || { bad "held at $D s: the app is gone after the answer"; tell; }; done
  mark connect any; click >/dev/null; wait_up 60 "after the slow launches"; sleep 6; mark connected on; sleep 6
  mark the-button-under-the-vpn on; swap 161; pressed; again; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; hang 1.3; wait_marker 80 "held, VPN on, by the button"; wait_up 60 "held, after the update"; quiet "held, VPN on"; sleep 8; mark settled on; sleep 6
  ;;
broken)
  up0; mark 1-connected-by-160 on; sleep 8
  mark 2-app-becomes-162 any; swap 162; pressed; again; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"
  for k in $(seq 1 120); do grep -qE '^stage=(failed|ok|refused)' "$SD/update-state" 2>/dev/null && break; sleep 0.5; done; log "update ended: $(tr '\n' ' ' < "$SD/update-state")"; sleep 3
  blocked && bad "the block is left behind a dead service" || ok "no block behind a dead service"
  mark 3-service-dead off; sleep 10; case "$(marker)" in pending*) ok "the marker says pending";; *) bad "marker $(marker)";; esac
  wait_dialog 30 repair && tell | grep svc; e="$(eip)"; [ "$e" = "$BASE" ] && ok "the internet works without the VPN" || log "exit now $(trace)"
  mark 4-app-becomes-163 any; kill -KILL "$(apid)"; sleep 1; swap 163; S0="$(date -u +%Y-%m-%dT%H:%M:%S)"; open -a "$APP"; sleep 12; click >/dev/null
  if wait_dialog 20 repair-by-163; then "$W/ui" key 36; fi; wait_marker 80 "repaired"; wait_up 60 "repaired"; sleep 5; mark 5-connected on; sleep 8
  ;;
esac
mark 18-switching-off any; stopapp; python3 "$H/dsock.py" deactivate >/dev/null 2>&1; sleep 4
mark 19-off off; sleep 6; kill "$WP"
python3 "$H/witness.py" report "$LOG" "$MARKS"; cp "$LOG" "$MARKS" "$SHOT/"
[ "$(dns)" = "$DNS0" ] && ok "DNS back" || bad "DNS now $(dns), was $DNS0"
blocked && bad "a block is left" || ok "no block left"
sudo grep -hE "svc-update|kill switch hold|hold" /var/log/AVPN/Tribe-service.log 2>/dev/null | sed -E 's/([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}/\1.x.x/g' | tail -30 | cut -c1-200
C="$(sudo find /Library/Logs/DiagnosticReports ~/Library/Logs/DiagnosticReports -newer "$W/mark" \( -iname '*tribe*' -o -iname '*amneziawg*' \) 2>/dev/null)"; [ -z "$C" ] && ok "no crash reports" || log "crash reports: $C"
log "RESULT FAIL=$FAIL"; exit 0
