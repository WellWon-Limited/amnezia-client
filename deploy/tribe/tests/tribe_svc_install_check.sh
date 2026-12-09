#!/bin/bash
# AVPN (release 148, device 205 09.12.2026): the macOS service installer (deploy/tribe/tribe-svc-install.sh) is a
# transaction with its proof at the end. Runs the REAL installer in its test mode (a normal user: every system path
# under a temporary root, launchctl / chown / dscl / pkill faked by fake_bin/, the new service instance by
# fake_service.py) - nothing on this Mac is installed, loaded or stopped. Scenarios:
#   I1 ok              - the service answers its ready probe: VERSION = the bundled marker, install-state stage=ok,
#                        exit 0; the state directory and its scan/ exist, mode 755; the binary is REPLACED (a new
#                        inode; the old file, held open, keeps its old contents - review F5); the log is in the state
#                        directory;
#   I2 bootstrap_once  - launchd refuses the first bootstrap (error 5 right after a bootout): retried, exit 0;
#                        enable comes BEFORE the first bootstrap;
#   I3 bootstrap_fail  - every bootstrap refused: exit 3, VERSION "pending", the launchd error in install-state;
#   I4 not_started     - loaded but never running: exit 4, VERSION "pending", launchd's signal in install-state;
#   I5 listen_failed   - the new pid says it gave up: exit 5 at once - well under the answer timeout (review F6);
#   I6 stale_record    - only ANOTHER pid says ready (record and probe): not a proof - exit 5, "pending";
#   I7 socket_only     - review F1: a fresh IPC socket path with no listener, no answer: exit 5, "pending";
#   I8 interrupted     - the installer killed during the bootstrap: VERSION "pending" (was the old current marker);
#   I9 bad payload     - refused before anything is touched: exit 1, the old marker and files untouched;
#   I10 ready_silent   - review F1: the IPC socket listens and a "ready" record exists, but the probe is never
#                        answered (a daemon that did not initialise): exit 5, "pending";
#   I11 planted log    - review F4: a symlink and a hard link where the log belongs are never written through.
#   I12 slow_ready     - release 149: the new instance says "starting" for 20 s, then answers ready (a slow Intel Mac's
#                        first start; release 148 gave up after ~11 s and left "pending"): exit 0, VERSION = the
#                        bundled marker, progress lines in the log - with the installer's own bound (no test override);
#   I13 crash_start    - release 149: launchd sees the new job die at start (its terminating signal): exit 4 at once
#                        (well under the 60 s bound), stage crashed with the signal, VERSION "pending";
#   I14 staged marker  - release 149: VERSION.staged (the service's own heal of "pending", MacServiceDiag.h
#                        healMacServiceMarker) names the payload exactly while "pending" waits for a ready: written
#                        after the files and before the bootstrap, absent before "pending" and after the marker.
#   I15 install token  - release 149 review F3: "pending" is "pending:<token>" (24 hex digits), VERSION.staged carries
#                        the same token, and every install has its own token (a stale service's compare-and-swap can
#                        never match a newer install).
# "pending" below = this install's "pending:<token>" (pending_ok).
# TRIBE_SVC_INSTALLER - another installer to check (a mutation run); default: the one next to this directory.
# Exit status = number of failed checks. Run directly; read the status without a pipe.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
INSTALLER="${TRIBE_SVC_INSTALLER:-$HERE/../tribe-svc-install.sh}"
fail=0
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }
if [ "$(id -u)" = 0 ]; then echo "FAIL: never run this check as root (the installer would act on the real system)"; exit 1; fi
# Static: the bundled marker is written once, after the proof (wait_answer), never before the bootstrap.
mline=$(grep -n 'write_marker "\$NEW_VERSION"' "$INSTALLER" | cut -d: -f1)
aline=$(grep -n '^wait_ready; rc=\$?' "$INSTALLER" | cut -d: -f1)
[ "$(grep -c 'write_marker "\$NEW_VERSION"' "$INSTALLER")" = 1 ] && [ -n "$aline" ] && [ "$mline" -gt "$aline" ] \
  || bad "static: the bundled marker is not written last (after wait_ready)"
# I14 (static): the staged marker - removed before "pending", written after the last file and before the bootstrap.
srm=$(grep -n '^rm -f "\$STAGED"' "$INSTALLER" | head -1 | cut -d: -f1)
pend=$(grep -nF 'write_marker "pending:$INSTALL_TOKEN"' "$INSTALLER" | head -1 | cut -d: -f1)
swr=$(grep -nF 'write_file "$STAGED" "marker=$NEW_VERSION"'"\$'\\n'"'"token=$INSTALL_TOKEN"' "$INSTALLER" | head -1 | cut -d: -f1)
frm=$(grep -n 'mv "\$DEST/Frameworks.new" "\$DEST/Frameworks"' "$INSTALLER" | head -1 | cut -d: -f1)
boot=$(grep -n 'launchctl bootstrap system' "$INSTALLER" | head -1 | cut -d: -f1)
[ -n "$srm" ] && [ -n "$pend" ] && [ -n "$swr" ] && [ -n "$frm" ] && [ -n "$boot" ] \
  && [ "$srm" -lt "$pend" ] && [ "$frm" -lt "$swr" ] && [ "$swr" -lt "$boot" ] \
  || bad "static I14: VERSION.staged is not removed before pending and written between the files and the bootstrap"
grep -qE 'cp[^|]*"\$SRC/VERSION"[^|]*"\$DEST/VERSION"' "$INSTALLER" && bad "static: VERSION is still copied from the payload directly"
grep -qF '/tmp/tribe-svc-install.log' "$INSTALLER" && bad "static: the installer still logs to the shared /tmp path"

# The installer must have its test mode; without it a run would aim at the real /Library and launchd.
grep -qF 'TRIBE_SVC_TEST_ROOT' "$INSTALLER" || { echo "FAIL: the installer has no test mode (TRIBE_SVC_TEST_ROOT) - refusing to run it"; exit $((fail + 1)); }

# A short root: the probe socket's path must stay under the 104-byte limit of a Unix socket path.
WORK="$(mktemp -d /tmp/tsi.XXXXXX)"
SVC_PIDS=()
cleanup() {
  local p
  for p in "${SVC_PIDS[@]+"${SVC_PIDS[@]}"}"; do kill "$p" 2>/dev/null; done
  rm -rf "${WORK:?}"
}
trap cleanup EXIT
FAKES="$WORK/bin"; mkdir -p "$FAKES"
cp "$HERE/fake_bin/launchctl" "$FAKES/launchctl"
printf '#!/bin/bash\nexit 0\n' > "$FAKES/chown"
printf '#!/bin/bash\nexit 0\n' > "$FAKES/pkill"
printf '#!/bin/bash\nexit 0\n' > "$FAKES/dscl"
chmod +x "$FAKES"/*

# The payload as make-svc-payload.sh lays it out (contents are placeholders; nothing is executed).
PAY="$WORK/payload"; mkdir -p "$PAY/Frameworks/QtCore.framework" "$PAY/pf"
for f in Tribe-service amneziawg-go tun2socks; do printf '#!/bin/sh\nexit 0\n' > "$PAY/$f"; chmod 755 "$PAY/$f"; done
echo geoip > "$PAY/geoip.dat"; echo geosite > "$PAY/geosite.dat"
( cd "$PAY" && shasum -a 256 geoip.dat geosite.dat > geo.sha256 )
echo 'anchor "tribe"' > "$PAY/pf/tribe.conf"
echo 'newmarker147' > "$PAY/VERSION"
TAR="$WORK/tribe-svc.tar.gz"; ( cd "$PAY" && tar czf "$TAR" . )

now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time() * 1000'; }
STATE_REL="Library/Application Support/TribeVPN"
# One scenario: a fresh root with an installed OLD service (marker "oldmarker146"); runs the installer.
# WAIT_S - the installer's waits in test mode; SETUP - a function run after the root is laid out, before the installer.
# Every run has its own root and scratch (FD), numbered: a scenario may run more than once.
ROOT=""; FD=""; RUN_N=0; RC=0; ELAPSED_MS=0; WAIT_S=3; SETUP=""
prepare() { # scenario
  RUN_N=$((RUN_N + 1))
  ROOT="$WORK/r$RUN_N-$1"; FD="$WORK/f$RUN_N"
  mkdir -p "$ROOT/Library/PrivilegedHelperTools/TribeVPN" "$ROOT/Library/LaunchDaemons" "$FD"
  echo oldmarker146 > "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION"
  echo old-binary > "$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service"
}
run() { # scenario [tarball]
  local scen="$1" tar="${2:-$TAR}" fd t0
  prepare "$scen"; fd="$FD"
  [ -n "$SETUP" ] && "$SETUP"
  t0=$(now_ms)
  env TRIBE_SVC_TEST_ROOT="$ROOT" TRIBE_SVC_TEST_BIN="$FAKES" TRIBE_SVC_TEST_WAIT_S="$WAIT_S" \
      FAKE_DIR="$fd" FAKE_SCENARIO="$scen" FAKE_SERVICE="$HERE/fake_service.py" \
      FAKE_START_RECORD="$ROOT/$STATE_REL/service-start" \
      FAKE_PROBE="$ROOT/$STATE_REL/ready.sock" \
      FAKE_SOCK="$ROOT/tmp/local:AvpnIpcInterface" \
      /bin/bash "$INSTALLER" "$tar" > "$fd/out" 2>&1
  RC=$?
  ELAPSED_MS=$(( $(now_ms) - t0 ))
  if [ -f "$fd/svc_pid" ]; then
    SVC_PIDS+=("$(cat "$fd/svc_pid")")
    kill "$(cat "$fd/svc_pid")" 2>/dev/null
  fi
  WAIT_S=3; SETUP=""
}
marker() { tr -d '[:space:]' < "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION" 2>/dev/null; }
# review F3: VERSION is this install's "pending:<token>", and a staged marker present carries the same token
staged_val() { sed -n "s/^$1=//p" "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION.staged" 2>/dev/null | head -1; }
pending_ok() {
  printf '%s\n' "$(marker)" | grep -qE '^pending:[0-9a-f]{24}$' || return 1
  [ ! -e "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION.staged" ] || [ "pending:$(staged_val token)" = "$(marker)" ]
}
state() { sed -n "s/^$1=//p" "$ROOT/$STATE_REL/install-state" 2>/dev/null | head -1; }
calls() { cat "$FD/calls" 2>/dev/null; }

# I1 - review F5: the old binary is held open (fd 9) across the install, so its inode cannot be reused by the new file;
# a replacement gives a new inode and leaves the open file's contents alone, an in-place overwrite does neither.
OLD_INO=""
hold_old_binary() {
  exec 9<"$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service"
  OLD_INO=$(stat -f %i "$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service")
}
SETUP=hold_old_binary run ok
[ "$RC" = 0 ] || bad "I1: exit $RC (want 0): $(tail -3 "$FD/out")"
[ "$(marker)" = newmarker147 ] || bad "I1: VERSION '$(marker)' (want the bundled marker)"
[ "$(state stage)" = ok ] || bad "I1: install-state stage '$(state stage)' (want ok)"
[ "$(state version)" = newmarker147 ] || bad "I1: install-state version '$(state version)'"
for d in "$ROOT/$STATE_REL" "$ROOT/$STATE_REL/scan"; do
  [ -d "$d" ] && [ "$(stat -f %Lp "$d")" = 755 ] || bad "I1: state directory missing or not 755: $d"
done
[ "$(stat -f %Lp "$ROOT/$STATE_REL/install-state")" = 644 ] || bad "I1: install-state is not world-readable"
BIN="$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service"
[ "$(cat "$BIN")" != old-binary ] || bad "I1: the binary was not replaced"
[ -n "$OLD_INO" ] && [ "$(stat -f %i "$BIN")" != "$OLD_INO" ] || bad "I1: the binary keeps its inode (overwritten in place, not replaced)"
[ "$(cat <&9)" = old-binary ] || bad "I1: the old binary's open file changed (written in place)"
exec 9<&-
ls "$ROOT/$STATE_REL"/.install-stamp.* >/dev/null 2>&1 && bad "I1: a stamp file was left behind"
[ -e "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION.staged" ] && bad "I14: VERSION.staged left behind after the marker"
LOG="$ROOT/$STATE_REL/install.log"
[ -f "$LOG" ] && [ ! -L "$LOG" ] && grep -qF 'Tribe-service установлен' "$LOG" || bad "I1: the installer log is not in the state directory"
[ -f "$LOG" ] && [ "$(stat -f %Lp "$LOG")" = 644 ] || bad "I1: the installer log is not 644"
[ -e "$ROOT/tmp/tribe-svc-install.log" ] && bad "I1: the installer still writes the shared /tmp log"
grep -qF 'ready?' "$INSTALLER" && grep -qE 'nc .*-U' "$INSTALLER" || bad "I1: the readiness is not an IPC round trip (nc -U ... ready?)"

# I2
run bootstrap_once
[ "$RC" = 0 ] || bad "I2: exit $RC (want 0 after a retried bootstrap): $(tail -3 "$FD/out")"
[ "$(cat "$FD/boots")" = 2 ] || bad "I2: bootstraps $(cat "$FD/boots") (want 2)"
first_enable=$(calls | grep -n '^enable ' | head -1 | cut -d: -f1)
first_boot=$(calls | grep -n '^bootstrap ' | head -1 | cut -d: -f1)
[ -n "$first_enable" ] && [ -n "$first_boot" ] && [ "$first_enable" -lt "$first_boot" ] || bad "I2: enable is not before the first bootstrap"
[ "$(marker)" = newmarker147 ] || bad "I2: VERSION '$(marker)'"

# I3
run bootstrap_fail
[ "$RC" = 3 ] || bad "I3: exit $RC (want 3)"
pending_ok || bad "I3: VERSION '$(marker)' (want pending:<token>)"
[ "$(state stage)" = bootstrap_failed ] || bad "I3: stage '$(state stage)'"
state detail | grep -qF 'Input/output error' || bad "I3: the launchd error is not in install-state"

# I4
run not_started
[ "$RC" = 4 ] || bad "I4: exit $RC (want 4)"
pending_ok || bad "I4: VERSION '$(marker)' (want pending:<token>)"
[ "$(state stage)" = not_started ] || bad "I4: stage '$(state stage)'"
state detail | grep -qF 'Segmentation fault: 11' || bad "I4: launchd's last signal is not in install-state"

# I5 - review F6: the answer timeout is 10 s here; the whole run (one second of launchd's stable-pid check included)
# must end within 2.5 s, so a run that waited out any part of the timeout cannot pass.
WAIT_S=10 run listen_failed
[ "$RC" = 5 ] || bad "I5: exit $RC (want 5)"
pending_ok || bad "I5: VERSION '$(marker)' (want pending:<token>)"
state detail | grep -qF 'listen_failed' || bad "I5: the service's reason is not in install-state"
[ "$ELAPSED_MS" -lt 2500 ] || bad "I5: ${ELAPSED_MS} ms - the installer waited instead of ending at the service's own reason"

# I6
run stale_record
[ "$RC" = 5 ] || bad "I6: exit $RC (want 5: another pid's answer proves nothing)"
pending_ok || bad "I6: VERSION '$(marker)'"

# I7 - review F1
run socket_only
[ "$RC" = 5 ] || bad "I7: exit $RC (want 5: a fresh socket path without an answer proves nothing)"
pending_ok || bad "I7: VERSION '$(marker)' (want pending:<token>)"
[ "$(staged_val marker)" = newmarker147 ] || bad "I14: VERSION.staged marker '$(staged_val marker)' while pending (want the payload's marker for the service's heal)"
[ "pending:$(staged_val token)" = "$(marker)" ] || bad "I15: VERSION.staged token '$(staged_val token)' is not VERSION's '$(marker)'"
TOKEN_I7="$(marker)"

# I15 - every install its own token
run socket_only
pending_ok && [ "$(marker)" != "$TOKEN_I7" ] || bad "I15: two installs share the token '$(marker)'"

# I8: killed mid-install (by PID: our own child)
prepare interrupted; fd="$FD"
echo newmarker147 > "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION" # the same version as the payload
env TRIBE_SVC_TEST_ROOT="$ROOT" TRIBE_SVC_TEST_BIN="$FAKES" TRIBE_SVC_TEST_WAIT_S=3 FAKE_DIR="$fd" FAKE_SCENARIO=interrupted \
    FAKE_SERVICE="$HERE/fake_service.py" FAKE_START_RECORD="$ROOT/x" FAKE_PROBE="$ROOT/y" FAKE_SOCK="$ROOT/z" \
    /bin/bash "$INSTALLER" "$TAR" > "$fd/out" 2>&1 &
ipid=$!
for _ in $(seq 1 100); do [ -f "$fd/at_bootstrap" ] && break; sleep 0.1; done
[ -f "$fd/at_bootstrap" ] || bad "I8: the installer never reached the bootstrap"
kill -KILL "$ipid" 2>/dev/null; wait "$ipid" 2>/dev/null
# the fake "bootstrap" still sleeps under the killed installer: end it by its recorded PID
[ -f "$fd/fake_pid" ] && kill "$(cat "$fd/fake_pid")" 2>/dev/null
pending_ok || bad "I8: VERSION after an interrupted install '$(marker)' (want pending:<token>: never 'installed, current')"

# I9
mkdir -p "$WORK/badpay"; cp -R "$PAY/." "$WORK/badpay/"; rm -f "$WORK/badpay/tun2socks"
( cd "$WORK/badpay" && tar czf "$WORK/bad.tar.gz" . )
run badpayload "$WORK/bad.tar.gz"
[ "$RC" = 1 ] || bad "I9: exit $RC (want 1)"
[ "$(marker)" = oldmarker146 ] || bad "I9: a refused payload changed VERSION to '$(marker)'"
[ "$(cat "$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service")" = old-binary ] || bad "I9: a refused payload replaced the binary"
calls | grep -q '^bootout' && bad "I9: a refused payload stopped the old service"

# I10 - review F1: a listening IPC socket and a "ready" record, but no answer to the round trip
run ready_silent
[ "$RC" = 5 ] || bad "I10: exit $RC (want 5: a listener and a record without an answer prove nothing)"
pending_ok || bad "I10: VERSION '$(marker)' (want pending:<token>)"

# I11 - review F4: a symlink where the log belongs (into a file of the "user") and a hard link to another file: the
# installer never writes through either; the log it keeps is its own regular file.
VICTIM="$WORK/victim"; VICTIM2="$WORK/victim2"
plant_symlink() { mkdir -p "$ROOT/$STATE_REL"; echo untouched > "$VICTIM"; ln -s "$VICTIM" "$ROOT/$STATE_REL/install.log"; }
SETUP=plant_symlink run ok
[ "$RC" = 0 ] || bad "I11: exit $RC with a planted symlink (want 0)"
[ "$(cat "$VICTIM")" = untouched ] || bad "I11: the installer wrote through a symlink"
[ -f "$ROOT/$STATE_REL/install.log" ] && [ ! -L "$ROOT/$STATE_REL/install.log" ] || bad "I11: the log is not a regular file after a planted symlink"
plant_hardlink() { mkdir -p "$ROOT/$STATE_REL"; echo untouched > "$VICTIM2"; ln "$VICTIM2" "$ROOT/$STATE_REL/install.log"; }
SETUP=plant_hardlink run ok
[ "$(cat "$VICTIM2")" = untouched ] || bad "I11: the installer appended to a hard link"
plant_dir_link() { mkdir -p "$ROOT/Library/Application Support" "$WORK/elsewhere"; ln -s "$WORK/elsewhere" "$ROOT/$STATE_REL"; }
SETUP=plant_dir_link run ok
[ -d "$ROOT/$STATE_REL" ] && [ ! -L "$ROOT/$STATE_REL" ] || bad "I11: the state directory is still a symlink"
[ -z "$(ls -A "$WORK/elsewhere")" ] || bad "I11: the installer wrote through a symlinked state directory"

# I12 - release 149: a slow first start (ready after 20 s) with the installer's own bound (WAIT_S empty = no override).
WAIT_S="" run slow_ready
[ "$RC" = 0 ] || bad "I12: exit $RC after a slow start (want 0: the service came up within the bound): $(tail -2 "$FD/out")"
[ "$(marker)" = newmarker147 ] || bad "I12: VERSION '$(marker)' after a slow start (want the bundled marker, no repair)"
[ "$(state stage)" = ok ] || bad "I12: install-state stage '$(state stage)' (want ok)"
[ "$ELAPSED_MS" -ge 19000 ] || bad "I12: ${ELAPSED_MS} ms - the slow service cannot have answered that early"
grep -qF 'ждём готовности Tribe-service' "$FD/out" || bad "I12: no progress line while the service was starting"
[ -e "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION.staged" ] && bad "I12: VERSION.staged left behind"

# I13 - release 149: a crash at start ends the wait at once, never waited out to the bound.
WAIT_S="" run crash_start
[ "$RC" = 4 ] || bad "I13: exit $RC after a crash at start (want 4)"
pending_ok || bad "I13: VERSION '$(marker)' (want pending:<token>)"
[ "$(state stage)" = crashed ] || bad "I13: install-state stage '$(state stage)' (want crashed)"
state detail | grep -qF 'Abort trap: 6' || bad "I13: launchd's signal is not in install-state"
[ "$ELAPSED_MS" -lt 5000 ] || bad "I13: ${ELAPSED_MS} ms - the installer waited instead of ending at the crash"

[ "$fail" = 0 ] && echo "tribe_svc_install_check: ok"
exit "$fail"
