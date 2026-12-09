#!/bin/bash
# AVPN (release 148, device 205 09.12.2026): the macOS service installer (deploy/tribe/tribe-svc-install.sh) is a
# transaction with its proof at the end. Runs the REAL installer in its test mode (a normal user: every system path
# under a temporary root, launchctl / chown / dscl / pkill faked by fake_bin/) - nothing on this Mac is installed,
# loaded or stopped. Scenarios:
#   I1 ok              - the service says ready: VERSION = the bundled marker, install-state stage=ok, exit 0;
#                        the state directory and its scan/ (the service's journals) exist, mode 755;
#   I2 bootstrap_once  - launchd refuses the first bootstrap (error 5 right after a bootout): retried, exit 0;
#                        enable comes BEFORE the first bootstrap;
#   I3 bootstrap_fail  - every bootstrap refused: exit 3, VERSION "pending", the launchd error in install-state;
#   I4 not_started     - loaded but never running: exit 4, VERSION "pending", launchd's signal in install-state;
#   I5 listen_failed   - the new pid says it gave up: exit 5 at once (not after the wait), its reason recorded;
#   I6 stale_record    - only a record of ANOTHER pid says ready: not a proof - exit 5, "pending";
#   I7 socket_only     - no record, the IPC socket created after the install began: exit 0;
#   I8 interrupted     - the installer killed during the bootstrap: VERSION "pending" (was the old current marker);
#   I9 bad payload     - refused before anything is touched: exit 1, the old marker and files untouched.
# Exit status = number of failed checks. Run directly; read the status without a pipe.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
INSTALLER="$HERE/../tribe-svc-install.sh"
fail=0
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }
if [ "$(id -u)" = 0 ]; then echo "FAIL: never run this check as root (the installer would act on the real system)"; exit 1; fi
# Static: the bundled marker is written once, after the proof (wait_answer), never before the bootstrap.
mline=$(grep -n 'write_marker "\$NEW_VERSION"' "$INSTALLER" | cut -d: -f1)
aline=$(grep -n '^if ! wait_answer; then' "$INSTALLER" | cut -d: -f1)
[ "$(grep -c 'write_marker "\$NEW_VERSION"' "$INSTALLER")" = 1 ] && [ -n "$aline" ] && [ "$mline" -gt "$aline" ] \
  || bad "static: the bundled marker is not written last (after wait_answer)"
grep -qE 'cp[^|]*"\$SRC/VERSION"[^|]*"\$DEST/VERSION"' "$INSTALLER" && bad "static: VERSION is still copied from the payload directly"

# The installer must have its test mode; without it a run would aim at the real /Library and launchd.
grep -qF 'TRIBE_SVC_TEST_ROOT' "$INSTALLER" || { echo "FAIL: the installer has no test mode (TRIBE_SVC_TEST_ROOT) - refusing to run it"; exit $((fail + 1)); }

WORK="$(mktemp -d /tmp/tribe-svc-install-check.XXXXXX)"
trap 'rm -rf "${WORK:?}"' EXIT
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

# One scenario: a fresh root with an installed OLD service (marker "oldmarker146"); runs the installer.
ROOT=""; RC=0
run() { # scenario [tarball] [background]
  local scen="$1" tar="${2:-$TAR}"
  ROOT="$WORK/root-$scen"; local fd="$WORK/fake-$scen"
  mkdir -p "$ROOT/Library/PrivilegedHelperTools/TribeVPN" "$ROOT/Library/LaunchDaemons" "$fd"
  echo oldmarker146 > "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION"
  echo old-binary > "$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service"
  env TRIBE_SVC_TEST_ROOT="$ROOT" TRIBE_SVC_TEST_BIN="$FAKES" TRIBE_SVC_TEST_WAIT_S=3 \
      FAKE_DIR="$fd" FAKE_SCENARIO="$scen" \
      FAKE_START_RECORD="$ROOT/Library/Application Support/TribeVPN/service-start" \
      FAKE_SOCK="$ROOT/tmp/local:AvpnIpcInterface" \
      /bin/bash "$INSTALLER" "$tar" > "$fd/out" 2>&1
  RC=$?
}
marker() { tr -d '[:space:]' < "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION" 2>/dev/null; }
state() { sed -n "s/^$1=//p" "$ROOT/Library/Application Support/TribeVPN/install-state" 2>/dev/null | head -1; }
calls() { cat "$WORK/fake-$1/calls" 2>/dev/null; }

# I1
run ok
[ "$RC" = 0 ] || bad "I1: exit $RC (want 0): $(tail -3 "$WORK/fake-ok/out")"
[ "$(marker)" = newmarker147 ] || bad "I1: VERSION '$(marker)' (want the bundled marker)"
[ "$(state stage)" = ok ] || bad "I1: install-state stage '$(state stage)' (want ok)"
[ "$(state version)" = newmarker147 ] || bad "I1: install-state version '$(state version)'"
for d in "$ROOT/Library/Application Support/TribeVPN" "$ROOT/Library/Application Support/TribeVPN/scan"; do
  [ -d "$d" ] && [ "$(stat -f %Lp "$d")" = 755 ] || bad "I1: state directory missing or not 755: $d"
done
[ "$(stat -f %Lp "$ROOT/Library/Application Support/TribeVPN/install-state")" = 644 ] || bad "I1: install-state is not world-readable"
[ "$(cat "$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service")" != old-binary ] || bad "I1: the binary was not replaced"
ls "$ROOT/Library/Application Support/TribeVPN"/.install-stamp.* >/dev/null 2>&1 && bad "I1: the stamp file was left behind"

# I2
run bootstrap_once
[ "$RC" = 0 ] || bad "I2: exit $RC (want 0 after a retried bootstrap)"
[ "$(cat "$WORK/fake-bootstrap_once/boots")" = 2 ] || bad "I2: bootstraps $(cat "$WORK/fake-bootstrap_once/boots") (want 2)"
first_enable=$(calls bootstrap_once | grep -n '^enable ' | head -1 | cut -d: -f1)
first_boot=$(calls bootstrap_once | grep -n '^bootstrap ' | head -1 | cut -d: -f1)
[ -n "$first_enable" ] && [ -n "$first_boot" ] && [ "$first_enable" -lt "$first_boot" ] || bad "I2: enable is not before the first bootstrap"
[ "$(marker)" = newmarker147 ] || bad "I2: VERSION '$(marker)'"

# I3
run bootstrap_fail
[ "$RC" = 3 ] || bad "I3: exit $RC (want 3)"
[ "$(marker)" = pending ] || bad "I3: VERSION '$(marker)' (want pending)"
[ "$(state stage)" = bootstrap_failed ] || bad "I3: stage '$(state stage)'"
state detail | grep -qF 'Input/output error' || bad "I3: the launchd error is not in install-state"

# I4
run not_started
[ "$RC" = 4 ] || bad "I4: exit $RC (want 4)"
[ "$(marker)" = pending ] || bad "I4: VERSION '$(marker)' (want pending)"
[ "$(state stage)" = not_started ] || bad "I4: stage '$(state stage)'"
state detail | grep -qF 'Segmentation fault: 11' || bad "I4: launchd's last signal is not in install-state"

# I5
t0=$SECONDS
run listen_failed
[ "$RC" = 5 ] || bad "I5: exit $RC (want 5)"
[ "$(marker)" = pending ] || bad "I5: VERSION '$(marker)' (want pending)"
state detail | grep -qF 'listen_failed' || bad "I5: the service's reason is not in install-state"
[ $((SECONDS - t0)) -lt 6 ] || bad "I5: the installer waited out its deadline instead of ending at the service's own reason"

# I6
run stale_record
[ "$RC" = 5 ] || bad "I6: exit $RC (want 5: a record of another pid proves nothing)"
[ "$(marker)" = pending ] || bad "I6: VERSION '$(marker)'"

# I7
run socket_only
[ "$RC" = 0 ] || bad "I7: exit $RC (want 0: the new socket proves the listen)"
[ "$(marker)" = newmarker147 ] || bad "I7: VERSION '$(marker)'"

# I8: killed mid-install (by PID: our own child)
ROOT="$WORK/root-interrupted"; fd="$WORK/fake-interrupted"
mkdir -p "$ROOT/Library/PrivilegedHelperTools/TribeVPN" "$ROOT/Library/LaunchDaemons" "$fd"
echo newmarker147 > "$ROOT/Library/PrivilegedHelperTools/TribeVPN/VERSION" # the same version as the payload
env TRIBE_SVC_TEST_ROOT="$ROOT" TRIBE_SVC_TEST_BIN="$FAKES" TRIBE_SVC_TEST_WAIT_S=3 FAKE_DIR="$fd" FAKE_SCENARIO=interrupted \
    FAKE_START_RECORD="$ROOT/x" FAKE_SOCK="$ROOT/y" /bin/bash "$INSTALLER" "$TAR" > "$fd/out" 2>&1 &
ipid=$!
for _ in $(seq 1 100); do [ -f "$fd/at_bootstrap" ] && break; sleep 0.1; done
[ -f "$fd/at_bootstrap" ] || bad "I8: the installer never reached the bootstrap"
kill -KILL "$ipid" 2>/dev/null; wait "$ipid" 2>/dev/null
# the fake "bootstrap" still sleeps under the killed installer: end it by its recorded PID
[ -f "$fd/fake_pid" ] && kill "$(cat "$fd/fake_pid")" 2>/dev/null
[ "$(marker)" = pending ] || bad "I8: VERSION after an interrupted install '$(marker)' (want pending: never 'installed, current')"

# I9
mkdir -p "$WORK/badpay"; cp -R "$PAY/." "$WORK/badpay/"; rm -f "$WORK/badpay/tun2socks"
( cd "$WORK/badpay" && tar czf "$WORK/bad.tar.gz" . )
run badpayload "$WORK/bad.tar.gz"
[ "$RC" = 1 ] || bad "I9: exit $RC (want 1)"
[ "$(marker)" = oldmarker146 ] || bad "I9: a refused payload changed VERSION to '$(marker)'"
[ "$(cat "$ROOT/Library/PrivilegedHelperTools/TribeVPN/Tribe-service")" = old-binary ] || bad "I9: a refused payload replaced the binary"
calls badpayload | grep -q '^bootout' && bad "I9: a refused payload stopped the old service"

[ "$fail" = 0 ] && echo "tribe_svc_install_check: ok"
exit "$fail"
