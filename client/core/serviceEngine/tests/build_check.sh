#!/bin/bash
# Автономная сборка+запуск проверки парсера (вне тяжёлой сборки форка). Только QtCore.
set -e
QT="${QT_ROOT:-$HOME/Qt/6.10.2/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT=/tmp/avpn_parse_check
clang++ -std=c++17 -fPIC -include arm_acle.h \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/include/QtNetwork" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$QT/lib/QtNetwork.framework/Headers" \
  -F"$QT/lib" \
  "$HERE/../SubscriptionParser.cpp" "$HERE/../AwgConfigBuilder.cpp" "$HERE/../Prober.cpp" "$HERE/parse_check.cpp" \
  -framework QtCore -framework QtNetwork -framework Foundation \
  -Wl,-rpath,"$QT/lib" -F"$QT/lib" \
  -o "$OUT"
echo ">>> сборка ок: $OUT"
cd "$HERE"
"$OUT"

# AVPN H-4: сверка ручных копий never-bypass (клиент vs бэкенд)
"$HERE/check_neverbypass_sync.sh"

# 5.1.109 (S4.1): the facade forwards its events to the transport-mode gate at the expected places
# (source level - AvpnEngineQml.cpp has no unit harness; the rule itself is tested by behaviour).
"$HERE/check_transport_mode_wiring.sh"

# 5.1.111 (141, iOS data watch): the adapter, the provider, the facade and the controller call the
# watch at the expected places and only there (source level; the rules are tested by behaviour).
"$HERE/check_ios_data_watch_wiring.sh"

# Review round 1 of 17.11 (provider seats): the facade, the adapter and the lease client hand the seat-first state
# and the lease I/O through at the expected places (source level; the rules are tested by behaviour).
"$HERE/check_upstream_seat_wiring.sh"

# Device round 19.11 (race session): the Scanner's API client follows the control plane's per-request edge.
"$HERE/check_scan_edge_wiring.sh"

# Build 142 (owner's iPhone, build 140, 16.11): the Scanner cancel, the re-check of an unproven adopted session,
# the AmneziaWG ban and its readers are called at the expected places (source level; the rules are tested by
# behaviour in facade_policy_check, tunnel_watch_check, transport_pick_check, upstream_engine_check, harness).
"$HERE/check_lifecycle_142_wiring.sh"

# Path engine, stage 1 core (design 2026-11-17 "one mechanism to choose a path"): PathId, NetworkKey, PathLedger,
# PathSelect, AttemptOwner and the network scenarios of design §9 in the simulator; then the same headers through
# the platform toolchains (IOS=1 / ANDROID=1 / WINDOWS_APPROX=1 add the passes).
"$HERE/build_path_engine.sh"
"$HERE/check_path_core_compile.sh"
# ... and wired into the engine: the real ServiceEngine driven as the facade drives it (fake tunnel).
"$HERE/build_path_integration.sh"

# Release 147 (RU split on every transport): the one decision (RuSplitPolicy.h) by behaviour, its wiring at every start,
# the macOS service's Xray routes of the split (the real XrayProtocol against a fake service, E7-E9) and the RU-sites
# check's session facts and dropped rounds.
"$HERE/build_ru_split_policy.sh"
"$HERE/check_ru_split_wiring.sh"
bash "$HERE/build_xray_protocol_end.sh"
bash "$HERE/build_xray_protocol_end.sh" --windows
# Windows scanner, probe and path transitions on the same macOS Qt host.
bash "$HERE/build_scanner_facade.sh" --windows
QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}" bash "$HERE/build_rusentinel_check.sh"

# Release 148 (Mac mini 09.12: Quit under own Xray left the 8,674 RU ranges on the physical gateway): the routes of an
# Xray session are the macOS service session's - every end of a session removes them, a service start recovers a dead
# instance's (service/server/xraysessionroutes.h by behaviour; its call sites in the service).
QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}" bash "$HERE/../../../../service/server/tests/build_xray_session_routes.sh"
"$HERE/check_mac_xray_routes_owner_wiring.sh"

# Release 148: the RU split of the Windows Xray session - the client's config shaping, the service's reading of the
# ranges and the chunked seeding (WFP permit, then the exclusion route); its wiring is check_ru_split_wiring.sh R9.
QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}" bash "$HERE/build_win_xray_ru_split.sh"

# 30.12 (iPhone 64): the iOS Scanner starts beside another app's VPN; only a missing interface refuses it.
QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}" bash "$HERE/build_ios_app_scan_route.sh"

# 30.12 (Windows): two launches at the end of an update do not crash the first copy.
bash "$HERE/check_second_copy_wiring.sh"

# Release 148 (device 205, 09.12): the macOS service install is a transaction (the marker last, after the new service
# said ready), a service that does not run is repaired (never waited on in a loop), and its reason reaches the reports.
QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}" bash "$HERE/build_facade_policy.sh"
QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}" bash "$HERE/build_mac_service_diag.sh"
bash "$HERE/check_mac_service_contract_wiring.sh"
bash "$HERE/../../../../deploy/tribe/tests/tribe_svc_install_check.sh"

# Release 148 (Windows silent self-update, review round): the shared decisions by behaviour (the service's trust and
# recency rule, the wire of the update pipe, the durable status of a request, what the app may do with it), their
# wiring in the Windows-only code, the approximate Windows compile of that code (WINDOWS_APPROX=1; skipped without
# it) and the runner's decisions over a temp directory (PowerShell; CI runs them on Windows PowerShell 5.1).
# (their passing lines are not printed; the exit code is the command's own, never a pipe's)
quiet() { # <command...>: prints everything on failure, only the non-OK lines on success
  local log; log="$(mktemp "${TMPDIR:-/tmp}/avpn_win_update.XXXXXX")"
  if "$@" > "$log" 2>&1; then grep -v '^OK' "$log" || true; rm -f -- "${log:?}"; else cat "$log"; rm -f -- "${log:?}"; return 1; fi
}
QT_ROOT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}" quiet bash "$HERE/build_win_update_policy.sh"
"$HERE/check_win_update_wiring.sh"
"$HERE/check_win_update_compile.sh"
if command -v "${PWSH:-pwsh}" > /dev/null; then
  quiet "${PWSH:-pwsh}" -NoProfile -File "$HERE/../../../../deploy/tribe/tribe-update-runner.tests.ps1"
else
  echo "silent update runner checks: skipped (no pwsh here; tribe-windows.yml runs them)"
fi
