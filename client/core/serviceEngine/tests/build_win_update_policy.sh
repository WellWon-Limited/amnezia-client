#!/bin/bash
# Standalone build+run of the WinUpdatePolicy check (Windows silent self-update, release 148): pure
# decisions shared by the app and the Windows service. QtCore + libcrypto (Ed25519Verify.cpp).
set -e
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
SSL="${OPENSSL_ROOT:-$(brew --prefix openssl@3)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../../.." && pwd)"
OUT="${AVPN_CHECK_OUT:-${TMPDIR:-/tmp}/avpn_win_update_policy_check}"
clang++ -std=c++17 -fPIC -Wall -Wextra -Wno-unused-parameter \
  -I"$QT/lib/QtCore.framework/Headers" -I"$SSL/include" \
  -F"$QT/lib" \
  -DTRIBE_RUNNER_PS1="\"$REPO/deploy/tribe/tribe-update-runner.ps1\"" \
  -DTRIBE_COMPONENT_JS="\"$REPO/deploy/installer/qif/componentscript.js\"" \
  -DTRIBE_SILENT_CONFIG="\"$HERE/fixtures/config_server_silent.json\"" \
  "$HERE/../Ed25519Verify.cpp" "$HERE/win_update_policy_check.cpp" \
  -framework QtCore -framework Foundation \
  -L"$SSL/lib" -lcrypto \
  -Wl,-rpath,"$QT/lib" \
  -o "$OUT"
echo ">>> build ok: $OUT"
"$OUT"
