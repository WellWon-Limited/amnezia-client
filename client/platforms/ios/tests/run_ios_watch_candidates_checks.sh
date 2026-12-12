#!/bin/bash
# AVPN (reliability audit 12.12.2026, F3 / D2): host checks of IosWatchCandidates.h (the servers the app hands to the
# tunnel extension for its in-place switch), with the real AwgConfigBuilder. QtCore only, no device.
# Usage: QT_ROOT=~/Qt/6.11.1/macos bash client/platforms/ios/tests/run_ios_watch_candidates_checks.sh
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
[ -d "$QT" ] || QT="$HOME/Qt/6.10.2/macos" # the same fallback as build_ios_controller_harness.sh
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
client="$(cd "$here/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
clang++ -std=c++17 -fPIC -include arm_acle.h -Wall -Wextra \
  -I"$client" -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/lib/QtCore.framework/Headers" -F"$QT/lib" \
  "$here/IosWatchCandidatesTests.cpp" "$client/core/serviceEngine/AwgConfigBuilder.cpp" \
  -framework QtCore -framework Foundation -Wl,-rpath,"$QT/lib" \
  -o "$work/watch-candidates-tests"
"$work/watch-candidates-tests"
