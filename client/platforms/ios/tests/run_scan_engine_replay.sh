#!/bin/bash
# AVPN (Scanner, lane L4): ScanEngineReplayTests.swift - the extension's relay (TribeScanHost.swift) linked with the
# REAL probe engine: awg-apple 3.1.4-tribe.12's libwg-go.a for macOS from the local conan cache (the newest recipe
# revision with a macOS binary whose wireguard.h exports LibXrayTribeScanMessage). No packet leaves this Mac (see
# the test). AWG_APPLE_MAC_PACKAGE_DIR=<package folder> overrides the lookup; no package = SKIPPED (exit 0).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IOS_DIR="$(cd "$HERE/.." && pwd)"
REPO_ROOT="$(cd "$IOS_DIR/../../.." && pwd)"
PATH="$HOME/Library/Python/3.13/bin:$PATH"
PKG="${AWG_APPLE_MAC_PACKAGE_DIR:-}"
if [[ -z "$PKG" ]] && command -v conan >/dev/null 2>&1; then
    ref="awg-apple/3.1.4-tribe.12"
    while read -r id; do
        [[ -n "$id" ]] || continue
        dir="$(conan cache path "$ref#$id" 2>/dev/null | tail -1)"
        if [[ -f "$dir/include/wireguard.h" ]] && grep -q LibXrayTribeScanMessage "$dir/include/wireguard.h"; then
            PKG="$dir"
            break
        fi
    done < <(conan list "$ref#*:*" --format=json 2>/dev/null | python3 -I -c "
import json, sys
d = json.load(sys.stdin).get('Local Cache', {})
for rr in d.values():
    for rid, rev in sorted(rr.get('revisions', {}).items(), key=lambda kv: -float(kv[1].get('timestamp', 0))):
        for pid, p in rev.get('packages', {}).items():
            if p['info'].get('settings', {}).get('os') == 'Macos':
                print(rid + ':' + pid)
")
fi
if [[ -z "$PKG" || ! -f "$PKG/lib/libwg-go.a" ]]; then
    echo "scan engine replay: SKIPPED (no macOS awg-apple package with the scan exports in the conan cache)"
    exit 0
fi
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR:?}"' EXIT
echo "real engine: $PKG/lib/libwg-go.a"
xcrun --sdk macosx swiftc -Onone -parse-as-library \
    -import-objc-header "$PKG/include/wireguard.h" \
    -o "$WORK_DIR/scan_engine_replay" \
    "$IOS_DIR/TribeScanHost.swift" \
    "$IOS_DIR/XraySocketCallbackLifecycle.swift" \
    "$HERE/ScanEngineReplayTests.swift" \
    "$PKG/lib/libwg-go.a" \
    -Xlinker -framework -Xlinker CoreFoundation -Xlinker -framework -Xlinker Security -Xlinker -lresolv
"$WORK_DIR/scan_engine_replay" "$REPO_ROOT/client/core/serviceEngine/tests/vectors"
