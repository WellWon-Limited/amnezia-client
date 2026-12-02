#!/bin/bash
# Static check of the Scanner's probe-only process ":tribeScan" (plan android-scan-process-plan.md v3 §4 step 4;
# wire android-scan-process-wire.md):
#  1. manifest: the process ":tribeScan" hosts exactly one component, the service TribeScanService - not exported,
#     no foregroundServiceType, no permission, no intent filter. Checked on the given manifest (the merged manifest
#     of a build), on an APK's binary manifest, or on every manifest of the source tree (main + flavours);
#  2. the scan process's code imports no AmneziaWG / WireGuard / OpenVPN class, never touches VpnProto or the
#     tunnel services, and never calls VpnService.prepare; TribeScanService is a plain Service;
#  3. Action.SCAN_IN_TUNNEL_HOST is the LAST entry of enum class Action (ordinal-coded IPC);
#  4. the app-process side of the Scanner (TribeScanServiceClient and the pure classes it uses) never touches the
#     probe engine (LibXray, go.Seq): the UI process keeps one Go runtime (BUG-21);
#  5. with an APK: lib/<abi>/libgojni.so imports getaddrinfo (the engine's own lookups use the system resolver, which
#     bindProcessToNetwork pins to the scan's network).
# Usage: check_scan_process.sh [--manifest <AndroidManifest.xml>] [--apk <apk>] [--abi <abi>]
#   exit 0 = every check passed, 1 = a check failed, 2 = usage / tools missing.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
MANIFEST=""
APK=""
ABI=arm64-v8a
while [ $# -gt 0 ]; do
    case "$1" in
        --manifest) MANIFEST=${2:?--manifest <file>}; shift 2 ;;
        --apk) APK=${2:?--apk <file>}; shift 2 ;;
        --abi) ABI=${2:?--abi <abi>}; shift 2 ;;
        *) echo "usage: check_scan_process.sh [--manifest <file>] [--apk <apk>] [--abi <abi>]" >&2; exit 2 ;;
    esac
done
command -v python3 > /dev/null || { echo "python3 not found" >&2; exit 2; }
NDK=${NDK:-$HOME/Library/Android/sdk/ndk/27.0.11718014}
READELF=${READELF:-$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-readelf}
AAPT2=${AAPT2:-$HOME/Library/Android/sdk/build-tools/36.0.0/aapt2}
fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }

# ---- 1. manifest ------------------------------------------------------------------------------------------------
check_manifest_xml() { # <file>...: XML manifests merged by intent (every :tribeScan component across them)
    python3 -I - "$@" << 'PY'
import sys, xml.etree.ElementTree as ET
A = '{http://schemas.android.com/apk/res/android}'
found = []
for path in sys.argv[1:]:
    root = ET.parse(path).getroot()
    for app in root.iter('application'):
        for el in app:
            if el.get(A + 'process') == ':tribeScan':
                found.append((path, el))
problems = []
if len(found) != 1:
    problems.append(f'{len(found)} components in :tribeScan (want exactly TribeScanService)')
for path, el in found:
    name = el.get(A + 'name', '')
    if el.tag != 'service' or name not in ('.TribeScanService', 'org.amnezia.vpn.TribeScanService'):
        problems.append(f'{el.tag} {name} in :tribeScan ({path})')
    if el.get(A + 'exported') != 'false':
        problems.append('TribeScanService must be android:exported="false"')
    for attr in ('foregroundServiceType', 'permission'):
        if el.get(A + attr) is not None:
            problems.append(f'TribeScanService must have no android:{attr}')
    if el.find('intent-filter') is not None:
        problems.append('TribeScanService must have no intent filter')
for p in problems:
    print(p)
sys.exit(1 if problems else 0)
PY
}

check_manifest_apk() { # <apk>: the binary manifest through aapt2 xmltree
    local tree
    tree=$(mktemp) || return 2
    "$AAPT2" dump xmltree --file AndroidManifest.xml "$1" > "$tree" 2> /dev/null
    python3 -I - "$tree" << 'PY'
import re, sys
# Elements with their depth and attributes (aapt2 xmltree text form).
stack, comps = [], []
for line in open(sys.argv[1], encoding='utf-8', errors='replace'):
    m = re.match(r'^(\s*)E: (\S+)', line)
    if m:
        depth = len(m.group(1))
        while stack and stack[-1]['depth'] >= depth:
            stack.pop()
        el = {'depth': depth, 'tag': m.group(2), 'attrs': {}, 'children': []}
        if stack:
            stack[-1]['children'].append(el)
        stack.append(el)
        comps.append(el)
        continue
    m = re.match(r'^\s*A: (?:http://schemas.android.com/apk/res/android:)?(\w+)\(0x[0-9a-f]+\)=(.*)$', line)
    if m and stack:
        v = m.group(2).strip()
        q = re.match(r'^"([^"]*)"', v)
        stack[-1]['attrs'][m.group(1)] = q.group(1) if q else v
found = [e for e in comps if e['attrs'].get('process') == ':tribeScan']
problems = []
if not comps:
    problems.append('no manifest read from the APK')
if len(found) != 1:
    problems.append(f'{len(found)} components in :tribeScan (want exactly TribeScanService)')
for el in found:
    tag, attrs = el['tag'], el['attrs']
    name = attrs.get('name', '')
    if tag != 'service' or not name.endswith('TribeScanService'):
        problems.append(f'{tag} {name} in :tribeScan')
    exported = attrs.get('exported', '')
    if not (exported == 'false' or exported.endswith('0x0')):
        problems.append(f'TribeScanService must not be exported ({exported})')
    for attr in ('foregroundServiceType', 'permission'):
        if attr in attrs:
            problems.append(f'TribeScanService must have no android:{attr}')
    if any(c['tag'] == 'intent-filter' for c in el['children']):
        problems.append('TribeScanService must have no intent filter')
for p in problems:
    print(p)
sys.exit(1 if problems else 0)
PY
    local rc=$?
    rm -f "${tree:?}"
    return $rc
}

if [ -n "$APK" ]; then
    [ -x "$AAPT2" ] || { echo "aapt2 not found" >&2; exit 2; }
    if out=$(check_manifest_apk "$APK"); then ok "APK manifest: :tribeScan hosts only TribeScanService"; else bad "APK manifest: $out"; fi
fi
if [ -n "$MANIFEST" ]; then
    if out=$(check_manifest_xml "$MANIFEST"); then ok "manifest $MANIFEST: :tribeScan hosts only TribeScanService"
    else bad "manifest $MANIFEST: $out"; fi
fi
if [ -z "$APK" ] && [ -z "$MANIFEST" ]; then
    # The source tree: every manifest a flavour merges (main, oss, play) taken together.
    manifests=()
    for m in "$ROOT/AndroidManifest.xml" "$ROOT"/oss/AndroidManifest.xml "$ROOT"/play/AndroidManifest.xml; do
        [ -f "$m" ] && manifests+=("$m")
    done
    if out=$(check_manifest_xml "${manifests[@]}"); then ok "source manifests (${#manifests[@]}): :tribeScan hosts only TribeScanService"
    else bad "source manifests: $out"; fi
fi

# ---- 2. scan process code ---------------------------------------------------------------------------------------
# The code that runs in :tribeScan: the service, the IPC classes it uses, the scan host and what it loads.
scan_files=(
    "$ROOT/src/org/amnezia/vpn/TribeScanService.kt"
    "$ROOT/src/org/amnezia/vpn/IpcMessage.kt"
    "$ROOT/src/org/amnezia/vpn/IpcMessenger.kt"
    "$ROOT/xray/src/main/kotlin/scan/StandaloneScanHost.kt"
    "$ROOT/xray/src/main/kotlin/scan/StandaloneScanHostCore.kt"
    "$ROOT/xray/src/main/kotlin/scan/ScanHostCore.kt"
    "$ROOT/xray/src/main/kotlin/scan/ScanJson.kt"
    "$ROOT/xray/src/main/kotlin/scan/ScanNetworkPick.kt"
    "$ROOT/xray/src/main/kotlin/scan/XrayScanHost.kt"
    "$ROOT/xray/src/main/kotlin/XrayConfig.kt"
)
code_of() { grep -v -E '^\s*//' "$1"; } # comments may name anything
scan_bad=0
for f in "${scan_files[@]}"; do
    [ -f "$f" ] || { bad "missing $f"; scan_bad=1; continue; }
    rel=${f#"$ROOT"/}
    hits=$(code_of "$f" | grep -n -E 'import +(org\.amnezia\.vpn\.protocol\.(awg|wireguard|openvpn)|org\.amnezia\.awg|com\.wireguard|de\.blinkt|net\.openvpn)|\b(VpnProto|AwgService|OpenVpnService|XrayService|AmneziaVpnService|GoBackend|Wireguard|OpenVpn|Awg)\b' || true)
    [ -z "$hits" ] || { bad "$rel references a tunnel protocol or service: $hits"; scan_bad=1; }
    hits=$(code_of "$f" | grep -n -E 'prepare\(|VpnService' || true)
    [ -z "$hits" ] || { bad "$rel references VpnService / prepare(): $hits"; scan_bad=1; }
done
[ "$scan_bad" -eq 0 ] && ok "scan process code (${#scan_files[@]} files): no AmneziaWG / WireGuard / OpenVPN class, no VpnService.prepare"
svc=$ROOT/src/org/amnezia/vpn/TribeScanService.kt
if code_of "$svc" | grep -q -E 'class TribeScanService *: *Service\(\)'; then ok "TribeScanService is a plain Service"
else bad "TribeScanService must extend android.app.Service"; fi
if code_of "$svc" | grep -q -E 'startForeground|WakeLock|AlarmManager|setExact|PARTIAL_WAKE'; then
    bad "TribeScanService holds a foreground service, wakelock or alarm"
else ok "TribeScanService: no foreground service, wakelock or alarm"; fi

# ---- 3. Action.SCAN_IN_TUNNEL_HOST last -------------------------------------------------------------------------
last=$(python3 -I - "$ROOT/src/org/amnezia/vpn/IpcMessage.kt" << 'PY'
import re, sys
src = re.sub(r'//[^\n]*', '', open(sys.argv[1]).read())
m = re.search(r'enum class Action\s*:\s*IpcMessage\s*\{([^}]*)\}', src)
entries = [e.strip() for e in m.group(1).split(',') if e.strip()] if m else []
print(entries[-1] if entries else '')
PY
)
if [ "$last" = "SCAN_IN_TUNNEL_HOST" ]; then ok "Action.SCAN_IN_TUNNEL_HOST is the last Action"
else bad "the last Action is '$last', not SCAN_IN_TUNNEL_HOST"; fi

# ---- 4. the app process side never loads the engine ---------------------------------------------------------
ui_files=(
    "$ROOT/src/org/amnezia/vpn/TribeScanServiceClient.kt"
    "$ROOT/xray/src/main/kotlin/scan/ScanServiceBinding.kt"
    "$ROOT/xray/src/main/kotlin/scan/InTunnelScanHostSwitch.kt"
    "$ROOT/utils/src/main/kotlin/net/ScanAppNetworkState.kt"
    "$ROOT/utils/src/main/kotlin/net/NetworkState.kt"
)
ui_bad=0
for f in "${ui_files[@]}"; do
    [ -f "$f" ] || { bad "missing $f"; ui_bad=1; continue; }
    hits=$(code_of "$f" | grep -n -E '\bLibXray\b|go\.Seq|\bSeq\.|StandaloneScanHost\b|XrayScanHost|LibXrayScanEngine|System\.loadLibrary' || true)
    [ -z "$hits" ] || { bad "${f#"$ROOT"/} (app process) touches the probe engine: $hits"; ui_bad=1; }
done
[ "$ui_bad" -eq 0 ] && ok "app process side: no probe engine reference"

# ---- 5. libgojni resolves through the system resolver (APK only) ------------------------------------------------
if [ -n "$APK" ]; then
    [ -x "$READELF" ] || { echo "llvm-readelf not found" >&2; exit 2; }
    WORK=$(mktemp -d)
    trap 'rm -rf "${WORK:?}"' EXIT
    if unzip -q -o "$APK" "lib/$ABI/libgojni.so" -d "$WORK" 2> /dev/null; then
        if "$READELF" --dyn-syms "$WORK/lib/$ABI/libgojni.so" 2> /dev/null | grep -q -E 'UND +getaddrinfo'; then
            ok "libgojni.so ($ABI) imports getaddrinfo"
        else bad "libgojni.so ($ABI) does not import getaddrinfo"; fi
    else bad "no lib/$ABI/libgojni.so in $APK"; fi
fi

[ "$fail" -eq 0 ] && echo "check_scan_process: all checks passed" || echo "check_scan_process: FAILED"
exit "$fail"
