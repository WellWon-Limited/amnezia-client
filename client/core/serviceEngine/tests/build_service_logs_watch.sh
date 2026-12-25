#!/bin/bash
# AVPN (25.12.2026): the service gets its logging state each time its IPC connection becomes valid. Builds and runs
# service_logs_watch_check.cpp: the real client/core/utils/ipcClient.{h,cpp} and the registration cut out of the
# constructor of AvpnEngineQml.cpp, against a fake service (the QtRO source of ipc/ipc_interface.rep) on a private socket
# (service_logs_stub/ipc.h - never the installed service's). AVPN_FACADE_SRC=<tree>: the production text of another tree;
# one from before the fix has no registration, and the check fails for want of a send.
set -euo pipefail
QT="${QT_ROOT:-$HOME/Qt/6.11.1/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
FROM="${AVPN_FACADE_SRC:-$ROOT}/client/core"
GEN="$(mktemp -d /tmp/avpn_service_logs.XXXXXX)" # short: a unix socket path holds 104 bytes
trap 'rm -rf "${GEN:?}"' EXIT
mkdir -p "$GEN/core/utils"
cp "$FROM/utils/ipcClient.h" "$FROM/utils/ipcClient.cpp" "$GEN/core/utils/"
python3 - "$FROM/serviceEngine/AvpnEngineQml.cpp" > "$GEN/svc_logs.inc" <<'PY'
import sys
from pathlib import Path
code = Path(sys.argv[1]).read_text()
call = "IpcClient::whenInterfaceValid("
if call in code:
    assert code.count(call) == 1
    start = code.rindex("    QTimer::singleShot(0, this, [this]() {", 0, code.index(call))
    print(code[start:code.index("\n    });", start) + len("\n    });")])
PY
QTI=(-F"$QT/lib" -I"$QT/lib/QtCore.framework/Headers" -I"$QT/lib/QtNetwork.framework/Headers"
     -I"$QT/lib/QtRemoteObjects.framework/Headers" -I"$QT/include")
INC=(-I"$HERE/service_logs_stub" -I"$GEN" -I"$GEN/core/utils" -I"$ROOT/ipc" -I"$ROOT/client" -I"$ROOT/client/mozilla/shared")
for r in ipc_interface ipc_process_interface; do
  "$QT/libexec/repc" -o replica "$ROOT/ipc/$r.rep" "$GEN/rep_${r}_replica.h" > /dev/null
done
"$QT/libexec/repc" -o source "$ROOT/ipc/ipc_interface.rep" "$GEN/rep_ipc_interface_source.h" > /dev/null
MOCS=()
for h in "$GEN"/rep_*.h "$GEN/core/utils/ipcClient.h"; do
  m="$GEN/moc_$(basename "$h" .h).cpp"
  "$QT/libexec/moc" "${QTI[@]}" "${INC[@]}" "$h" -o "$m"
  MOCS+=("$m")
done
OUT="$GEN/service_logs_watch_check"
clang++ -std=c++17 -fPIC -Wall -Wno-deprecated-declarations "${INC[@]}" "${QTI[@]}" \
  "$GEN/core/utils/ipcClient.cpp" "$HERE/service_logs_watch_check.cpp" "${MOCS[@]}" \
  -framework QtCore -framework QtNetwork -framework QtRemoteObjects -Wl,-rpath,"$QT/lib" -o "$OUT"
echo ">>> build ok: service_logs_watch_check"
AVPN_TEST_SOCKET="$GEN/svc" "$OUT"
