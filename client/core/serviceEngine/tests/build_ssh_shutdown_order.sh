#!/bin/bash
# AVPN: libssh finalization after the application on Windows (restore workers joined first): runtime order check of
# SshLibraryScope plus the wiring of client/main.cpp as the Windows preprocessor sees it.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
OUT="$(mktemp -d /tmp/tribe-ssh-order.XXXXXX)"
trap 'rm -rf "$OUT"' EXIT
clang++ -std=c++17 -pthread "$HERE/ssh_shutdown_order_check.cpp" -o "$OUT/check"
"$OUT/check"
win() { sed -E '/^[[:space:]]*#[[:space:]]*include/d' "$1" | clang++ -E -P -x c++ -DQ_OS_WIN -DAMNEZIA_DESKTOP - ; }
other() { sed -E '/^[[:space:]]*#[[:space:]]*include/d' "$1" | clang++ -E -P -x c++ -DQ_OS_MACOS -DAMNEZIA_DESKTOP - ; }
win "$CLIENT/main.cpp" > "$OUT/main_win"
other "$CLIENT/main.cpp" > "$OUT/main_other"
python3 - "$OUT/main_win" "$OUT/main_other" <<'PY'
import re, sys
w = open(sys.argv[1]).read()
o = open(sys.argv[2]).read()
scope = w.index("SshLibraryScope sshLibrary(&ssh_init, &ssh_finalize);")
app = w.index("AmneziaApplication app(argc, argv);")
assert scope < app, "the libssh scope must be declared before the application (destroyed after it)"
assert "sshLibrary.init();" in w[app:]
assert "ssh_finalize()" not in w and "ssh_init()" not in w, "Windows must not finalize on aboutToQuit"
first_return = min(m.start() for m in re.finditer(r"\breturn\b", w[w.index("int main("):])) + w.index("int main(")
assert scope < first_return, "every return of main() must come after the scope"
assert re.search(r"ssh_init\(\);\s*QObject::connect\(&app, &QCoreApplication::aboutToQuit, \[\]\(\) \{\s*ssh_finalize\(\);", o), "other platforms unchanged"
print("check_ssh_shutdown_wiring: ok")
PY
