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
pp() { sed -E '/^[[:space:]]*#[[:space:]]*include/d' "$1" | clang++ -E -P -x c++ -DAMNEZIA_DESKTOP "${@:2}" - ; }
pp "$CLIENT/main.cpp" -DQ_OS_WIN -DAVPN_ENGINE_ENABLED > "$OUT/main_win"
pp "$CLIENT/main.cpp" -DQ_OS_WIN > "$OUT/main_win_noengine"
pp "$CLIENT/main.cpp" -DQ_OS_MACOS -DAVPN_ENGINE_ENABLED > "$OUT/main_other"
python3 - "$OUT/main_win" "$OUT/main_other" "$OUT/main_win_noengine" "$CLIENT/main.cpp" <<'PY'
import re, sys
o = open(sys.argv[2]).read()
# The scope's header is included unconditionally: every Windows variant that uses the scope sees it (review, Sol F1).
depth = 0
for line in open(sys.argv[4]):
    s = line.strip()
    if s.startswith("#if"): depth += 1
    elif s.startswith("#endif"): depth -= 1
    elif "selfhosted/sshLibraryScope.h" in s:
        assert depth == 0 and s.startswith("#include"), "sshLibraryScope.h must be included outside any #if"
for path in sys.argv[1], sys.argv[3]:
  w = open(path).read()
  scope = w.index("SshLibraryScope sshLibrary(&ssh_init, &ssh_finalize);")
  app = w.index("AmneziaApplication app(argc, argv);")
  assert scope < app, "the libssh scope must be declared before the application (destroyed after it)"
  assert "sshLibrary.init();" in w[app:]
  assert w.count("ssh_finalize") == 1 and w.count("ssh_init") == 1, "Windows: libssh only through the scope, never on aboutToQuit (review, Sol F2)"
  first_return = min(m.start() for m in re.finditer(r"\breturn\b", w[w.index("int main("):])) + w.index("int main(")
  assert scope < first_return, "every return of main() must come after the scope"
assert re.search(r"ssh_init\(\);\s*QObject::connect\(&app, &QCoreApplication::aboutToQuit, \[\]\(\) \{\s*ssh_finalize\(\);", o), "other platforms unchanged"
print("check_ssh_shutdown_wiring: ok")
PY
