#!/bin/bash
# AVPN (Windows blue screen 0x50, 01.01.2027): the wintun session of tun2socks ends only after its driver returned every
# packet (recipes/tun2socks/files). Runs the Go tests of the drain, then proves that the recipe's edits still land in the
# pinned sources and that the result builds for every desktop system. The network is needed for the pinned sources.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
export PATH="$PATH:$HOME/Library/Python/3.13/bin:/opt/homebrew/bin"
GO="${GO:-$(command -v go || ls -t "$HOME"/.conan2/p/go*/p/bin/go "$HOME"/.conan2/p/b/go*/p/bin/go 2>/dev/null | head -1)}"
[ -x "$GO" ] || { echo "SKIP: no Go toolchain here (set GO=...)" >&2; exit 0; }
W="$(mktemp -d "${TMPDIR:-/tmp}/avpn_t2s_drain.XXXXXX")"
trap 'chmod -R u+w "${W:?}"; rm -rf "${W:?}"' EXIT
export GOFLAGS=-mod=mod GOTELEMETRY=off GOTOOLCHAIN=local
mkdir -p "$W/drain" "$W/recipe"
cp "$ROOT"/recipes/tun2socks/files/wintun_drain*.go "$W/drain/"
printf 'module drain\n\ngo 1.21\n' > "$W/drain/go.mod"
(cd "$W/drain" && "$GO" vet -unsafeptr=false . && "$GO" test -count=1 -race .)
cp -R "$ROOT/recipes/tun2socks/." "$W/recipe/"
conan source "$W/recipe/conanfile.py" >"$W/source.log" 2>&1 || { tail -20 "$W/source.log"; exit 1; }
SRC="$W/recipe"
[ -f "$SRC/main.go" ] || SRC="$W/recipe/src"
WSRC="$SRC/windows"
[ "$(grep -c 'session.ring.' "$WSRC/third_party/wintun/session.go")" = 2 ] || { echo "FAIL: the session is not drained"; exit 1; }
grep -q 'case <-inputEnd:' "$WSRC/main.go" || { echo "FAIL: the end of input does not stop the program"; exit 1; }
! grep -rqE 'inputClosed|third_party' "$SRC/main.go" "$SRC/go.mod" || { echo "FAIL: macOS and Linux get edited sources"; exit 1; }
unset GOFLAGS
for t in windows/amd64 windows/386 windows/arm64 darwin/arm64 linux/amd64; do
  case $t in windows/*) cd "$WSRC" ;; *) cd "$SRC" ;; esac
  GOOS="${t%/*}" GOARCH="${t#*/}" CGO_ENABLED=0 "$GO" build -trimpath -o "$W/out-${t//\//-}" .
  echo "built $t"
done
[ -z "${KEEP:-}" ] || cp "$W/out-windows-amd64" "$KEEP"
echo "tun2socks_drain: all checks passed"
