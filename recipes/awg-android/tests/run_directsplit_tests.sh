#!/bin/bash
# AVPN (Tribe, Android userspace RU split, CONNECT-INVARIANTS §28-A): host tests of the libwg-go direct split (patch 0002
# of this recipe) - directsplit.go + directsplit_test.go under the race detector, including a real AmneziaWG device pair
# on loopback (TestRealDeviceSplitsListedFromTunneled). The package's other files need the Android NDK (android/log.h,
# jni.h), so the two pure files are taken out of the patch into a scratch module pinned like libwg-go.
# Usage: run_directsplit_tests.sh [go test flags...]
#   GO=<go binary> (default: go on PATH; Go >= 1.25), TRIBE_DIRECT_SPLIT_LIST=<list file> (optional real-list check).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PATCH="$HERE/../patches/0002-tribe-userspace-direct-split.patch"
GO="${GO:-go}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/awg-android-directsplit.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
extract() { # extract <file in libwg-go> <out>: the "+" lines of a new file in the patch
    awk -v f="b/tunnel/tools/libwg-go/$1" '
        /^diff --git / { on = ($4 == f); body = 0; next }
        on && /^@@/ { body = 1; next }
        on && body && /^\+/ { print substr($0, 2) }' "$PATCH" > "$2"
    [ -s "$2" ] || { echo "run_directsplit_tests: $1 not found in the patch" >&2; exit 2; }
}
extract directsplit.go "$WORK/directsplit.go"
extract directsplit_test.go "$WORK/directsplit_test.go"
cat > "$WORK/go.mod" <<'EOF'
module github.com/amnezia-vpn/amneziawg-android

go 1.25.0

require (
	github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20260828
	golang.org/x/crypto v0.42.0
	golang.org/x/sys v0.36.0
	gvisor.dev/gvisor v0.0.0-20231202080848-1f7806d17489
)
EOF
cd "$WORK"
GOFLAGS=-mod=mod "$GO" mod tidy
"$GO" vet .
"$GO" test -race -count=1 "$@" .
