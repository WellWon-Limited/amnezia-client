#!/bin/bash
# Tribe Android CI: refresh the Conan seed of tribe-android.yml (the Tribe recipes CI must not rebuild).
#
# Why: amnezia-libxray, awg-android and tribe-xray-geo are our own recipes, absent from the amnezia remote. A clean
# runner would rebuild them, and the libxray AAR built on Linux differs from the artifact lock in its recipe (the lock
# is taken on the build Mac), so CI restores the verified packages of this Mac instead. Their package ids are the
# same on the runner (settings come from the Android profile, not from the build host).
#
# When: any change of these recipes (a new version, a new lock) or of their requires in conanfile.py. CI then
# reports a package to "Build" and fails in the seed check, or fails the lock.
#
# Usage (from a tree whose recipes CI will build, normally a worktree of fork/ci-build after a local Android build):
#   deploy/tribe/android-ci-conan-seed.sh [--upload]
# Without --upload it only writes ~/avpn-build/android-ci-sign/seed/conan-seed-<date>.tgz and prints its sha256.
# With --upload it creates a DRAFT release "ci-conan-cache-<date>-<sha8>" in WellWon-Limited/amnezia-client (drafts
# are visible only to collaborators; never publish it) with the archive as its asset and prints the two lines to put
# into .github/workflows/tribe-android.yml (CONAN_SEED_ASSET_ID, CONAN_SEED_SHA256).
# Requires: conan 2 with the packages in the local cache (native/scripts/build-android.sh builds them), gh, python3.
set -euo pipefail

REPO='WellWon-Limited/amnezia-client'
TREE=$(cd "$(dirname "$0")/../.." && pwd)
OUT_DIR="$HOME/avpn-build/android-ci-sign/seed"
UPLOAD=0
[[ "${1:-}" == "--upload" ]] && UPLOAD=1

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
command -v conan >/dev/null || die "conan not on PATH"

# The Tribe Android requires whose recipes live in recipes/ and are not on the amnezia remote.
refs=$(python3 - "$TREE/conanfile.py" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
block = text.split('if os == "Android":', 1)[1].split("\n        # ", 1)[0] if 'if os == "Android":' in text else ""
for name in ("amnezia-libxray", "awg-android", "tribe-xray-geo"):
    m = re.search(r'self\.requires\("(%s/[^"]+)"' % re.escape(name), block)
    if not m:
        sys.exit("no Android requires for " + name)
    print(m.group(1))
PY
)

mkdir -p "$OUT_DIR"
work=$(mktemp -d "$OUT_DIR/.work.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT
lists=()
for ref in $refs; do
    name=${ref%%/*}
    version=${ref#*/}
    # The recipe revision CI will compute from this tree.
    rev=$(conan export "$TREE/recipes/$name" --version "$version" --format json 2>/dev/null \
          | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["reference"].split("#")[1])')
    [[ -n "$rev" ]] || die "cannot export $ref from $TREE"
    conan list "$ref#$rev:*" --format json > "$work/$name.json" 2>/dev/null
    pkg=$(python3 - "$work/$name.json" "$ref#$rev" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))["Local Cache"]
ref, rev = sys.argv[2].split("#")
pkgs = data.get(ref, {}).get("revisions", {}).get(rev, {}).get("packages", {})
keep = [pid for pid, p in pkgs.items()
        if p.get("info", {}).get("settings", {}).get("os", "Android") == "Android"
        and p.get("info", {}).get("settings", {}).get("arch", "armv8") == "armv8"]
print(keep[0] if len(keep) == 1 else "")
PY
)
    [[ -n "$pkg" ]] || die "$ref#$rev: expected exactly one Android armv8 (or settings-free) package in the local cache (build Android locally first)"
    conan list "$ref#$rev:$pkg#latest" --format json > "$work/$name.sel.json" 2>/dev/null
    lists+=("$work/$name.sel.json")
    printf '  %s#%s:%s\n' "$ref" "$rev" "$pkg"
    if [[ "$name" == "amnezia-libxray" ]]; then
        aar="$(conan cache path "$ref#$rev:$pkg")/aar/libxray.aar"
        got=$(shasum -a 256 "$aar" | cut -d' ' -f1)
        lock=$(cat "$aar.sha256")
        [[ "$got" == "$lock" ]] || die "libxray.aar in the cache ($got) is not its recorded lock ($lock)"
        echo "    libxray.aar sha256 $got (lock)"
    fi
done

python3 - "$work/all.json" "${lists[@]}" <<'PY'
import json, sys
merged = {"Local Cache": {}}
for path in sys.argv[2:]:
    for ref, body in json.load(open(path))["Local Cache"].items():
        merged["Local Cache"][ref] = body
json.dump(merged, open(sys.argv[1], "w"))
PY

stamp=$(date +%Y-%m-%d)
archive="$OUT_DIR/conan-seed-$stamp.tgz"
conan cache save -l "$work/all.json" --no-source --file "$archive" >/dev/null
sha=$(shasum -a 256 "$archive" | cut -d' ' -f1)
echo "archive: $archive ($(du -h "$archive" | cut -f1)) sha256 $sha"

if (( UPLOAD )); then
    name="ci-conan-cache-$stamp-${sha:0:8}"
    gh release create "$name" "$archive" --repo "$REPO" --draft --target ci-build --title "$name" \
        --notes "Conan seed of tribe-android.yml (draft, never publish). sha256 $sha. Packages: $(tr '\n' ' ' <<<"$refs")." >/dev/null
    asset_id=$(gh api "repos/$REPO/releases" --paginate \
        --jq ".[] | select(.draft and .name == \"$name\") | .assets[] | select(.name == \"$(basename "$archive")\") | .id" | head -1)
    [[ -n "$asset_id" ]] || die "uploaded, but the asset id was not found"
    echo
    echo "Put into .github/workflows/tribe-android.yml (env):"
    echo "  CONAN_SEED_ASSET_ID: '$asset_id'"
    echo "  CONAN_SEED_SHA256: $sha"
fi
