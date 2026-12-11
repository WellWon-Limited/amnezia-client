#!/bin/bash
# AVPN (11.12.2026): standalone build+run of platforms/macos/AvpnLaunchRefs.mm (Foundation + CoreServices, no Qt),
# with and without ARC (the app builds macOS ObjC++ without ARC). Uses a scratch preferences domain, not the Dock.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
for arc in "" "-fobjc-arc"; do
  OUT="/tmp/avpn_launch_refs_check${arc:+_arc}"
  clang++ -std=c++17 $arc -I"$CLIENT" "$HERE/launch_refs_check.mm" "$CLIENT/platforms/macos/AvpnLaunchRefs.mm" \
    -framework Foundation -framework CoreServices -framework Security -o "$OUT"
  echo ">>> build ok: $OUT"
  # A notarized release and a Developer-ID-signed but not notarized dev build, when this Mac has them.
  REL="/Applications/Tribe VPN.app"; DEV="${AVPN_DEV_APP:-$HOME/amnezia-worktrees/mac-release-149/deploy/build-macos-desktop/client/TribeVPN.app}"
  env AVPN_LAUNCHGUARD_CPP="$HERE/../LaunchGuard.cpp" ${REL:+AVPN_RELEASE_APP="$REL"} $( [ -d "$DEV" ] && echo AVPN_DEV_APP="$DEV" ) "$OUT"
done
