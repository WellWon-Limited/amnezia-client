#!/bin/bash
# AVPN (release 5.1.122, step 5): build + run tests/daemon_tunnel_probe_check.cpp - the startup daemon probe asks the
# Windows service only behind features.adopt_live_tunnel_windows (default OFF), macOS exactly as before
# (DaemonTunnelProbe.h, pure; no Qt needed).
#   --mutate : each rule broken in a copy of the header must fail the check.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SE="$(cd "$HERE/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/tribe-daemon-probe.XXXXXX")"
trap 'rm -rf -- "${WORK:?}"' EXIT
build() { clang++ -std=c++17 -Wall -Wextra -Werror -I"$1" -I"$SE" "$HERE/daemon_tunnel_probe_check.cpp" -o "$2"; }
if [ "${1:-}" = "--mutate" ]; then
  caught=0; missed=0; total=0
  while IFS='@' read -r name from to; do
    total=$((total + 1)); dir="$WORK/m-$name"; mkdir -p "$dir"
    FROM="$from" TO="$to" python3 -I -c 'import os,sys; s=open(sys.argv[1]).read(); f=os.environ["FROM"].replace("\\n","\n"); t=os.environ["TO"].replace("\\n","\n"); assert s.count(f)==1; open(sys.argv[2],"w").write(s.replace(f, t))' \
      "$SE/DaemonTunnelProbe.h" "$dir/DaemonTunnelProbe.h" || { echo "$name NOT APPLIED"; missed=$((missed + 1)); continue; }
    build "$dir" "$dir/check"
    if "$dir/check" >"$dir/run.log" 2>&1; then echo "$name MISSED"; missed=$((missed + 1)); else echo "$name caught: $(grep -m1 FAIL "$dir/run.log")"; caught=$((caught + 1)); fi
  done <<'LIST'
win-default-on@    bool adoptLiveTunnelWindows = false;@    bool adoptLiveTunnelWindows = true;
win-switch-ignored@        if (!in.adoptLiveTunnelWindows || !in.adoptLiveTunnel)@        if (!in.adoptLiveTunnel)
win-killswitch-ignored@        if (!in.adoptLiveTunnelWindows || !in.adoptLiveTunnel)@        if (!in.adoptLiveTunnelWindows)
win-busy-probes@            return DaemonProbeStep::ObserveOnly;\n        return DaemonProbeStep::Probe;\n    case DaemonProbePlatform::Other:@            return DaemonProbeStep::Probe;\n        return DaemonProbeStep::Probe;\n    case DaemonProbePlatform::Other:
mac-reads-win-switch@        if (!in.adoptLiveTunnel)\n            return DaemonProbeStep::ObserveOnly;@        if (!in.adoptLiveTunnel || !in.adoptLiveTunnelWindows)\n            return DaemonProbeStep::ObserveOnly;
other-probes@    return DaemonProbeStep::Skip;\n}@    return DaemonProbeStep::Probe;\n}
LIST
  echo ">>> mutations: $total, caught $caught, missed $missed"
  [ "$missed" -eq 0 ]; exit $?
fi
build "$SE" "$WORK/daemon_tunnel_probe_check"
"$WORK/daemon_tunnel_probe_check"
