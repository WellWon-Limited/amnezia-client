#!/bin/bash
# AVPN (release 5.1.122, step 5): the Windows GUI adopts the AmneziaWG tunnel the service still holds after a crash or a
# kill (taskkill /F) - the macOS daemon probe (BUG-6, CONNECT-INVARIANTS §19) on the service's pipe, behind the server
# switch features.adopt_live_tunnel_windows (default OFF). The decision is tested by build_daemon_tunnel_probe.sh
# (DaemonTunnelProbe.h; macOS mapped exactly as before). Each line below fails if a call site is reverted or leaks:
#   W1  the probe decides by daemonProbeStep; the Windows switch is read only on Windows, default false; Skip returns
#       before any socket exists;
#   W2  the Windows socket path is the pipe the daemon listens on and LocalSocketController connects to;
#   W3  the constructor schedules the probe on Windows inside the non-macOS branch; the macOS schedule and its backstop
#       are as before;
#   W4  every call site of the adoption without a protocol (declaration, definition, start, stop, adoption, card, mode)
#       is compiled for the macOS daemon build and Windows only - never iOS, macOS NE or Android;
#   W5  the daemon's status names its peer's endpoint on Windows too;
#   W6  the macOS lines of the probe and the direct deactivate are still there.
# Run by the check sweep (every check_*.sh of this directory).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
FACADE="$ROOT/client/core/serviceEngine/AvpnEngineQml.cpp"
HDR="$ROOT/client/core/serviceEngine/AvpnEngineQml.h"
DAEMON="$ROOT/client/daemon/daemon.cpp"
LSC="$ROOT/client/mozilla/localsocketcontroller.cpp"
DLS="$ROOT/client/daemon/daemonlocalserver.cpp"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
body() { code "$1" | awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}$/ { exit }'; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
at() { printf '%s\n' "$1" | grep -nF -- "$2" | head -1 | cut -d: -f1 | sed 's/^$/0/'; }
count() { code "$FACADE" | grep -cF -- "$1" || true; }
# The preprocessor conditions around the first line of FILE containing NEEDLE (innermost last, " | "-joined).
guards() {
  code "$1" | awk -v needle="$2" '
    /^#[[:space:]]*if/   { st[++n] = $0; next }
    /^#[[:space:]]*elif/ { st[n] = $0; next }
    /^#[[:space:]]*else/ { st[n] = "#else of " st[n]; next }
    /^#[[:space:]]*endif/ { n--; next }
    index($0, needle) { s = ""; for (i = 1; i <= n; i++) s = s (i > 1 ? " | " : "") st[i]; print s; exit }'
}
WG='#if (defined(Q_OS_MACOS) && !defined(MACOS_NE)) || defined(Q_OS_WIN)'
WE='#elif (defined(Q_OS_MACOS) && !defined(MACOS_NE)) || defined(Q_OS_WIN)'
desk_only() { # $1 = guard chain: the innermost Mac-or-Windows condition, nothing for iOS / NE / Android
  printf '%s\n' "$1" | grep -qF -- "$WG" || printf '%s\n' "$1" | grep -qF -- "$WE"
}

# ---- W1 ------------------------------------------------------------------------------------------------------
probe="$(body "$FACADE" 'void AvpnEngineQml::probeDaemonTunnelOnStartup()')"
[ -n "$probe" ] || bad "W1: probeDaemonTunnelOnStartup() not found"
has "$probe" 'switch (avpn::daemonProbeStep(probeIn)) {' || bad "W1: the probe does not decide by daemonProbeStep"
has "$probe" 'probeIn.platform = avpn::daemonProbePlatformOfBuild();' || bad "W1: the probe does not pass this build's platform"
has "$probe" 'probeIn.adoptLiveTunnel = avpn::TuningStore::flag(QStringLiteral("adopt_live_tunnel"));' \
  || bad "W1: the general kill switch adopt_live_tunnel is not read"
[ "$(count '"adopt_live_tunnel_windows"')" = "1" ] || bad "W1: adopt_live_tunnel_windows must be read exactly once (in the probe)"
has "$probe" 'probeIn.adoptLiveTunnelWindows = avpn::TuningStore::flag(QStringLiteral("adopt_live_tunnel_windows"), false);' \
  || bad "W1: the Windows switch is not read with default false"
g="$(guards "$FACADE" 'probeIn.adoptLiveTunnelWindows = ')"
[ "${g##* | }" = '#if defined(Q_OS_WIN)' ] || bad "W1: the Windows switch is read outside #if defined(Q_OS_WIN) (got: $g)"
skip=$(at "$probe" 'case avpn::DaemonProbeStep::Skip:')
sock=$(at "$probe" 'auto *sock = new QLocalSocket(this);')
skipret=$(printf '%s\n' "$probe" | sed -n "$((skip + 1))p")
[ "${skip:-0}" -gt 0 ] && [ "${sock:-0}" -gt "${skip:-0}" ] && printf '%s\n' "$skipret" | grep -qE '^[[:space:]]*return;' \
  || bad "W1: Skip must return before the socket is created, without the startup observation"
grep -qF '#include "DaemonTunnelProbe.h"' "$HDR" || bad "W1: the facade does not include DaemonTunnelProbe.h"

# ---- W2 ------------------------------------------------------------------------------------------------------
pathfn="$(body "$FACADE" 'static QString avpnDaemonSocketPath()')"
winpath="$(printf '%s\n' "$pathfn" | awk '/^#if defined\(Q_OS_WIN\)/ { on = 1; next } on && /^#(else|endif)/ { exit } on { print }')"
has "$winpath" 'return QStringLiteral("\\\\.\\pipe\\avpn");' || bad "W2: the Windows socket path is not the pipe \\\\.\\pipe\\avpn"
grep -qF 'QString path = "\\\\.\\pipe\\avpn";' "$LSC" || bad "W2: LocalSocketController no longer connects to \\\\.\\pipe\\avpn - update the probe with it"
grep -qF 'return "\\\\.\\pipe\\avpn";' "$DLS" || bad "W2: the daemon no longer listens on \\\\.\\pipe\\avpn - update the probe with it"
macpath="$(printf '%s\n' "$pathfn" | awk '/^#else/ { on = 1; next } on && /^#endif/ { exit } on { print }')"
has "$macpath" 'const QString primary = QStringLiteral("/var/run/avpn/daemon.socket");' \
  && has "$macpath" 'return QFile::exists(primary) ? primary : QStringLiteral("/tmp/avpn.socket");' \
  || bad "W2: the macOS socket path changed"

# ---- W3 ------------------------------------------------------------------------------------------------------
ctor="$(body "$FACADE" 'AvpnEngineQml::AvpnEngineQml(')"
macsched="$(printf '%s\n' "$ctor" | awk '/^#if defined\(Q_OS_MACOS\) && !defined\(MACOS_NE\)/ { buf = "" ; on = 1 } on { buf = buf $0 "\n" } on && /^#else/ { if (index(buf, "probeDaemonTunnelOnStartup")) { printf "%s", buf; exit } on = 0 }')"
has "$macsched" 'QTimer::singleShot(1500, this, &AvpnEngineQml::probeDaemonTunnelOnStartup);' \
  && has "$macsched" 'QTimer::singleShot(1500 + 3000 + 500, this, [this] {' \
  && has "$macsched" 'noteStartupTunnelObserved(); // 5.1.109 (S4.1): at the latest here; the probe tells it earlier' \
  || bad "W3: the macOS probe schedule or its backstop changed"
[ "$(count 'QTimer::singleShot(1500, this, &AvpnEngineQml::probeDaemonTunnelOnStartup);')" = "2" ] \
  || bad "W3: the probe must be scheduled twice (macOS, Windows) and nowhere else"
wsched="$(code "$FACADE" | awk '/^#if defined\(Q_OS_WIN\)/ { on = 1; buf = ""; next } on && /^#endif/ { if (index(buf, "probeDaemonTunnelOnStartup")) { printf "%s", buf; exit } on = 0 } on { buf = buf $0 "\n" }')"
has "$wsched" 'QTimer::singleShot(1500, this, &AvpnEngineQml::probeDaemonTunnelOnStartup);' \
  || bad "W3: the Windows schedule is not under #if defined(Q_OS_WIN)"
TMPF="$(mktemp "${TMPDIR:-/tmp}/check_win_adopt.XXXXXX")"
trap 'rm -f -- "${TMPF:?}"' EXIT
printf '%s\n' "$ctor" > "$TMPF"
g="$(guards "$TMPF" 'm_daemonProbed = true;')"
case "$g" in *'#if defined(Q_OS_MACOS) && !defined(MACOS_NE)'*) : ;; *) bad "W3: the backstop moved out of the macOS branch ($g)";; esac

# ---- W4 ------------------------------------------------------------------------------------------------------
for needle in 'void probeDaemonTunnelOnStartup();' 'void daemonDirectDeactivate();' 'bool m_adoptedNoProto = false;' \
              'avpn::DaemonAdoptHint m_daemonAdoptHint;'; do
  desk_only "$(guards "$HDR" "$needle")" || bad "W4: $needle is declared outside the macOS-or-Windows guard"
done
for needle in 'static QString avpnDaemonSocketPath()' 'void AvpnEngineQml::probeDaemonTunnelOnStartup()' \
              'void AvpnEngineQml::daemonDirectDeactivate()' \
              'm_tunnel.runAfterUpstreamRelease([this]() { daemonDirectDeactivate(); });' \
              'adopted = m_engine.adoptTunnelConnected(QString(), m_daemonAdoptHint.proto, m_daemonAdoptHint.endpoint);' \
              'hintProto = hint.proto.isEmpty() ? QStringLiteral("awg") : hint.proto;' \
              'liveProto = avpn::liveSessionTransport(liveProto, m_adoptedNoProto);'; do
  desk_only "$(guards "$FACADE" "$needle")" || bad "W4: '$needle' is compiled outside the macOS-or-Windows guard"
done
start="$(body "$FACADE" 'void AvpnEngineQml::guardedStart()')"
printf '%s\n' "$start" > "$TMPF"
desk_only "$(guards "$TMPF" 'm_adoptedNoProto = false;')" || bad "W4: guardedStart() does not end the protocol-less adoption on Windows"
if code "$FACADE" | grep -nE '^#.*Q_OS_WIN' | grep -E 'Q_OS_IOS|MACOS_NE\)\)? \|\||Q_OS_ANDROID' | grep -F 'adopt' > /dev/null; then
  bad "W4: an adoption guard joins Windows with a mobile platform"
fi

# ---- W5 ------------------------------------------------------------------------------------------------------
st="$(body "$DAEMON" 'QJsonObject Daemon::getStatus() {')"
blk="$(printf '%s\n' "$st" | awk '/^#if defined\(Q_OS_MACOS\) \|\| defined\(Q_OS_WIN\)/ { on = 1; next } on && /^#endif/ { exit } on { print }')"
has "$blk" 'liveTunnelPeer(nullptr, &endpoint)' && has "$blk" 'json.insert("endpoint", endpoint);' \
  || bad "W5: the daemon's status does not name its peer's endpoint on macOS and Windows"

# ---- W6 ------------------------------------------------------------------------------------------------------
has "$probe" 'qInfo() << "[adopt] daemon holds a live tunnel — adopting (GUI restart)";' || bad "W6: the adoption line of the probe changed"
has "$probe" 'm_daemonAdoptHint = avpn::daemonAdoptHintFromStatus(o);' && has "$probe" 'm_tunnel.adoptXrayIfRunning();' \
  && has "$probe" 'm_adoptedNoProto = true;' && has "$probe" 'guard->start(3000);' \
  || bad "W6: the probe's adoption path (hint, Xray, protocol-less mark, the 3 s guard) changed"
deact="$(body "$FACADE" 'void AvpnEngineQml::daemonDirectDeactivate()')"
has "$deact" 'QStringLiteral("deactivate")' && has "$deact" 'sock->connectToServer(avpnDaemonSocketPath());' \
  || bad "W6: the direct deactivate no longer sends {\"type\":\"deactivate\"} to the daemon's socket"

[ "$fail" = "0" ] && echo "check_win_daemon_adopt_wiring: ok"
exit "$fail"
