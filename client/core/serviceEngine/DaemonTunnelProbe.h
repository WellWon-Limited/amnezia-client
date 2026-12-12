// client/core/serviceEngine/DaemonTunnelProbe.h
// AVPN (release 5.1.122, step 5): the one decision "does this start ask the desktop daemon for a tunnel it still holds".
//
// Before: only the macOS daemon build asked (AvpnEngineQml::probeDaemonTunnelOnStartup, BUG-6 / CONNECT-INVARIANTS
// §19). On Windows the service (Tribe-service.exe) keeps the AmneziaWG tunnel when the GUI crashes or is killed
// (taskkill /F runs no destructor, so no disconnectFromVpn), but the next GUI never asked the daemon: the orb read
// "off" while traffic went through the tunnel, and a stop was a no-op - there was no protocol object to stop.
//
// Now: Windows asks the same daemon the same way (its local server is the named pipe \\.\pipe\avpn, the path
// LocalSocketController::initializeInternal and DaemonLocalServer::daemonPath use) behind its own server switch
// features.adopt_live_tunnel_windows (default OFF) on top of features.adopt_live_tunnel. Switch off = Skip: no
// socket, no startup observation - the Windows start of before this change. macOS keeps its mapping exactly:
// adopt_live_tunnel off or nothing to repair -> ObserveOnly (the transport-mode gate still hears "the start was
// looked at"), else Probe. Every other platform: Skip (iOS / macOS NE / Android adopt by their own native paths).
// Test: tests/build_daemon_tunnel_probe.sh; wiring: tests/check_win_daemon_adopt_wiring.sh.
#pragma once

namespace avpn {

enum class DaemonProbePlatform {
    MacDaemon,     // Q_OS_MACOS && !MACOS_NE: the root daemon behind /var/run/avpn/daemon.socket
    WindowsDaemon, // Q_OS_WIN (Windows 10 line and the AVPN_WIN7 line alike): the service's pipe \\.\pipe\avpn
    Other,         // iOS, macOS NE, Android, Linux: no startup probe
};

enum class DaemonProbeStep {
    Skip,        // do nothing: no socket, no startup observation (Windows with its switch off, other platforms)
    ObserveOnly, // no socket; tell the transport-mode gate the start was looked at (macOS kill switch, or busy)
    Probe,       // ask the daemon {"type":"status"}; every way the probe ends tells the gate
};

struct DaemonProbeInputs {
    DaemonProbePlatform platform = DaemonProbePlatform::Other;
    bool adoptLiveTunnel = true;         // features.adopt_live_tunnel (default ON) - the kill switch of every adoption
    bool adoptLiveTunnelWindows = false; // features.adopt_live_tunnel_windows (default OFF) - Windows only
    bool operationInFlight = false;      // m_op != Op::None: our own start/stop runs - nothing to repair
    bool tunnelConnected = false;        // m_lastTunnelState == Connected: already up - nothing to repair
};

inline DaemonProbeStep daemonProbeStep(const DaemonProbeInputs &in)
{
    switch (in.platform) {
    case DaemonProbePlatform::MacDaemon:
        // macOS as before this header: the kill switch and "nothing to repair" end the probe as an observation.
        if (!in.adoptLiveTunnel)
            return DaemonProbeStep::ObserveOnly;
        if (in.operationInFlight || in.tunnelConnected)
            return DaemonProbeStep::ObserveOnly;
        return DaemonProbeStep::Probe;
    case DaemonProbePlatform::WindowsDaemon:
        // Either switch off: the Windows start as it was (no probe and no observation of its own).
        if (!in.adoptLiveTunnelWindows || !in.adoptLiveTunnel)
            return DaemonProbeStep::Skip;
        if (in.operationInFlight || in.tunnelConnected)
            return DaemonProbeStep::ObserveOnly;
        return DaemonProbeStep::Probe;
    case DaemonProbePlatform::Other:
        break;
    }
    return DaemonProbeStep::Skip;
}

// The platform of this build, for the facade (the test passes every value itself).
constexpr DaemonProbePlatform daemonProbePlatformOfBuild()
{
#if defined(Q_OS_MACOS) && !defined(MACOS_NE)
    return DaemonProbePlatform::MacDaemon;
#elif defined(Q_OS_WIN)
    return DaemonProbePlatform::WindowsDaemon;
#else
    return DaemonProbePlatform::Other;
#endif
}

} // namespace avpn
