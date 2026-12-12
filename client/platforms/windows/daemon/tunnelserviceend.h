#pragma once
// AVPN (F8, reliability audit 12.12.2026): how the Windows tunnel service (AmneziaWGTunnel$TribeVPN, awg-go tunnel.dll
// over Wintun) ended when the daemon's 2 s monitor saw it no longer RUNNING.
//
// Before: every end read the same - WindowsDaemon::monitorBackendFailure sent a generic backendFailure, deactivated,
// the app got Disconnected, AvpnEngineQml::classifyLoss said External and dropped the intent: a crash of the tunnel
// process turned the VPN off silently and traffic went direct (crash reports: 32 Windows in 30 d, 9 in phase connected).
// Now the daemon tells a crash apart from a stop and names it (DaemonError::ERROR_TUNNEL_SERVICE_CRASHED); the app
// decides what that means (client/core/protocols/TunnelCrashPolicy.h, server switch tunnel_crash_recover_windows).
//
//  - Crashed: the service stopped with an error - the process died (SCM writes ERROR_PROCESS_ABORTED 1067) or
//    tunnel.dll returned a service-specific error code (exitCodeToFailure lists them);
//  - Stopped: it stopped with no error - someone stopped it (sc stop, the system shutting down): an external stop, as before;
//  - Unknown: the status could not be read - as before.
// [header-only, no windows.h: the SCM values are restated so the rule is testable on any host;
//  tests: client/core/serviceEngine/tests/windows_recovery_check.cpp]
#include <cstdint>

namespace avpn {

enum class TunnelServiceEnd { Running, Crashed, Stopped, Unknown };

// winsvc.h / winerror.h
inline constexpr uint32_t kScmServiceRunning = 4;              // SERVICE_RUNNING
inline constexpr uint32_t kScmNoError = 0;                     // NO_ERROR
inline constexpr uint32_t kScmServiceSpecificError = 1066;     // ERROR_SERVICE_SPECIFIC_ERROR

inline TunnelServiceEnd classifyTunnelServiceEnd(bool statusRead, uint32_t currentState, uint32_t win32ExitCode,
                                                 uint32_t serviceSpecificExitCode)
{
    if (!statusRead)
        return TunnelServiceEnd::Unknown;
    if (currentState == kScmServiceRunning)
        return TunnelServiceEnd::Running;
    if (win32ExitCode == kScmServiceSpecificError)
        return serviceSpecificExitCode == 0 ? TunnelServiceEnd::Stopped : TunnelServiceEnd::Crashed;
    return win32ExitCode == kScmNoError ? TunnelServiceEnd::Stopped : TunnelServiceEnd::Crashed;
}

inline const char *tunnelServiceEndName(TunnelServiceEnd e)
{
    switch (e) {
    case TunnelServiceEnd::Running: return "running";
    case TunnelServiceEnd::Crashed: return "crashed";
    case TunnelServiceEnd::Stopped: return "stopped";
    case TunnelServiceEnd::Unknown: return "unknown";
    }
    return "?";
}

} // namespace avpn
