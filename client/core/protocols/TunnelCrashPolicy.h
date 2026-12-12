#pragma once
// AVPN (F8, reliability audit 12.12.2026): what the app does when the Windows daemon reports that the tunnel service
// CRASHED under a live AmneziaWG session (DaemonError::ERROR_TUNNEL_SERVICE_CRASHED, tunnelserviceend.h).
//
// A crash of our own component is not the person turning the VPN off. With the server switch on, it is reported as
// a component loss - the same edge a lost daemon socket or a lost Xray service already uses (WireguardProtocol::
// daemonSocketLost -> VpnConnection::daemonLost -> AvpnEngineQml: LossClass::Component, the intent stays, reconcile
// starts a new attempt through the attempt owner). No new actor on the tunnel (CONNECT-INVARIANTS s0): the engine
// decides the next start as for any component loss.
//
// A tunnel service that keeps crashing must not become an endless restart loop: at most kMaxRecoveries component
// losses per kWindowMs; past that the crash reads as before (External: the intent is dropped and the person sees the
// VPN off) - a broken install is shown, not hidden. Switch off = exactly the behaviour before: the app passes the switch
// with the session (tribesessionflags.h "tribeTunnelCrashRecover") and without it the daemon sends the generic
// ERROR_FATAL as before, so this code is never reached.
// [header-only, QtCore; tests: client/core/serviceEngine/tests/windows_recovery_check.cpp]
#include <QList>
#include <QtGlobal>

namespace avpn {

inline constexpr const char *kTunnelCrashRecoverFlag = "tunnel_crash_recover_windows";

enum class TunnelCrashAction { AsBefore, ComponentLoss };

struct TunnelCrashBudget {
    QList<qint64> recoveriesMs; // when each component loss of the window was granted
};

inline constexpr int kTunnelCrashMaxRecoveries = 3;
inline constexpr qint64 kTunnelCrashWindowMs = 10 * 60 * 1000;

inline TunnelCrashAction decideTunnelCrash(bool flagOn, qint64 nowMs, TunnelCrashBudget &budget,
                                           int maxRecoveries = kTunnelCrashMaxRecoveries,
                                           qint64 windowMs = kTunnelCrashWindowMs)
{
    if (!flagOn)
        return TunnelCrashAction::AsBefore;
    QList<qint64> kept;
    for (qint64 t : budget.recoveriesMs)
        if (nowMs - t < windowMs && t <= nowMs)
            kept << t;
    budget.recoveriesMs = kept;
    if (budget.recoveriesMs.size() >= maxRecoveries)
        return TunnelCrashAction::AsBefore;
    budget.recoveriesMs << nowMs;
    return TunnelCrashAction::ComponentLoss;
}

} // namespace avpn
