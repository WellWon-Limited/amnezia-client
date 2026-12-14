#pragma once
// AVPN (F8/F9, reliability audit 12.12.2026): server switches that the desktop service needs for ONE tunnel session.
// The service (daemon) reads no server config of its own; the app passes the current value of each switch in the
// "activate" message (LocalSocketController::activate) and the daemon keeps it with the session (InterfaceConfig).
// A key that is absent (an older app) reads false: the service then behaves exactly as before. A switch turned off
// on the server takes effect with the next session the app starts (the service cannot hear it earlier).
// [header-only, QtCore; tests: client/core/serviceEngine/tests/windows_recovery_check.cpp]
#include <QJsonObject>

namespace avpn {

// activate-message keys
inline constexpr const char *kSessionKeyNetworkWatch = "tribeNetworkWatch";
inline constexpr const char *kSessionKeyTunnelCrashRecover = "tribeTunnelCrashRecover";

// The server switch behind each key on this build's platform; nullptr = the platform has no such behaviour.
inline const char *networkWatchFlagKey()
{
#if defined(Q_OS_WIN) || defined(MZ_WINDOWS)
    return "network_watch_windows";
#else
    return nullptr;
#endif
}

inline const char *tunnelCrashRecoverFlagKey()
{
#if defined(Q_OS_WIN) || defined(MZ_WINDOWS)
    return "tunnel_crash_recover_windows";
#else
    return nullptr;
#endif
}

struct TribeSessionFlags {
    bool networkWatch = false; // windowsnetworkpolicy.h: physical default route + paired resume
    // windowsdaemon.cpp: a crash of the tunnel service is named to the app (ERROR_TUNNEL_SERVICE_CRASHED); off = the
    // generic ERROR_FATAL of the code before, so the daemon-to-app message stays as it was.
    bool tunnelCrashRecover = false;
};

inline TribeSessionFlags parseTribeSessionFlags(const QJsonObject &obj)
{
    TribeSessionFlags f;
    f.networkWatch = obj.value(QLatin1String(kSessionKeyNetworkWatch)).toBool(false);
    f.tunnelCrashRecover = obj.value(QLatin1String(kSessionKeyTunnelCrashRecover)).toBool(false);
    return f;
}

// readFlag(const char *serverKey) -> bool: the app's server switch store (TuningStore::flag(key, false)).
// A key is written only when its switch is on: a switch that is off leaves the activate message exactly as before
// (absent already reads false).
template <typename ReadFlag>
void insertTribeSessionFlags(QJsonObject &json, ReadFlag readFlag)
{
    if (const char *k = networkWatchFlagKey(); k && readFlag(k))
        json.insert(QLatin1String(kSessionKeyNetworkWatch), true);
    if (const char *k = tunnelCrashRecoverFlagKey(); k && readFlag(k))
        json.insert(QLatin1String(kSessionKeyTunnelCrashRecover), true);
}

} // namespace avpn
