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
inline constexpr const char *kSessionKeyOrphanWatch = "tribeOrphanWatch"; // F9, orphanwatchpolicy.h

// The server switch behind each key on this build's platform; nullptr = the platform has no such behaviour.
inline const char *networkWatchFlagKey()
{
#if defined(Q_OS_WIN) || defined(MZ_WINDOWS)
    return "network_watch_windows";
#else
    return nullptr;
#endif
}

// F9: the daemon watches the session while no app is attached (orphanwatchpolicy.h). macOS daemon build and Windows.
inline const char *orphanWatchFlagKey()
{
#if defined(Q_OS_WIN) || defined(MZ_WINDOWS)
    return "orphan_watch_windows";
#elif (defined(Q_OS_MACOS) || defined(MZ_MACOS)) && !defined(MACOS_NE)
    return "orphan_watch_macos";
#else
    return nullptr;
#endif
}

struct TribeSessionFlags {
    bool networkWatch = false; // windowsnetworkpolicy.h: physical default route + paired resume
    bool orphanWatch = false;  // orphanwatchpolicy.h: the session without an app
};

inline TribeSessionFlags parseTribeSessionFlags(const QJsonObject &obj)
{
    TribeSessionFlags f;
    f.networkWatch = obj.value(QLatin1String(kSessionKeyNetworkWatch)).toBool(false);
    f.orphanWatch = obj.value(QLatin1String(kSessionKeyOrphanWatch)).toBool(false);
    return f;
}

// readFlag(const char *serverKey) -> bool: the app's server switch store (TuningStore::flag(key, false)).
template <typename ReadFlag>
void insertTribeSessionFlags(QJsonObject &json, ReadFlag readFlag)
{
    if (const char *k = networkWatchFlagKey())
        json.insert(QLatin1String(kSessionKeyNetworkWatch), readFlag(k));
    if (const char *k = orphanWatchFlagKey())
        json.insert(QLatin1String(kSessionKeyOrphanWatch), readFlag(k));
}

} // namespace avpn
