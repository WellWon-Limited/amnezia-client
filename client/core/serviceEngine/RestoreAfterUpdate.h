#pragma once

#include <QSettings>
#include <QString>
#include <QVariant>
#include <QVersionNumber>

namespace avpn {

// Resolve once, before either timer. Validation may outlive the update timer. An update that will bring back the
// person's last connection owns the start even with auto-connect on: the recorded profile, not today's default.
enum class StartupOwner { AutoConnect, UpdateCheck };

inline StartupOwner startupOwner(bool autoConnect, const QString &defaultServerId, bool restoreExpected = false)
{
    if (restoreExpected)
        return StartupOwner::UpdateCheck;
    return autoConnect && !defaultServerId.isEmpty() ? StartupOwner::AutoConnect : StartupOwner::UpdateCheck;
}

// Empty or absent serverId means Tribe, including installations predating profile tracking.
inline void writeUpdateIntent(QSettings &settings, bool enabled, const QString &serverId = {})
{
    settings.setValue(QStringLiteral("AvpnIntent/serverId"), enabled ? serverId : QString());
    settings.setValue(QStringLiteral("AvpnIntent/on"), enabled);
    settings.sync();
}

// A target saved while idle does not turn a session off. Probe sweeps never own the user's choice.
inline bool offlinePickStopsSession(bool userPick, bool wantConnected, bool connected)
{
    return userPick && (wantConnected || connected);
}

// A fresh install, a repeat launch and a downgrade never imply a reconnect.
inline bool shouldRestoreAfterUpdate(const QVariant &previous, const QString &current, bool hadEngineSettings,
                                     bool switchOn, bool intentOn, bool engineIdle, bool tunnelPresent)
{
    const auto from = QVersionNumber::fromString(previous.toString());
    const auto to = QVersionNumber::fromString(current);
    // Only a missing key can mean an install predating version tracking.
    const bool upgrade = previous.isValid() ? !from.isNull() && QVersionNumber::compare(from, to) < 0
                                            : hadEngineSettings;
    return !to.isNull() && upgrade && switchOn && intentOn && engineIdle && !tunnelPresent;
}

} // namespace avpn
