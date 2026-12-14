#pragma once

#include <QString>
#include <QVariant>
#include <QVersionNumber>

namespace avpn {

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
