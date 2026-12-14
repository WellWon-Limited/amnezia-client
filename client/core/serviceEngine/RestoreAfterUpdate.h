#pragma once

#include <QString>
#include <QVersionNumber>

namespace avpn {

// A fresh install, a repeat launch and a downgrade never imply a reconnect.
inline bool shouldRestoreAfterUpdate(const QString &previous, const QString &current,
                                     bool switchOn, bool intentOn, bool engineIdle, bool tunnelPresent)
{
    const auto from = QVersionNumber::fromString(previous);
    const auto to = QVersionNumber::fromString(current);
    return !from.isNull() && QVersionNumber::compare(from, to) < 0
        && switchOn && intentOn && engineIdle && !tunnelPresent;
}

} // namespace avpn
