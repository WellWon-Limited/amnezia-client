#pragma once
// AVPN (31.12.2026): the one answer to "our own tunnel process died under a live session: is it a component loss?" for
// both desktop transports - amneziawg-go (WireguardProtocol) and tun2socks (XrayProtocol). A component loss keeps the
// person's intent and the block, and the engine reconnects; the other answer turns the VPN off. The Xray side did not
// ask before: a dead tun2socks was "the person turned it off" and the traffic went past the tunnel until a tap (the walk of
// 31.12.2026 on macOS 15 and 26). One budget for both: a component that keeps dying is shown, not restarted for ever.
#include "TunnelCrashPolicy.h"

#include "core/serviceEngine/TuningStore.h"

#include <QDateTime>
#include <QDebug>
#include <QString>

namespace avpn {

inline bool tunnelCrashIsComponentLoss(const char *component)
{
    static TunnelCrashBudget budget; // across sessions
#if defined(Q_OS_WIN)
    const bool on = TuningStore::flag(QString::fromLatin1(kTunnelCrashRecoverFlag), false);
#elif defined(Q_OS_MACOS)
    const bool on = true;
#else
    const bool on = false;
#endif
    const bool loss = decideTunnelCrash(on, QDateTime::currentMSecsSinceEpoch(), budget) == TunnelCrashAction::ComponentLoss;
    qInfo().noquote() << "[tunnel-crash]" << component << "died: flag=" << on << "recoveries_in_window=" << budget.recoveriesMs.size()
                      << "action=" << (loss ? "component_loss" : "as_before");
    return loss;
}

} // namespace avpn
