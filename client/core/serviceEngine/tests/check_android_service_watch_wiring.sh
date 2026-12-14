#!/bin/bash
# AVPN AND-SW7/8: Android wiring around the JVM decisions.
set -euo pipefail
cd "$(dirname "$0")/../../../android"
svc=src/org/amnezia/vpn/AmneziaVpnService.kt
wg=wireguard/src/main/kotlin/org/amnezia/vpn/protocol/wireguard/Wireguard.kt
body() { sed -n "/private fun $1(/,/^    }$/p" "$svc"; }
body serviceReup | grep -Fq 'launchRebuild {'
body reconnect | grep -Fq 'launchRebuild {'
body launchRebuild | grep -Fq 'TribeServiceWatch.keepRebuild(cfg, protocolState.value == RECONNECTING, isActivityConnected)'
body launchRebuild | grep -Fq 'if (awg == null) throw e'
grep -Fq 'CONNECTING, RECONNECTING -> TribeServiceWatch.Phase.STARTING' "$svc"
grep -Fq 'if (stopExistingVpn && tunnelHandle != -1)' "$wg"
grep -Fq 'val config = this.config ?: throw VpnException("Re-up config is empty")' "$wg"
grep -Fq 'state.compareAndSet(org.amnezia.vpn.protocol.ProtocolState.DISCONNECTING, DISCONNECTED)' "$wg"
body registerClient | grep -Fq 'client.binder.linkToDeath(death, 0)'
body registerClient | grep -Fq 'client.binder.unlinkToDeath(death, 0)'
body registerClient | grep -Fq 'onDeadObjectException = died'
body registerClient | grep -Fq 'IBinder.DeathRecipient { died() }'
body registerClient | grep -Fq 'actionMessageHandler.post { unregisterClient(client, messenger) }'
body registerClient | grep -A1 'catch (_: RemoteException)' | grep -Fq 'unregisterClient(client)'
reg="$(body registerClient)"
[ "$(printf '%s\n' "$reg" | grep -nF 'client.binder.linkToDeath(death, 0)' | cut -d: -f1)" -lt "$(printf '%s\n' "$reg" | grep -nF 'clientMessengers.register(client, messenger)' | cut -d: -f1)" ]
grep -F 'Action.UNREGISTER_CLIENT ->' "$svc" | grep -Fq 'unregisterClient(it)'
body unregisterClient | grep -Fq 'serviceWatch.appSeen(SystemClock.elapsedRealtime())'
body unregisterClient | grep -Fq '!isActivityConnected) launchSendingStatistics()'
sed -n '/override fun onUnbind(/,/^    }$/p' "$svc" | grep -Fq 'isServiceBound = false'
