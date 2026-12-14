package org.amnezia.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.amnezia.vpn.util.Log
import org.amnezia.vpn.util.Prefs
import org.amnezia.vpn.util.shouldRestoreAfterUpdate

private const val TAG = "TribeRestoreReceiver"
internal const val PREFS_USER_INTENT_ON = "tribe_user_intent_on"
internal const val PREFS_RESTORE_AFTER_UPDATE = "tribe_restore_after_update"
internal const val ACTION_RESTORE_AFTER_UPDATE = "org.amnezia.vpn.action.restore_after_update"

class TribeRestoreReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val app = context.applicationContext
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // Only the concrete protocol services are declared in the manifest.
                val saved = VpnStateStore.getVpnState()
                val proto = saved.vpnProto
                val state = saved.protocolState.name
                val prefs = Prefs.prefs
                val switchOn = prefs.getBoolean(PREFS_RESTORE_AFTER_UPDATE, false)
                val intentOn = prefs.getBoolean(PREFS_USER_INTENT_ON, false)
                val permission = VpnService.prepare(app) == null
                val running = VpnProto.entries.map { it.processName }.distinct().any {
                    AmneziaVpnService.isRunning(app, it)
                }
                val restore = shouldRestoreAfterUpdate(switchOn, intentOn, permission, running, state)
                Log.i(TAG, "switch=$switchOn intent=$intentOn permission=$permission running=$running " +
                    "protocol=$proto state=$state restore=$restore")
                if (restore && proto != null) {
                    ContextCompat.startForegroundService(
                        app, Intent(app, proto.serviceClass).setAction(ACTION_RESTORE_AFTER_UPDATE)
                    )
                }
            } catch (e: Exception) {
                Log.w(TAG, "Restore failed: ${e.javaClass.simpleName}")
            } finally {
                pending.finish()
            }
        }
    }
}
