package org.amnezia.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile
import org.amnezia.vpn.util.ApkFacts
import org.amnezia.vpn.util.Log

// AVPN (owner decision 2026-11-16): in-app update of the site APK (oss flavor only; Play updates
// itself). C++ (platforms/android/avpn_selfupdate_android.cpp) downloads the APK from /dl/, asks
// inspect() and decides with avpn::ApkUpdate (core/serviceEngine/ApkUpdatePolicy.h), then calls
// install(). Android 12+ may install without its own question (UPDATE_PACKAGES_WITHOUT_USER_ACTION,
// oss manifest); here the person has just tapped «Обновить». The update without a tap is
// TribeAutoUpdate.kt. After the update Android kills the process; TribeUpdateReceiver posts
// "updated, tap to open" (an app cannot relaunch itself from the background on Android 10+).

private const val TAG = "TribeSelfUpdate"
private const val UPDATE_ACTION_STATUS = "org.amnezia.vpn.TRIBE_SELF_UPDATE_STATUS"
private const val EXTRA_VERSION = "version"
private const val UPDATE_PENDING_MARKER = "self_update_pending"
internal const val UPDATE_CHANNEL_ID = "tribe_update"
private const val UPDATE_NOTIFICATION_ID = 0x7e1b

object TribeSelfUpdate {
    @Volatile private var statusReceiver: BroadcastReceiver? = null

    @JvmStatic
    fun isSupported(): Boolean = !BuildConfig.IS_PLAY_BUILD

    @JvmStatic
    fun canInstall(context: Context): Boolean = context.packageManager.canRequestPackageInstalls()

    // "Install unknown apps" for Tribe VPN: Android's own screen, the person flips one switch.
    @JvmStatic
    fun openInstallPermission(context: Context) {
        runCatching {
            val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
        }.onFailure { Log.w(TAG, "Cannot open install permission screen: $it") }
    }

    @JvmStatic
    fun installedVersionCode(context: Context): Long =
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).longVersionCode }
            .getOrDefault(Long.MAX_VALUE)

    internal fun workDir(context: Context) = File(context.cacheDir, "tribe-update")

    // The tunnel lives as long as a VPN service process of ours is in the foreground (TribeRestoreReceiver's test).
    internal fun vpnRuns(context: Context): Boolean =
        VpnProto.entries.map { it.processName }.distinct().any { AmneziaVpnService.isRunning(context, it) }

    // The processors of this phone, best first: "arm64-v8a,armeabi-v7a". ApkUpdatePolicy.h apkUrlForAbis picks the file.
    @JvmStatic
    fun supportedAbis(): String = Build.SUPPORTED_ABIS.joinToString(",")

    // null: not an APK Android can read.
    internal fun apkFacts(context: Context, path: String): ApkFacts? = runCatching {
        val pm = context.packageManager
        val apk = pm.getPackageArchiveInfo(path, PackageManager.GET_SIGNING_CERTIFICATES) ?: return null
        val own = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val abis = ZipFile(path).use { zip ->
            zip.entries().asSequence().map { it.name }.filter { it.startsWith("lib/") }
                .map { it.split('/')[1] }.toSet()
        }
        ApkFacts(
            packageName = apk.packageName,
            versionCode = apk.longVersionCode,
            versionName = apk.versionName ?: "",
            signerMatches = certDigests(apk.signingInfo).intersect(certDigests(own.signingInfo)).isNotEmpty(),
            abiMatches = Build.SUPPORTED_ABIS.any { it in abis }
        )
    }.getOrElse {
        Log.e(TAG, "inspect failed: $it")
        null
    }

    // "ok|<package>|<versionCode>|<versionName>|<1 if signed by our certificate else 0>|<1 if it has this phone's
    // processor else 0>" or "err|<why>".
    @JvmStatic
    fun inspect(context: Context, path: String): String {
        val f = apkFacts(context, path) ?: return "err|parse"
        fun bit(b: Boolean) = if (b) 1 else 0
        return "ok|${f.packageName}|${f.versionCode}|${f.versionName.replace("|", "")}|" +
            "${bit(f.signerMatches)}|${bit(f.abiMatches)}"
    }

    // Hands the APK to a PackageInstaller session off the UI thread and commits it. Statuses come
    // back through nativeOnInstallStatus (PackageInstaller.STATUS_*; -1 = waiting for the person).
    @JvmStatic
    fun install(context: Context, path: String, versionName: String): Boolean {
        val app = context.applicationContext
        val file = File(path)
        if (!file.isFile) return false
        registerStatusReceiver(app)
        Thread({
            try {
                commitSession(app, file, versionName, ask = false) { _, commit ->
                    commit(Intent(UPDATE_ACTION_STATUS).setPackage(app.packageName).putExtra(EXTRA_VERSION, versionName))
                }
            } catch (e: Exception) {
                Log.e(TAG, "install session failed: $e")
                forgetPending(app)
                report(PackageInstaller.STATUS_FAILURE, e.javaClass.simpleName)
            }
        }, "tribe-self-update").start()
        return true
    }

    // Copies the APK into a session, then handOver calls commit with the intent for the answers; blocking. Whatever fails
    // on the way, handOver's own refusal included, the session is abandoned: its copy would stay on the phone.
    // ask: Android's dialog in any case. Android 12+ installs without the dialog when all of this holds
    // (SessionParams.setRequireUserAction): NOT_REQUIRED here, the permission
    // UPDATE_PACKAGES_WITHOUT_USER_ACTION, «install unknown apps» granted, the app updates itself, and the APK's target
    // SDK is recent (29 on Android 12 ... 35 on Android 17). Otherwise the answer is STATUS_PENDING_USER_ACTION.
    internal fun commitSession(
        app: Context, file: File, versionName: String, ask: Boolean,
        handOver: (sessionId: Int, commit: (Intent) -> Unit) -> Unit
    ) {
        val installer = app.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(app.packageName)
            setInstallReason(PackageManager.INSTALL_REASON_USER)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
                setRequireUserAction(
                    if (ask) PackageInstaller.SessionParams.USER_ACTION_REQUIRED
                    else PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED
                )
        }
        val sessionId = installer.createSession(params)
        try {
            installer.openSession(sessionId).use { session ->
                file.inputStream().use { input ->
                    session.openWrite("base.apk", 0, file.length()).use { out ->
                        input.copyTo(out)
                        session.fsync(out)
                    }
                }
                handOver(sessionId) { statusIntent ->
                    val pending = PendingIntent.getBroadcast(
                        app, sessionId, statusIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
                    )
                    File(app.filesDir, UPDATE_PENDING_MARKER).writeText(versionName)
                    session.commit(pending.intentSender)
                }
            }
        } catch (e: Exception) {
            runCatching { installer.abandonSession(sessionId) }
            throw e
        }
        Log.i(TAG, "session $sessionId committed for $versionName")
    }

    // No update of ours is under way any more: no "updated" notification for a later reinstall.
    internal fun forgetPending(context: Context) {
        File(context.filesDir, UPDATE_PENDING_MARKER).delete()
    }

    private fun registerStatusReceiver(app: Context) {
        if (statusReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: ""
                Log.i(TAG, "installer status $status $message")
                if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                    @Suppress("DEPRECATION")
                    val confirm: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
                        intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                    else intent.getParcelableExtra(Intent.EXTRA_INTENT)
                    if (confirm == null) {
                        report(PackageInstaller.STATUS_FAILURE, "no confirmation intent")
                        return
                    }
                    runCatching { ctx.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                        .onFailure { report(PackageInstaller.STATUS_FAILURE, "confirmation: $it"); return }
                    // whatever the answer, this version is not installed behind it
                    TribeAutoUpdate.personAsked(app, intent.getStringExtra(EXTRA_VERSION) ?: "")
                    report(status, message)
                    return
                }
                if (status != PackageInstaller.STATUS_SUCCESS) forgetPending(ctx)
                report(status, message)
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
            app.registerReceiver(receiver, IntentFilter(UPDATE_ACTION_STATUS), Context.RECEIVER_NOT_EXPORTED)
        else
            app.registerReceiver(receiver, IntentFilter(UPDATE_ACTION_STATUS))
        statusReceiver = receiver
    }

    private fun report(status: Int, message: String) {
        runCatching { nativeOnInstallStatus(status, message) }
            .onFailure { Log.w(TAG, "native status callback unavailable: $it") }
    }

    // All certificates the APK/app presents (current signers + rotation history), as SHA-256 hex.
    private fun certDigests(info: android.content.pm.SigningInfo?): Set<String> {
        if (info == null) return emptySet()
        val sigs = mutableListOf<Signature>()
        info.apkContentsSigners?.let { sigs += it }
        if (!info.hasMultipleSigners()) info.signingCertificateHistory?.let { sigs += it }
        val md = MessageDigest.getInstance("SHA-256")
        return sigs.map { sig -> md.digest(sig.toByteArray()).joinToString("") { "%02x".format(it) } }.toSet()
    }

    // Called by TribeUpdateReceiver after Android replaced the package. Only for updates this app
    // started itself (marker), never for adb / store / site reinstalls.
    internal fun onPackageReplaced(context: Context) {
        val marker = File(context.filesDir, UPDATE_PENDING_MARKER)
        val ours = marker.isFile
        TribeAutoUpdate.cancel(context) // the order is carried out (or overtaken by a reinstall)
        marker.delete()
        workDir(context).deleteRecursively()
        if (!ours) return
        val nm = NotificationManagerCompat.from(context)
        if (!nm.areNotificationsEnabled()) return
        ensureChannel(context)
        val launch = context.packageManager.getLaunchIntentForPackage(context.packageName) ?: return
        val tap = PendingIntent.getActivity(context, 0, launch, PendingIntent.FLAG_IMMUTABLE)
        val version = runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        }.getOrNull() ?: ""
        val notification = NotificationCompat.Builder(context, UPDATE_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tribe_status)
            .setContentTitle(context.getString(R.string.tribeUpdateDoneTitle))
            .setContentText(context.getString(R.string.tribeUpdateDoneText, version.split('.').take(3).joinToString(".")))
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build()
        runCatching { nm.notify(UPDATE_NOTIFICATION_ID, notification) }
            .onFailure { Log.w(TAG, "update notification failed: $it") }
    }

    internal fun ensureChannel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(UPDATE_CHANNEL_ID) != null) return
        manager.createNotificationChannel(
            NotificationChannel(
                UPDATE_CHANNEL_ID, context.getString(R.string.tribeUpdateChannel), NotificationManager.IMPORTANCE_DEFAULT
            )
        )
    }

    @JvmStatic private external fun nativeOnInstallStatus(status: Int, message: String)
}

// Declared only in the oss manifest (client/android/oss/AndroidManifest.xml).
class TribeUpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) TribeSelfUpdate.onPackageReplaced(context)
        else TribeAutoUpdate.onStatus(context.applicationContext, intent)
    }
}
