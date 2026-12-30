package org.amnezia.vpn.util

import java.net.URI

// AVPN (release 157, owner 30.12.2026): the automatic update of the site APK - pure decisions, no Android classes.
// The job (TribeAutoUpdate.kt) runs while Qt does not (the app is closed, its event loop is stopped), so the checks of
// client/core/serviceEngine/ApkUpdatePolicy.h are repeated here. Both sides read the same cases,
// client/core/serviceEngine/tests/vectors/apk_update_policy.tsv: a difference fails a test.

data class ApkFacts(
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    val signerMatches: Boolean,
    val abiMatches: Boolean
)

enum class ApkVerdict { Ok, Unreadable, WrongPackage, WrongSigner, WrongAbi, NotNewer, WrongVersion }

object TribeUpdatePolicy {
    const val MAX_APK_BYTES = 300L * 1024 * 1024
    const val MAX_FAILURES = 3
    /** The VPN has stayed on for this long with the file ready: ask once instead of waiting for it to be off. */
    const val ASK_WITH_VPN_AFTER_MS = 24L * 60 * 60 * 1000

    fun urlAllowed(url: String): Boolean {
        val u = runCatching { URI(url) }.getOrNull() ?: return false
        return u.scheme.equals("https", ignoreCase = true) &&
            u.rawUserInfo.isNullOrEmpty() && (u.port == -1 || u.port == 443) &&
            u.host.equals("tribevpn.com", ignoreCase = true) &&
            u.path.orEmpty().endsWith(".apk", ignoreCase = true)
    }

    fun verdict(apk: ApkFacts?, ownPackage: String, installedCode: Long, expectedVersion: String): ApkVerdict = when {
        apk == null -> ApkVerdict.Unreadable
        apk.packageName != ownPackage -> ApkVerdict.WrongPackage
        !apk.signerMatches -> ApkVerdict.WrongSigner
        !apk.abiMatches -> ApkVerdict.WrongAbi
        apk.versionCode <= installedCode -> ApkVerdict.NotNewer
        expectedVersion.isNotEmpty() && apk.versionName != expectedVersion &&
            !apk.versionName.startsWith("$expectedVersion.") -> ApkVerdict.WrongVersion
        else -> ApkVerdict.Ok
    }

    enum class Step {
        /** Nothing until the engine sends another version: Android has put its question, or this one failed too often. */
        STOP,
        DOWNLOAD,
        /** The file is ready, the moment is not: an update ends the process and the tunnel. */
        WAIT,
        /** The VPN stays on: offer Android's dialog behind a notification, once. Unanswered, INSTALL may still come. */
        ASK,
        INSTALL
    }

    /**
     * asked: Android put its question for this version (it does not install without one, or the person refused).
     * offered: the notification of Step.ASK has been shown.
     */
    fun next(
        fileReady: Boolean, asked: Boolean, offered: Boolean, failures: Int, vpnOn: Boolean, uiVisible: Boolean,
        readyForMs: Long
    ): Step =
        when {
            asked || failures >= MAX_FAILURES -> Step.STOP
            !fileReady -> Step.DOWNLOAD
            vpnOn -> if (!offered && readyForMs >= ASK_WITH_VPN_AFTER_MS) Step.ASK else Step.WAIT
            uiVisible -> Step.WAIT
            else -> Step.INSTALL
        }
}
