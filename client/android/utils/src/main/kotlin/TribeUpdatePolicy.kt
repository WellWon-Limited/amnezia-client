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

    /** The site serves another file than the ordered one (a rollout in progress, a mix-up): wait, do not give up. */
    fun retryLater(verdict: ApkVerdict): Boolean =
        verdict == ApkVerdict.WrongVersion || verdict == ApkVerdict.NotNewer || verdict == ApkVerdict.WrongAbi

    /** PackageInstaller refused the file itself: STATUS_FAILURE_INVALID, _CONFLICT, _INCOMPATIBLE. */
    fun installerRefusedFile(status: Int): Boolean = status == 4 || status == 5 || status == 7

    enum class Step {
        /** Nothing until the engine sends another version: the question was answered, or the file is bad. */
        STOP,
        DOWNLOAD,
        /** The file is ready, the moment is not: an update ends the process and the tunnel. */
        WAIT,
        /** The VPN stays on: offer Android's dialog behind a notification. Unanswered, INSTALL may still come. */
        ASK,
        INSTALL
    }

    /**
     * silent: Android 12+ with «install unknown apps» granted - it is expected to install without its dialog.
     * canNotify: a notification would be shown, so a question can be put. A version gets one question in total.
     */
    fun next(
        order: UpdateOrder, fileReady: Boolean, vpnOn: Boolean, uiVisible: Boolean, silent: Boolean, canNotify: Boolean,
        now: Long
    ): Step {
        val canAsk = canNotify && order.past.question == Question.NONE
        return when {
            order.finished -> Step.STOP
            !fileReady -> Step.DOWNLOAD
            !order.past.mayInstall(now) -> Step.WAIT
            vpnOn -> if (canAsk && now - order.readyAt >= ASK_WITH_VPN_AFTER_MS) Step.ASK else Step.WAIT
            uiVisible -> Step.WAIT
            silent || canAsk -> Step.INSTALL
            else -> Step.WAIT
        }
    }
}
