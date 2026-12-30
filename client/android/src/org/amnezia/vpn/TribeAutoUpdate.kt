package org.amnezia.vpn

import android.app.Activity
import android.app.Application
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageInstaller
import android.os.Build
import android.os.Bundle
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.IntentCompat
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import org.amnezia.vpn.util.ApkVerdict
import org.amnezia.vpn.util.Log
import org.amnezia.vpn.util.TribeUpdatePolicy
import org.amnezia.vpn.util.TribeUpdatePolicy.Step

// AVPN (release 157, owner 30.12.2026): the site APK updates itself (oss flavour only; Play updates its own).
// The engine reads the signed /v1/config and leaves an order here: this address, exactly this version. Everything after
// that is Android's JobScheduler, because Qt's event loop stops with the screen: download on an unmetered network
// (through the tunnel too - it may be the only way to the site), verify, then install when the VPN is off and no screen
// of ours is open, since an update ends the process and the tunnel. Android 12+ installs without a question
// (setRequireUserAction, "updating itself"); wherever Android asks, the question waits behind one notification and is
// put once per version - the card in the app stays. A VPN that never goes off gets one such offer after a day.
// Decisions: TribeUpdatePolicy.
//
// State lives in one plain preference file written by the app's main process only (activity, job, receiver).

private const val TAG = "TribeAutoUpdate"
private const val STATE_FILE = "org.tribevpn.update"
private const val KEY_URL = "url"
private const val KEY_VERSION = "version"
private const val KEY_READY_AT = "readyAt"            // > 0: the file is complete and passed the checks at that time
private const val KEY_ETAG = "etag"                  // the site's mark of the (partial or complete) file
private const val KEY_ASKED = "asked"
private const val KEY_OFFERED = "offered"
private const val KEY_FAILURES = "failures"
private const val KEY_SESSION = "session"

private const val JOB_ONCE = 0x7e1c
private const val JOB_PERIODIC = 0x7e1d
private const val PERIOD_MS = 6L * 60 * 60 * 1000
private const val AFTER_SCREEN_MS = 30_000L
private const val RETRY_MS = 5L * 60 * 1000
private const val TIMEOUT_MS = 30_000

private const val READY_NOTIFICATION_ID = 0x7e1e
private const val ACTION_AUTO_STATUS = "org.amnezia.vpn.TRIBE_AUTO_UPDATE_STATUS"
private const val EXTRA_OFFER = "offer"

object TribeAutoUpdate {
    private val running = AtomicBoolean(false)
    @Volatile private var stopRequested = false
    @Volatile private var startedActivities = 0

    // AmneziaApplication.onCreate, every process: only the main one has screens and runs the job.
    fun init(app: Application) {
        if (!TribeSelfUpdate.isSupported() || Application.getProcessName() != app.packageName) return
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityStarted(activity: Activity) {
                startedActivities++
            }

            override fun onActivityStopped(activity: Activity) {
                // Scheduling a running job restarts it: a download in progress is left alone.
                if (--startedActivities == 0 && state(app).contains(KEY_VERSION) && readyFile(app).isFile)
                    scheduleOnce(app, AFTER_SCREEN_MS)
            }

            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        })
    }

    // Engine (JNI): the server recommends a newer version and the switch «Обновлять автоматически» is on.
    @JvmStatic
    fun order(context: Context, url: String, version: String) {
        val app = context.applicationContext
        if (!TribeSelfUpdate.isSupported() || version.isEmpty() || !TribeUpdatePolicy.urlAllowed(url)) return
        val s = state(app)
        if (s.getString(KEY_URL, null) != url || s.getString(KEY_VERSION, null) != version) {
            cancel(app)
            s.edit().putString(KEY_URL, url).putString(KEY_VERSION, version).commit()
            Log.i(TAG, "order $version")
        }
        val jobs = app.getSystemService(JobScheduler::class.java)
        if (jobs.getPendingJob(JOB_PERIODIC) == null)
            jobs.schedule(job(app, JOB_PERIODIC).setPeriodic(PERIOD_MS).build())
        if (jobs.getPendingJob(JOB_ONCE) == null && !readyFile(app).isFile) scheduleOnce(app, 0)
    }

    // Engine (JNI): the switch is off, or nothing newer is recommended any more (also after the update itself).
    @JvmStatic
    fun cancel(context: Context) {
        val app = context.applicationContext
        val s = state(app)
        if (s.all.isEmpty()) return
        stopRequested = true
        app.getSystemService(JobScheduler::class.java).run { cancel(JOB_ONCE); cancel(JOB_PERIODIC) }
        abandonSession(app)
        s.edit().clear().commit()
        partFile(app).delete()
        readyFile(app).delete()
        Log.i(TAG, "order cancelled")
    }

    // The person's «Обновить» (avpn_selfupdate_android.cpp): the file already here, or "". The caller checks it again.
    @JvmStatic
    fun readyApk(context: Context, version: String): String {
        val s = state(context)
        val file = readyFile(context)
        val ours = s.getLong(KEY_READY_AT, 0) > 0 && s.getString(KEY_VERSION, "") == version && file.isFile
        return if (ours) file.absolutePath else ""
    }

    // Android shows its dialog for the person's own «Обновить», or the person refused: the answer is theirs.
    internal fun personAsked(context: Context) {
        val s = state(context)
        if (s.contains(KEY_VERSION)) s.edit().putBoolean(KEY_ASKED, true).commit()
    }

    internal fun begin(): Boolean {
        if (!running.compareAndSet(false, true)) return false
        stopRequested = false
        return true
    }

    internal fun stop() {
        stopRequested = true
    }

    // The job's thread. Returns true when the job is to run again soon (the network failed).
    internal fun run(app: Context): Boolean = try {
        steps(app)
    } catch (e: IOException) {
        Log.w(TAG, "network: $e")
        true
    } catch (e: Exception) {
        Log.e(TAG, "failed: $e")
        false
    } finally {
        running.set(false)
    }

    private fun steps(app: Context): Boolean {
        val s = state(app)
        var fresh = false // compared with the site in this run
        while (!stopRequested) {
            val url = s.getString(KEY_URL, null) ?: return false
            val version = s.getString(KEY_VERSION, null) ?: return false
            val vpnOn = TribeSelfUpdate.vpnRuns(app)
            val readyAt = s.getLong(KEY_READY_AT, 0)
            val step = TribeUpdatePolicy.next(
                fileReady = readyAt > 0 && readyFile(app).isFile,
                asked = s.getBoolean(KEY_ASKED, false),
                offered = s.getBoolean(KEY_OFFERED, false),
                failures = s.getInt(KEY_FAILURES, 0),
                vpnOn = vpnOn,
                uiVisible = startedActivities > 0,
                readyForMs = System.currentTimeMillis() - readyAt
            )
            Log.i(TAG, "$version: $step (vpn=$vpnOn screens=$startedActivities)")
            when (step) {
                Step.STOP, Step.WAIT -> return false
                Step.DOWNLOAD -> {
                    download(app, url)
                    fresh = true
                    if (!accept(app, version)) return false
                }
                Step.ASK, Step.INSTALL -> {
                    // The site may have moved on (a recalled version) since the file came down.
                    if (!fresh) {
                        fresh = true
                        if (download(app, url)) {
                            if (!accept(app, version)) return false
                            continue
                        }
                    }
                    commit(app, version, offer = step == Step.ASK)
                    return false
                }
            }
        }
        return false
    }

    // Brings the file down, or finds the one here current (HTTP 304). Returns true if a new file was written.
    // Redirects are not followed: the address is exactly the one the policy allowed.
    private fun download(app: Context, url: String): Boolean {
        if (!TribeUpdatePolicy.urlAllowed(url)) throw IllegalArgumentException("address")
        val s = state(app)
        val part = partFile(app)
        val ready = readyFile(app)
        val etag = s.getString(KEY_ETAG, null)
        part.parentFile?.mkdirs()
        val connection = URL(url).openConnection() as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.setRequestProperty("Accept-Encoding", "identity")
            if (etag != null) {
                if (ready.isFile) {
                    connection.setRequestProperty("If-None-Match", etag)
                } else if (part.length() > 0) {
                    connection.setRequestProperty("Range", "bytes=${part.length()}-")
                    connection.setRequestProperty("If-Range", etag)
                }
            }
            val code = connection.responseCode
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED && ready.isFile) return false
            val append = code == HttpURLConnection.HTTP_PARTIAL
            if (code != HttpURLConnection.HTTP_OK && !append) {
                part.delete()
                throw IOException("HTTP $code")
            }
            ready.delete()
            s.edit().remove(KEY_READY_AT).putString(KEY_ETAG, connection.getHeaderField("ETag")).commit()
            val total = connection.contentLengthLong + if (append) part.length() else 0
            if (total > TribeUpdatePolicy.MAX_APK_BYTES) throw IllegalStateException("size $total")
            Log.i(TAG, "download: HTTP $code, $total bytes" + if (append) ", from ${part.length()}" else "")
            connection.inputStream.use { input ->
                FileOutputStream(part, append).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    var size = if (append) part.length() else 0
                    while (true) {
                        if (stopRequested) throw IOException("stopped")
                        val n = input.read(buffer)
                        if (n < 0) break
                        size += n
                        if (size > TribeUpdatePolicy.MAX_APK_BYTES) throw IllegalStateException("size $size")
                        output.write(buffer, 0, n)
                    }
                    output.fd.sync()
                    if (connection.contentLengthLong >= 0 && size != total) throw IOException("got $size of $total")
                }
            }
        } finally {
            connection.disconnect()
        }
        if (!part.renameTo(ready)) throw IllegalStateException("rename")
        return true
    }

    private fun check(app: Context, version: String): ApkVerdict = TribeUpdatePolicy.verdict(
        TribeSelfUpdate.apkFacts(app, readyFile(app).absolutePath), app.packageName,
        TribeSelfUpdate.installedVersionCode(app), version
    )

    private fun accept(app: Context, version: String): Boolean {
        val verdict = check(app, version)
        if (verdict == ApkVerdict.Ok) {
            state(app).edit().putLong(KEY_READY_AT, System.currentTimeMillis()).commit()
            Log.i(TAG, "$version downloaded and verified")
            return true
        }
        Log.w(TAG, "$version refused: $verdict")
        readyFile(app).delete()
        countFailure(app)
        return false
    }

    private fun countFailure(app: Context) {
        val s = state(app)
        s.edit().remove(KEY_READY_AT).putInt(KEY_FAILURES, s.getInt(KEY_FAILURES, 0) + 1).commit()
    }

    private fun commit(app: Context, version: String, offer: Boolean) {
        val s = state(app)
        if (check(app, version) != ApkVerdict.Ok) {
            readyFile(app).delete()
            countFailure(app)
            return
        }
        abandonSession(app)
        try {
            TribeSelfUpdate.commitSession(
                app, readyFile(app), version, ask = offer,
                // The person may have turned the VPN on or opened the app while the file was being copied.
                mayCommit = { offer || (!stopRequested && startedActivities == 0 && !TribeSelfUpdate.vpnRuns(app)) }
            ) { sessionId ->
                s.edit().putInt(KEY_SESSION, sessionId).apply { if (offer) putBoolean(KEY_OFFERED, true) }.commit()
                // Explicit component: the answer may come hours later, to a new process.
                Intent(app, TribeUpdateReceiver::class.java).setAction(ACTION_AUTO_STATUS).putExtra(EXTRA_OFFER, offer)
            }
        } catch (e: Exception) {
            Log.e(TAG, "install session failed: $e")
            countFailure(app)
        }
    }

    // TribeUpdateReceiver: PackageInstaller's answers to the sessions committed above.
    internal fun onStatus(app: Context, intent: Intent) {
        if (intent.action != ACTION_AUTO_STATUS) return
        val s = state(app)
        val session = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        Log.i(TAG, "installer status $status ${intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: ""}")
        if (!s.contains(KEY_SESSION) || s.getInt(KEY_SESSION, -1) != session) return // abandoned or superseded
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                if (!intent.getBooleanExtra(EXTRA_OFFER, false)) s.edit().putBoolean(KEY_ASKED, true).commit()
                val confirm = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                if (confirm == null || !notifyReady(app, confirm)) abandonSession(app) // the card in the app stays
            }
            PackageInstaller.STATUS_SUCCESS -> Unit // the new version cleans up (onPackageReplaced)
            else -> {
                TribeSelfUpdate.forgetPending(app)
                s.edit().remove(KEY_SESSION).commit()
                NotificationManagerCompat.from(app).cancel(READY_NOTIFICATION_ID)
                // The person's refusal is an answer, not a failure: this version is not brought up again.
                if (status == PackageInstaller.STATUS_FAILURE_ABORTED) personAsked(app) else countFailure(app)
            }
        }
    }

    private fun notifyReady(app: Context, confirm: Intent): Boolean {
        val nm = NotificationManagerCompat.from(app)
        if (!nm.areNotificationsEnabled()) return false
        val version = state(app).getString(KEY_VERSION, "") ?: ""
        val tap = PendingIntent.getActivity(
            app, 0, confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        TribeSelfUpdate.ensureChannel(app)
        if (app.getSystemService(NotificationManager::class.java).getNotificationChannel(UPDATE_CHANNEL_ID)?.importance ==
            NotificationManager.IMPORTANCE_NONE) return false
        val text = if (TribeSelfUpdate.vpnRuns(app)) R.string.tribeUpdateReadyVpnText else R.string.tribeUpdateReadyText
        val body = app.getString(text, version)
        val notification = NotificationCompat.Builder(app, UPDATE_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tribe_status)
            .setContentTitle(app.getString(R.string.tribeUpdateReadyTitle))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build()
        return runCatching { nm.notify(READY_NOTIFICATION_ID, notification) }
            .onFailure { Log.w(TAG, "notification failed: $it") }.isSuccess
    }

    private fun abandonSession(app: Context) {
        NotificationManagerCompat.from(app).cancel(READY_NOTIFICATION_ID) // its dialog belongs to the session
        val s = state(app)
        if (!s.contains(KEY_SESSION)) return
        val id = s.getInt(KEY_SESSION, -1)
        s.edit().remove(KEY_SESSION).commit()
        TribeSelfUpdate.forgetPending(app)
        runCatching { app.packageManager.packageInstaller.abandonSession(id) } // may be gone already
    }

    private fun scheduleOnce(app: Context, delayMs: Long) {
        app.getSystemService(JobScheduler::class.java).schedule(
            job(app, JOB_ONCE).setMinimumLatency(delayMs)
                .setBackoffCriteria(RETRY_MS, JobInfo.BACKOFF_POLICY_EXPONENTIAL).build()
        )
    }

    private fun job(app: Context, id: Int) =
        JobInfo.Builder(id, ComponentName(app, TribeAutoUpdateJob::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)

    private fun state(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(STATE_FILE, Context.MODE_PRIVATE)

    // Next to the file of the person's own download, in the directory onPackageReplaced clears.
    private fun partFile(context: Context) = File(TribeSelfUpdate.workDir(context), "auto.apk.part")
    private fun readyFile(context: Context) = File(TribeSelfUpdate.workDir(context), "auto.apk")
}

// Declared only in the oss manifest (client/android/oss/AndroidManifest.xml).
class TribeAutoUpdateJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        if (!TribeAutoUpdate.begin()) { // the run before this one is still ending
            jobFinished(params, true)
            return true
        }
        Thread({ jobFinished(params, TribeAutoUpdate.run(applicationContext)) }, "tribe-auto-update").start()
        return true
    }

    // Android took the network or the time back: the partial file stays, the next run continues it.
    override fun onStopJob(params: JobParameters): Boolean {
        TribeAutoUpdate.stop()
        return true
    }
}
