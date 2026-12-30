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
import android.content.pm.PackageInstaller
import android.net.Network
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
import java.util.concurrent.atomic.AtomicReference
import org.amnezia.vpn.util.ApkVerdict
import org.amnezia.vpn.util.Log
import org.amnezia.vpn.util.OrderWithdrawn
import org.amnezia.vpn.util.Question
import org.amnezia.vpn.util.TribeUpdatePolicy
import org.amnezia.vpn.util.TribeUpdatePolicy.Step
import org.amnezia.vpn.util.UpdateOrder
import org.amnezia.vpn.util.UpdateOrderBook
import org.amnezia.vpn.util.UpdateState
import org.amnezia.vpn.util.VersionPast

// AVPN (release 157, owner 30.12.2026): the site APK updates itself (oss flavour only; Play updates its own).
// The engine reads the signed /v1/config and leaves an order here: this address, exactly this version. Everything after
// that is Android's JobScheduler, because Qt's event loop stops with the screen: download on an unmetered network
// (through the tunnel too - it may be the only way to the site), verify, then install when the VPN is off and no screen
// of ours is open, since an update ends the process and the tunnel. Android 12+ installs without a question
// (setRequireUserAction, "updating itself"); wherever Android asks, the question waits behind one notification, one per
// version in total - the card in the app stays. A VPN that never goes off gets that one question as an offer after a day.
//
// Decisions: TribeUpdatePolicy. The order and its session: UpdateOrderBook, the only place that writes them (stored in
// one plain preference file of the app's main process, where the activity, the job and the receiver live).

private const val TAG = "TribeAutoUpdate"
private const val STATE_FILE = "org.tribevpn.update"
private const val PAST = "past." // + version

private const val JOB_ONCE = 0x7e1c
private const val JOB_PERIODIC = 0x7e1d
private const val PERIOD_MS = 6L * 60 * 60 * 1000
private const val AFTER_SCREEN_MS = 30_000L
private const val RETRY_MS = 5L * 60 * 1000
private const val TIMEOUT_MS = 30_000

private const val READY_NOTIFICATION_ID = 0x7e1e
private const val ACTION_AUTO_STATUS = "org.amnezia.vpn.TRIBE_AUTO_UPDATE_STATUS"
private const val EXTRA_OFFER = "offer"

// One run of the job. The network is the one that met the job's condition: the traffic must not go anywhere else.
internal class UpdateRun(val network: Network?) {
    @Volatile var stopped = false
}

private class MomentPassed : Exception("the VPN or a screen came up")

object TribeAutoUpdate {
    private lateinit var book: UpdateOrderBook
    private val current = AtomicReference<UpdateRun?>()
    @Volatile private var startedActivities = 0

    // AmneziaApplication.onCreate, every process: only the main one has screens and runs the job.
    fun init(app: Application) {
        if (!TribeSelfUpdate.isSupported() || Application.getProcessName() != app.packageName) return
        book = orderBook(app)
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityStarted(activity: Activity) {
                startedActivities++
            }

            override fun onActivityStopped(activity: Activity) {
                // Scheduling a running job restarts it: a download in progress is left alone.
                if (--startedActivities > 0) return
                val order = book.current() ?: return
                if (!order.finished && order.readyAt > 0 && order.past.mayInstall(System.currentTimeMillis()))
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
        if (!TribeSelfUpdate.isSupported()) return
        // Whatever the config names now, it is not the version ordered before.
        if (version.isEmpty() || !TribeUpdatePolicy.urlAllowed(url)) return cancel(app)
        val order = book.current()?.takeIf { it.url == url && it.version == version } ?: run {
            cancel(app)
            Log.i(TAG, "order $version")
            book.place(url, version, System.currentTimeMillis())
        }
        if (order.finished) return
        val jobs = app.getSystemService(JobScheduler::class.java)
        if (jobs.getPendingJob(JOB_PERIODIC) == null)
            jobs.schedule(job(app, JOB_PERIODIC).setPeriodic(PERIOD_MS).build())
        if (jobs.getPendingJob(JOB_ONCE) == null && order.readyAt == 0L) scheduleOnce(app, 0)
    }

    // Engine (JNI): the switch is off, or nothing newer is recommended any more (also after the update itself).
    @JvmStatic
    fun cancel(context: Context) {
        if (!TribeSelfUpdate.isSupported()) return
        val app = context.applicationContext
        val order = book.withdraw() ?: return // from here on a running job can write nothing and commit nothing
        current.get()?.stopped = true
        unschedule(app)
        dropSession(app, order.session)
        partFile(app).delete()
        readyFile(app).delete()
        Log.i(TAG, "order cancelled")
    }

    // The person's «Обновить» (avpn_selfupdate_android.cpp): the file already here, or "". The caller checks it again.
    @JvmStatic
    fun readyApk(context: Context, version: String): String {
        val file = readyFile(context)
        val ours = book.current()?.let { it.readyAt > 0 && it.version == version } == true && file.isFile
        return if (ours) file.absolutePath else ""
    }

    // Android shows its dialog for the person's own «Обновить»: that is this version's question, and the notification
    // of ours that waits with the same question goes. versionName: with the build number, orders are without it.
    internal fun personAsked(app: Context, versionName: String) {
        val session = book.personAsked(versionName.split('.').take(3).joinToString("."))
        dropSession(app, session, keepPending = true)
    }

    internal fun begin(network: Network?): UpdateRun? =
        UpdateRun(network).takeIf { current.compareAndSet(null, it) }

    internal fun stop() {
        current.get()?.stopped = true
    }

    // The job's thread. Returns true when the job is to run again with a growing delay: the network failed, the site
    // serves another file, or the phone had no room for the session.
    internal fun run(app: Context, run: UpdateRun): Boolean = try {
        steps(app, run)
        false
    } catch (e: IOException) {
        Log.w(TAG, "later: $e")
        true
    } catch (e: Exception) { // OrderWithdrawn and MomentPassed are the ordinary ones
        Log.w(TAG, "ended: $e")
        false
    } finally {
        current.set(null)
    }

    private fun steps(app: Context, run: UpdateRun) {
        var fresh = false // compared with the site in this run
        while (true) {
            val order = book.current() ?: return
            val vpnOn = TribeSelfUpdate.vpnRuns(app)
            val step = TribeUpdatePolicy.next(
                order,
                fileReady = order.readyAt > 0 && readyFile(app).isFile,
                vpnOn = vpnOn,
                uiVisible = startedActivities > 0,
                silent = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && TribeSelfUpdate.canInstall(app),
                canNotify = canNotify(app),
                now = System.currentTimeMillis()
            )
            Log.i(TAG, "${order.version}: $step (vpn=$vpnOn screens=$startedActivities ${order.past})")
            when (step) {
                Step.STOP -> return unschedule(app)
                Step.WAIT -> return
                Step.DOWNLOAD -> {
                    download(app, run, order)
                    if (!accept(app, order.id)) return
                }
                Step.ASK, Step.INSTALL -> {
                    // The site may have moved on (a recalled version) since the file came down.
                    if (fresh || !download(app, run, order)) return commit(app, run, order, offer = step == Step.ASK)
                    if (!accept(app, order.id)) return
                }
            }
            fresh = true
        }
    }

    // Brings the file down, or finds the one here current (HTTP 304). Returns true if a new file was written.
    // Redirects are not followed: the address is exactly the one the policy allowed.
    private fun download(app: Context, run: UpdateRun, order: UpdateOrder): Boolean {
        val part = partFile(app)
        val ready = readyFile(app)
        val haveReady = order.readyAt > 0 && ready.isFile
        part.parentFile?.mkdirs()
        if (run.stopped) throw IOException("stopped")
        val network = run.network ?: throw IOException("the job got no network")
        val connection = network.openConnection(URL(order.url)) as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.setRequestProperty("Accept-Encoding", "identity")
            if (haveReady) {
                order.etag?.let { connection.setRequestProperty("If-None-Match", it) }
            } else if (order.etag != null && part.length() > 0) {
                connection.setRequestProperty("Range", "bytes=${part.length()}-")
                connection.setRequestProperty("If-Range", order.etag)
            } else {
                order.refusedEtag?.let { connection.setRequestProperty("If-None-Match", it) }
            }
            val code = connection.responseCode
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                if (haveReady) return false
                throw IOException("the site still serves another file")
            }
            val append = code == HttpURLConnection.HTTP_PARTIAL
            if (code != HttpURLConnection.HTTP_OK && !append) {
                if (code == 416) part.delete() // complete or longer than the file on the site
                throw IOException("HTTP $code")
            }
            val etag: String? = connection.getHeaderField("ETag")
            book.change(order.id) { it.copy(readyAt = 0, etag = etag, refusedEtag = null) }
            ready.delete()
            val total = connection.contentLengthLong + if (append) part.length() else 0
            Log.i(TAG, "download: HTTP $code, $total bytes" + if (append) ", from ${part.length()}" else "")
            connection.inputStream.use { input ->
                FileOutputStream(part, append).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    var size = if (append) part.length() else 0
                    while (true) {
                        if (run.stopped) throw IOException("stopped")
                        if (maxOf(size, total) > TribeUpdatePolicy.MAX_APK_BYTES) refuse(app, order.id, "$total bytes")
                        val n = input.read(buffer)
                        if (n < 0) break
                        size += n
                        output.write(buffer, 0, n)
                    }
                    output.fd.sync()
                    if (connection.contentLengthLong >= 0 && size != total) throw IOException("got $size of $total")
                }
            }
        } finally {
            connection.disconnect()
        }
        book.change(order.id) { if (part.renameTo(ready)) it else throw IOException("rename") }
        return true
    }

    // The site serves something else than the ordered version: remember its mark, look again later.
    private fun refuse(app: Context, orderId: Long, why: String): Nothing {
        partFile(app).delete()
        readyFile(app).delete()
        book.change(orderId) { it.copy(readyAt = 0, etag = null, refusedEtag = it.etag) }
        throw IOException("the site serves another file: $why")
    }

    // The complete file here against the order: true - it may be installed.
    private fun verify(app: Context, orderId: Long): Boolean {
        val order = book.change(orderId) { it }
        val verdict = TribeUpdatePolicy.verdict(
            TribeSelfUpdate.apkFacts(app, readyFile(app).absolutePath), app.packageName,
            TribeSelfUpdate.installedVersionCode(app), order.version
        )
        if (verdict == ApkVerdict.Ok) return true
        if (TribeUpdatePolicy.retryLater(verdict)) refuse(app, orderId, verdict.name)
        Log.w(TAG, "${order.version} refused: $verdict")
        book.change(orderId) { it.badFile() }
        readyFile(app).delete()
        return false
    }

    private fun accept(app: Context, orderId: Long): Boolean {
        if (!verify(app, orderId)) return false
        val order = book.change(orderId) { it.copy(readyAt = System.currentTimeMillis()) }
        Log.i(TAG, "${order.version} downloaded and verified")
        return true
    }

    private fun commit(app: Context, run: UpdateRun, order: UpdateOrder, offer: Boolean) {
        if (!verify(app, order.id)) return
        val handOver = { session: Int, commit: (Intent) -> Unit ->
            book.handOver(order.id, session) { previous ->
                // The file took a while to copy: Android may have stopped the job, the person may be back.
                if (run.stopped || (!offer && (startedActivities > 0 || TribeSelfUpdate.vpnRuns(app))))
                    throw MomentPassed()
                // Explicit component: the answer may come hours later, to a new process.
                commit(
                    Intent(app, TribeUpdateReceiver::class.java).setAction(ACTION_AUTO_STATUS).putExtra(EXTRA_OFFER, offer)
                )
                dropSession(app, previous, keepPending = true) // an unanswered offer gives way
            }
        }
        try {
            TribeSelfUpdate.commitSession(app, readyFile(app), order.version, ask = offer, handOver)
        } catch (e: Exception) { // no room for the copy, or Android takes no session
            if (e !is MomentPassed && e !is OrderWithdrawn)
                book.change(order.id) { it.setback(System.currentTimeMillis()) }
            throw e
        }
    }

    // TribeUpdateReceiver: PackageInstaller's answers to the sessions committed above.
    internal fun onStatus(app: Context, intent: Intent) {
        if (intent.action != ACTION_AUTO_STATUS) return
        val session = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        Log.i(TAG, "installer status $status ${intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: ""}")
        if (status == PackageInstaller.STATUS_SUCCESS) return // the new version cleans up (onPackageReplaced)
        val now = System.currentTimeMillis()
        // What belongs to the session (notification, marker) changes in one step with the order: neither a withdrawal
        // nor the next session can come in between. An answer to an abandoned or replaced session does nothing.
        book.answer(session) {
            val after = when {
                status == PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    val confirm = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                    val shown = confirm != null && it.past.question == Question.NONE && notifyReady(app, it.version, confirm)
                    val asked = it.asked(intent.getBooleanExtra(EXTRA_OFFER, false), shown, now)
                    if (shown) return@answer asked
                    asked
                }
                // The person's refusal is an answer, not a failure: this version is not brought up again.
                status == PackageInstaller.STATUS_FAILURE_ABORTED -> it.closed()
                TribeUpdatePolicy.installerRefusedFile(status) -> it.badFile()
                else -> it.setback(now)
            }
            dropSession(app, session)
            after.copy(session = -1)
        }
    }

    private fun canNotify(app: Context): Boolean {
        TribeSelfUpdate.ensureChannel(app)
        return NotificationManagerCompat.from(app).areNotificationsEnabled() &&
            app.getSystemService(NotificationManager::class.java).getNotificationChannel(UPDATE_CHANNEL_ID)?.importance !=
            NotificationManager.IMPORTANCE_NONE
    }

    // True only when the notification is there for the person to see.
    private fun notifyReady(app: Context, version: String, confirm: Intent): Boolean {
        if (!canNotify(app)) return false
        val tap = PendingIntent.getActivity(
            app, 0, confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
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
        return runCatching { NotificationManagerCompat.from(app).notify(READY_NOTIFICATION_ID, notification) }
            .onFailure { Log.w(TAG, "notification failed: $it") }.isSuccess
    }

    // keepPending: another session of ours has just been committed, its "updated" notification stays due.
    private fun dropSession(app: Context, session: Int, keepPending: Boolean = false) {
        if (session < 0) return
        NotificationManagerCompat.from(app).cancel(READY_NOTIFICATION_ID) // its dialog belongs to the session
        if (!keepPending) TribeSelfUpdate.forgetPending(app)
        runCatching { app.packageManager.packageInstaller.abandonSession(session) } // may be gone already
    }

    private fun unschedule(app: Context) =
        app.getSystemService(JobScheduler::class.java).run { cancel(JOB_ONCE); cancel(JOB_PERIODIC) }

    private fun scheduleOnce(app: Context, delayMs: Long) {
        app.getSystemService(JobScheduler::class.java).schedule(
            job(app, JOB_ONCE).setMinimumLatency(delayMs).build()
        )
    }

    private fun job(app: Context, id: Int) =
        JobInfo.Builder(id, ComponentName(app, TribeAutoUpdateJob::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
            .setBackoffCriteria(RETRY_MS, JobInfo.BACKOFF_POLICY_EXPONENTIAL)

    private fun orderBook(app: Context): UpdateOrderBook {
        val file = app.getSharedPreferences(STATE_FILE, Context.MODE_PRIVATE)
        return UpdateOrderBook(
            load = {
                val past = file.all.filterKeys { it.startsWith(PAST) }.map { (key, value) ->
                    val (question, setbacks, retryAt) = (value as String).split('|')
                    key.removePrefix(PAST) to VersionPast(Question.valueOf(question), setbacks.toInt(), retryAt.toLong())
                }.toMap()
                UpdateState(
                    file.getString("version", null)?.let { version ->
                        UpdateOrder(
                            id = file.getLong("id", 0),
                            url = file.getString("url", "") ?: "",
                            version = version,
                            etag = file.getString("etag", null),
                            refusedEtag = file.getString("refusedEtag", null),
                            readyAt = file.getLong("readyAt", 0),
                            failures = file.getInt("failures", 0),
                            session = file.getInt("session", -1),
                            past = past[version] ?: VersionPast()
                        )
                    }, past
                )
            },
            save = { state ->
                file.edit().clear().apply {
                    for ((version, p) in state.past) if (p != VersionPast())
                        putString(PAST + version, "${p.question}|${p.setbacks}|${p.retryAt}")
                    state.order?.let { o ->
                        putLong("id", o.id).putString("url", o.url).putString("version", o.version)
                            .putString("etag", o.etag).putString("refusedEtag", o.refusedEtag).putLong("readyAt", o.readyAt)
                            .putInt("failures", o.failures).putInt("session", o.session)
                    }
                }.commit()
            }
        )
    }

    // Next to the file of the person's own download, in the directory onPackageReplaced clears.
    private fun partFile(context: Context) = File(TribeSelfUpdate.workDir(context), "auto.apk.part")
    private fun readyFile(context: Context) = File(TribeSelfUpdate.workDir(context), "auto.apk")
}

// Declared only in the oss manifest (client/android/oss/AndroidManifest.xml).
class TribeAutoUpdateJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val run = TribeAutoUpdate.begin(params.network)
        if (run == null) { // the run before this one is still ending
            jobFinished(params, true)
            return true
        }
        Thread({ jobFinished(params, TribeAutoUpdate.run(applicationContext, run)) }, "tribe-auto-update").start()
        return true
    }

    // Android took the network or the time back: the partial file stays, the next run continues it.
    override fun onStopJob(params: JobParameters): Boolean {
        TribeAutoUpdate.stop()
        return true
    }
}
