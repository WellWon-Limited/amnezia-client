package org.amnezia.vpn.util

// AVPN (release 157): the one owner of the automatic update's state. The engine places and withdraws the order, the job
// carries it out, the installer answers it - each from its own thread. Every change names the order it belongs to, so a
// job that outlived its order can neither write state nor hand a session to Android.

/** The one question a version gets: NONE - not put yet; OFFERED - shown while the VPN was on, unanswered; CLOSED. */
enum class Question { NONE, OFFERED, CLOSED }

/** What this phone has been through with a version: outlives the order (the switch off and on, another address). */
data class VersionPast(
    val question: Question = Question.NONE,
    /** Installs in a row that Android did not carry out though the file is good; none is tried before retryAt. */
    val setbacks: Int = 0,
    val retryAt: Long = 0
) {
    fun setback(now: Long) = copy(
        setbacks = setbacks + 1,
        retryAt = now + minOf(FIRST_RETRY_MS shl setbacks.coerceAtMost(10), LAST_RETRY_MS)
    )

    /** The upper bound: a phone whose clock was moved back does not wait for ever. */
    fun mayInstall(now: Long): Boolean = retryAt - now !in 1..LAST_RETRY_MS

    companion object {
        const val FIRST_RETRY_MS = 6L * 60 * 60 * 1000
        const val LAST_RETRY_MS = 72L * 60 * 60 * 1000
    }
}

data class UpdateOrder(
    val id: Long,
    val url: String,
    val version: String,
    /** The site's mark of the partial or complete file here. */
    val etag: String? = null,
    /** The site's mark of a file that is not the ordered version: not worth another download. */
    val refusedEtag: String? = null,
    /** > 0: the file here is complete and passed the checks at that time. */
    val readyAt: Long = 0,
    val failures: Int = 0,
    /** The PackageInstaller session handed to Android, -1: none. */
    val session: Int = -1,
    val past: VersionPast = VersionPast()
) {
    val finished: Boolean get() = past.question == Question.CLOSED || failures >= TribeUpdatePolicy.MAX_FAILURES

    fun closed(): UpdateOrder = copy(past = past.copy(question = Question.CLOSED))

    /** Android did not install and the file is not to blame (blocked by the phone, no room): hours, not minutes. */
    fun setback(now: Long): UpdateOrder = copy(past = past.setback(now))

    /** Android wants the person's answer to the current session; shown: the notification is really there. */
    fun asked(offer: Boolean, shown: Boolean, now: Long): UpdateOrder = when {
        shown -> if (offer) copy(past = past.copy(question = Question.OFFERED)) else closed()
        // The question was put before and Android still insists: nothing more to say.
        past.question == Question.OFFERED && !offer -> closed()
        else -> setback(now)
    }

    /** The file itself is bad: it is fetched anew, MAX_FAILURES times in all. */
    fun badFile(): UpdateOrder = copy(failures = failures + 1, readyAt = 0, etag = null, refusedEtag = null)
}

/** What is stored: the order in force, and the past of every version that has one (a few bytes per release). */
data class UpdateState(val order: UpdateOrder? = null, val past: Map<String, VersionPast> = emptyMap())

class OrderWithdrawn : Exception("the order was withdrawn or answered")

class UpdateOrderBook(private val load: () -> UpdateState, private val save: (UpdateState) -> Unit) {
    private var lastId = 0L

    @Synchronized
    fun current(): UpdateOrder? = load().order

    private fun put(order: UpdateOrder) = load().let { save(UpdateState(order, it.past + (order.version to order.past))) }

    /** Replaces whatever was there; the caller has withdrawn it. */
    @Synchronized
    fun place(url: String, version: String, now: Long): UpdateOrder {
        lastId = maxOf(now, lastId + 1)
        return UpdateOrder(lastId, url, version, past = load().past[version] ?: VersionPast()).also(::put)
    }

    /** What was withdrawn, with its session if Android has one. */
    @Synchronized
    fun withdraw(): UpdateOrder? = current()?.also { lastId = maxOf(lastId, it.id); save(UpdateState(null, load().past)) }

    @Synchronized
    fun change(id: Long, f: (UpdateOrder) -> UpdateOrder): UpdateOrder {
        val order = current()?.takeIf { it.id == id } ?: throw OrderWithdrawn()
        return f(order).also { if (it != order) put(it) }
    }

    /** Android's answer to a session. Null, and nothing done: the session is no longer the order's. */
    @Synchronized
    fun answer(session: Int, f: (UpdateOrder) -> UpdateOrder): UpdateOrder? =
        current()?.takeIf { session >= 0 && it.session == session }?.let { change(it.id, f) }

    /** The person sees Android's dialog for this version by their own tap. Returns the automatic session it replaces. */
    @Synchronized
    fun personAsked(version: String): Int {
        val state = load()
        val past = (state.past[version] ?: VersionPast()).copy(question = Question.CLOSED)
        val ours = state.order?.takeIf { it.version == version }
        save(UpdateState(ours?.copy(session = -1, past = past) ?: state.order, state.past + (version to past)))
        return ours?.session ?: -1
    }

    /**
     * Registers the session and hands it to Android in one step: a withdrawal comes either before (nothing is handed
     * over) or after (withdraw() returns the session to abandon). commit gets the session before this one (-1: none);
     * if it throws, that one stays the order's. An order answered while the file was copied is not carried out.
     */
    @Synchronized
    fun handOver(id: Long, session: Int, commit: (previous: Int) -> Unit) {
        val before = change(id) { if (it.finished) throw OrderWithdrawn() else it }
        put(before.copy(session = session))
        try {
            commit(before.session)
        } catch (e: Exception) {
            put(before)
            throw e
        }
    }
}
