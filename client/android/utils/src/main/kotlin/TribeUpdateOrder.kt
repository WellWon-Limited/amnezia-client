package org.amnezia.vpn.util

// AVPN (release 157): the one owner of the automatic update's state. The engine places and withdraws the order, the job
// carries it out, the installer answers it - each from its own thread. Every change names the order it belongs to, so a
// job that outlived its order can neither write state nor hand a session to Android.

/** The one question a version gets: NONE - not put yet; OFFERED - shown while the VPN was on, unanswered; CLOSED. */
enum class Question { NONE, OFFERED, CLOSED }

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
    val question: Question = Question.NONE,
    val failures: Int = 0,
    /** The PackageInstaller session handed to Android, -1: none. */
    val session: Int = -1
) {
    val finished: Boolean get() = question == Question.CLOSED || failures >= TribeUpdatePolicy.MAX_FAILURES

    /** Android wants the person's answer to the current session; shown: the notification is really there. */
    fun asked(offer: Boolean, shown: Boolean): UpdateOrder = when {
        shown -> copy(question = if (offer) Question.OFFERED else Question.CLOSED)
        // The question was put before and Android still insists: nothing more to say.
        question == Question.OFFERED && !offer -> copy(question = Question.CLOSED)
        else -> this
    }

    /** The file itself is bad: it is fetched anew, MAX_FAILURES times in all. */
    fun badFile(): UpdateOrder = copy(failures = failures + 1, readyAt = 0, etag = null, refusedEtag = null)
}

class OrderWithdrawn : Exception("the order was withdrawn")

class UpdateOrderBook(private val load: () -> UpdateOrder?, private val save: (UpdateOrder?) -> Unit) {
    private var lastId = 0L

    @Synchronized
    fun current(): UpdateOrder? = load()

    /** Replaces whatever was there; the caller has withdrawn it. */
    @Synchronized
    fun place(url: String, version: String, now: Long): UpdateOrder {
        lastId = maxOf(now, lastId + 1)
        return UpdateOrder(lastId, url, version).also(save)
    }

    /** What was withdrawn, with its session if Android has one. */
    @Synchronized
    fun withdraw(): UpdateOrder? = load()?.also { lastId = maxOf(lastId, it.id); save(null) }

    @Synchronized
    fun change(id: Long, f: (UpdateOrder) -> UpdateOrder): UpdateOrder {
        val order = load()?.takeIf { it.id == id } ?: throw OrderWithdrawn()
        return f(order).also { if (it != order) save(it) }
    }

    /**
     * Registers the session and hands it to Android in one step: a withdrawal comes either before (nothing is handed
     * over) or after (withdraw() returns the session to abandon). commit gets the session before this one (-1: none);
     * if it throws, that one stays the order's.
     */
    @Synchronized
    fun handOver(id: Long, session: Int, commit: (previous: Int) -> Unit) {
        val before = change(id) { it }
        save(before.copy(session = session))
        try {
            commit(before.session)
        } catch (e: Exception) {
            save(before)
            throw e
        }
    }
}
