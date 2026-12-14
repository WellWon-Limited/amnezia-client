package org.amnezia.vpn.util

import java.security.MessageDigest

// AVPN AND-SW9. Same as directSplitRevision in DirectSplitList.h: lowercase SHA-256
// of the exact ASCII file bytes, including every newline. Never hash a lossy decode.
object DirectSplitRevision {
    fun of(text: String?): String? {
        if (text == null || text.any { it.code > 127 }) return null
        return MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    fun report(count: Int, revision: String?): String =
        if (count > 0 && revision != null) "$count\n$revision\n" else "$count\n"
}
