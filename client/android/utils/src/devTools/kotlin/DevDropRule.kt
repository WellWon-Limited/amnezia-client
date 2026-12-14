package org.amnezia.vpn.util

import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.File

// AVPN: the tunnel reads its own string alongside the UI's boolean flags.
// null = no relay at start, "" = opt in without loss. Both disable live loss.
internal object DevDropRule {
    enum class Mode { OFF, ALL, SYN }

    fun read(dir: File): String? = runCatching {
        File(dir, "tribe-dev-flags.json").inputStream().use { input ->
            val bytes = ByteArray(16385)
            var size = 0
            while (size < bytes.size) {
                val n = input.read(bytes, size, bytes.size - size)
                if (n <= 0) break
                size += n
            }
            if (size == bytes.size) null else parse(bytes.decodeToString(0, size, throwOnInvalidSequence = true))
        }
    }.getOrNull()

    fun parse(json: String): String? = runCatching {
        JsonReader(json.reader()).use { reader ->
            reader.beginObject()
            var value: String? = null
            while (reader.hasNext()) {
                if (reader.nextName() == "dev_drop_node") {
                    if (value != null || reader.peek() != JsonToken.STRING) return@runCatching null
                    value = reader.nextString()
                } else reader.skipValue()
            }
            reader.endObject()
            if (reader.peek() == JsonToken.END_DOCUMENT) value else null
        }
    }.getOrNull()

    // Compare the entire ID, including any upstream "up:" prefix.
    fun mode(value: String?, node: String): Mode = when {
        node.isBlank() || value.isNullOrBlank() -> Mode.OFF
        value == node -> Mode.ALL
        value == "$node:syn" -> Mode.SYN
        else -> Mode.OFF
    }

    fun drop(mode: Mode, outbound: Boolean, packet: ByteArray, size: Int): Boolean =
        mode == Mode.ALL || (mode == Mode.SYN && outbound && openingSyn(packet, size))

    // UDP (including QUIC), non-initial fragments and incomplete headers pass.
    private fun openingSyn(p: ByteArray, size: Int): Boolean {
        if (size !in 20..p.size) return false
        fun byte(i: Int) = p[i].toInt() and 255
        fun word(i: Int) = (byte(i) shl 8) or byte(i + 1)
        var tcp: Int
        when (byte(0) ushr 4) {
            4 -> {
                tcp = (byte(0) and 15) * 4
                if (tcp < 20 || word(2) != size || byte(9) != 6 || (word(6) and 0x1fff) != 0) return false
            }
            6 -> {
                if (size < 40 || 40 + word(4) != size) return false
                tcp = 40
                var next = byte(6)
                while (next != 6) {
                    if (tcp + 8 > size) return false
                    val length = when (next) {
                        0, 43, 60 -> (byte(tcp + 1) + 1) * 8 // hop, routing, destination
                        44 -> if ((word(tcp + 2) and 0xfff8) == 0) 8 else return false
                        51 -> (byte(tcp + 1) + 2) * 4 // AH
                        else -> return false
                    }
                    next = byte(tcp)
                    tcp += length
                }
            }
            else -> return false
        }
        if (tcp + 20 > size) return false
        val header = (byte(tcp + 12) ushr 4) * 4
        return header in 20..(size - tcp) && (byte(tcp + 13) and 0x17) == 0x02 // SYN without ACK, RST or FIN (review, Sol F4)
    }
}
