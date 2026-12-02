package org.amnezia.vpn.protocol

import android.os.Bundle

private const val RX_BYTES_KEY = "rxBytes"
private const val TX_BYTES_KEY = "txBytes"
private const val LAST_HANDSHAKE_SEC_KEY = "lastHandshakeSec" // AVPN: возраст WG-хендшейка (unix sec)
// AVPN (AND-76): the AmneziaWG service's stall verdict (TribeDataStall) and the wall-clock time of the counter read
private const val DATA_STALL_SEC_KEY = "dataStallSec"
private const val MEASURED_AT_MS_KEY = "measuredAtMs"

@Suppress("DataClassPrivateConstructor")
data class Statistics private constructor(
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val lastHandshakeSec: Long = 0L, // AVPN: 0 = нет/неизвестно (для DEAD-детекта serviceEngine)
    // AVPN (AND-76): -1 = unknown (Xray, OpenVPN, a read before the verdict has a sample); 0 = not stalled now
    val dataStallSec: Long = -1L,
    val measuredAtMs: Long = 0L
) {

    private constructor(builder: Builder) :
        this(builder.rxBytes, builder.txBytes, builder.lastHandshakeSec, builder.dataStallSec, builder.measuredAtMs)

    @Suppress("SuspiciousEqualsCombination")
    fun isEmpty(): Boolean = this === EMPTY_STATISTICS || this == EMPTY_STATISTICS

    class Builder {
        var rxBytes: Long = 0L
            private set

        var txBytes: Long = 0L
            private set

        var lastHandshakeSec: Long = 0L // AVPN
            private set

        var dataStallSec: Long = -1L // AVPN (AND-76)
            private set

        var measuredAtMs: Long = 0L // AVPN (AND-76)
            private set

        fun setRxBytes(rxBytes: Long) = apply { this.rxBytes = rxBytes }
        fun setTxBytes(txBytes: Long) = apply { this.txBytes = txBytes }
        fun setLastHandshakeSec(sec: Long) = apply { this.lastHandshakeSec = sec } // AVPN
        fun setDataStallSec(sec: Long) = apply { this.dataStallSec = sec } // AVPN (AND-76)
        fun setMeasuredAtMs(ms: Long) = apply { this.measuredAtMs = ms } // AVPN (AND-76)

        fun build(): Statistics =
            if (rxBytes + txBytes == 0L) EMPTY_STATISTICS
            else Statistics(this)
    }

    companion object {
        val EMPTY_STATISTICS: Statistics = Statistics()

        inline fun build(block: Builder.() -> Unit): Statistics = Builder().apply(block).build()
    }
}

fun Bundle.putStatistics(statistics: Statistics) {
    putLong(RX_BYTES_KEY, statistics.rxBytes)
    putLong(TX_BYTES_KEY, statistics.txBytes)
    putLong(LAST_HANDSHAKE_SEC_KEY, statistics.lastHandshakeSec) // AVPN
    putLong(DATA_STALL_SEC_KEY, statistics.dataStallSec) // AVPN (AND-76)
    putLong(MEASURED_AT_MS_KEY, statistics.measuredAtMs) // AVPN (AND-76)
}

fun Bundle.getStatistics(): Statistics =
    Statistics.build {
        setRxBytes(getLong(RX_BYTES_KEY))
        setTxBytes(getLong(TX_BYTES_KEY))
        setLastHandshakeSec(getLong(LAST_HANDSHAKE_SEC_KEY)) // AVPN
        setDataStallSec(getLong(DATA_STALL_SEC_KEY, -1L)) // AVPN (AND-76)
        setMeasuredAtMs(getLong(MEASURED_AT_MS_KEY)) // AVPN (AND-76)
    }
