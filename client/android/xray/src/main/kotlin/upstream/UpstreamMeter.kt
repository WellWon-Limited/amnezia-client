package org.amnezia.vpn.protocol.xray.upstream

import android.net.TrafficStats
import android.os.Build
import android.os.Process

// AVPN upstream nodes (plan provider-pool, release C, lane A2; contract section 4, decision A-4): the byte
// source of the renew deltas. First version: meter_scope "tunnel" from the tunnel interface counters (the
// same source as utils/net/TrafficStats.kt). The UpstreamMeter interface is the seam a per-outbound source
// (libXray root export TribeOutboundStatsJSON, lane A0; the Swift UpstreamProxyMeter.swift) replaces it
// with later: it answers proxyAvailable = true and sums `meter_tags` for scope "proxy".

data class UpstreamByteTotals(val rx: Long, val tx: Long)

interface UpstreamMeter {
    // Whether this source can measure scope "proxy" (per-outbound counters of the running core).
    val proxyAvailable: Boolean
        get() = false

    // Cumulative totals of the lease's scope since tunnel start; null = no read this time (nothing
    // changes). "tunnel" = the tunnel interface; "proxy" = the core's counters summed over `tags`.
    fun totals(scope: UpstreamMeterScope, tags: List<String>): UpstreamByteTotals?
}

object UpstreamMeterPlan {
    // Scope of a lease (fixed for its life): "proxy" only when the envelope asks for it, names its tags and
    // the running meter really measures per outbound; anything else is "tunnel" (Swift UpstreamMeterPlan).
    fun scope(requested: UpstreamMeterScope, meterTags: List<String>, proxyAvailable: Boolean): UpstreamMeterScope =
        if (requested == UpstreamMeterScope.PROXY && meterTags.isNotEmpty() && proxyAvailable) {
            UpstreamMeterScope.PROXY
        } else {
            UpstreamMeterScope.TUNNEL
        }
}

// Tunnel interface counters, minus a baseline taken when this meter is built (lease start). API >= 31:
// TrafficStats.getRx/TxBytes(iface) of the tun interface. These do NOT start at 0 at establish(): the system
// sums every interface that carried this name since boot (each past tun0 keeps its index in the netstats map),
// so a raw read is "all tunnels named tun0 since boot" - AND-81, 02.12.2026: first reports of 325-430 MB for
// 1-5 minute sessions. Below 31 the interface read does not exist: the app UID's own counters (the encrypted
// bytes the core sends to the provider plus this app's other traffic), monotonic since boot - an
// approximation, reported as "tunnel" like the rest. Both are monotonic, so one rule serves both: the read at
// build time is the baseline; when that read fails (UNSUPPORTED = -1), the first valid read later is. A raw
// value is never reported as it is. Thread-safe.
class TunnelInterfaceMeter internal constructor(
    private val read: () -> UpstreamByteTotals?,
    baseline: UpstreamByteTotals?,
) : UpstreamMeter {

    private var base: UpstreamByteTotals? = baseline

    constructor(iface: String = DEFAULT_IFACE) : this(platformReader(iface))

    private constructor(read: () -> UpstreamByteTotals?) : this(read, read())

    @Synchronized
    override fun totals(scope: UpstreamMeterScope, tags: List<String>): UpstreamByteTotals? {
        val now = read() ?: return null
        val b = base ?: run {
            base = now // no baseline at lease start: this first valid read is the start
            return UpstreamByteTotals(0, 0)
        }
        // A counter below its baseline (reset by the system): read as restarted from 0.
        return UpstreamByteTotals(
            if (now.rx >= b.rx) now.rx - b.rx else now.rx,
            if (now.tx >= b.tx) now.tx - b.tx else now.tx,
        )
    }

    companion object {
        const val DEFAULT_IFACE = "tun0"

        // Test seam: any reader; null baseline = the first valid read becomes the baseline.
        internal fun forTest(baseline: UpstreamByteTotals?, read: () -> UpstreamByteTotals?) =
            TunnelInterfaceMeter(read, baseline)

        // Test seam of the production constructor: the baseline is the reader's own read at build time.
        internal fun startingNow(read: () -> UpstreamByteTotals?) = TunnelInterfaceMeter(read)

        internal fun valid(rx: Long, tx: Long): UpstreamByteTotals? =
            if (rx < 0 || tx < 0) null else UpstreamByteTotals(rx, tx) // TrafficStats.UNSUPPORTED = -1

        private fun platformReader(iface: String): () -> UpstreamByteTotals? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                { valid(TrafficStats.getRxBytes(iface), TrafficStats.getTxBytes(iface)) }
            } else {
                val uid = Process.myUid()
                ({ valid(TrafficStats.getUidRxBytes(uid), TrafficStats.getUidTxBytes(uid)) })
            }
    }
}
