package org.amnezia.vpn.util

import android.os.Looper
import android.os.MessageQueue.OnFileDescriptorEventListener
import android.os.MessageQueue.OnFileDescriptorEventListener.EVENT_ERROR
import android.os.MessageQueue.OnFileDescriptorEventListener.EVENT_INPUT
import android.os.MessageQueue.OnFileDescriptorEventListener.EVENT_OUTPUT
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileDescriptor
import java.io.InterruptedIOException
import org.json.JSONObject

// AVPN: one opt-in session. Start/stop on connection IO, packets and watch on the service looper.
class DevDropTun private constructor(
    private val dir: File,
    private val node: String,
    private val session: String,
    // The rule read at session start applies from the first packet (review, Sol F2).
    private var mode: DevDropRule.Mode
) {
    companion object {
        fun prepare(dir: File, config: JSONObject, session: String): DevDropTun? {
            val value = DevDropRule.read(dir) ?: return null
            val id = config.optJSONObject(TribeSession.METADATA_KEY)?.opt("node_id") as? String
            val node = id?.takeUnless { it.isBlank() || it.any { c -> c.isISOControl() } }.orEmpty()
            return DevDropTun(dir, node, "${android.os.Process.myPid()}/$session", DevDropRule.mode(value, node))
        }
    }

    private val queue = Looper.getMainLooper().queue
    private val peer = FileDescriptor()
    private var tun: ParcelFileDescriptor? = null

    @Synchronized fun open(source: ParcelFileDescriptor): Int {
        val remote = FileDescriptor()
        try {
            // XrayConfig requests a nonblocking TUN. Keep a duplicate beyond establish().use.
            val owned = source.dup()
            tun = owned
            Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM or OsConstants.O_NONBLOCK, 0, peer, remote)
            val outgoing = Side(owned.fileDescriptor, true)
            val incoming = Side(peer, false)
            outgoing.other = incoming
            incoming.other = outgoing
            outgoing.watch()
            incoming.watch()
            log("attached")
            return ParcelFileDescriptor.dup(remote).detachFd() // libXray takes ownership
        } catch (e: Throwable) {
            close()
            throw e
        } finally {
            if (remote.valid()) runCatching { Os.close(remote) }
        }
    }

    @Synchronized fun sample() {
        if (tun != null) change(DevDropRule.mode(DevDropRule.read(dir), node))
    }

    private fun change(next: DevDropRule.Mode) {
        if (mode == next) return
        mode = next
        log(if (next == DevDropRule.Mode.OFF) "off" else "on")
    }

    private fun log(state: String) {
        Log.i("DevDropTun", "dev_drop_node $state node=${node.ifEmpty { "?" }} mode=$mode session=$session")
    }

    @Synchronized fun close() {
        val owned = tun ?: return
        tun = null
        queue.removeOnFileDescriptorEventListener(owned.fileDescriptor)
        runCatching { owned.close() }
        if (peer.valid()) {
            queue.removeOnFileDescriptorEventListener(peer)
            runCatching { Os.close(peer) }
        }
        change(DevDropRule.Mode.OFF)
    }

    // One packet of backpressure per direction. A blocked write suspends reads on its source
    // and requests writable events on its destination, without blocking the service.
    private inner class Side(val fd: FileDescriptor, val outbound: Boolean) : OnFileDescriptorEventListener {
        lateinit var other: Side
        private val packet = ByteArray(65536)
        private var pending = 0

        private fun mask() = (if (pending == 0) EVENT_INPUT else 0) or
            (if (other.pending != 0) EVENT_OUTPUT else 0)

        fun watch() {
            if (mask() == 0) queue.removeOnFileDescriptorEventListener(fd)
            else queue.addOnFileDescriptorEventListener(fd, mask(), this)
        }

        private fun flush() {
            if (!DevDropRule.drop(mode, outbound, packet, pending)) {
                if (Os.write(other.fd, packet, 0, pending) != pending) {
                    Log.w("DevDropTun", "short packet write session=$session")
                }
            }
            pending = 0
        }

        override fun onFileDescriptorEvents(input: FileDescriptor, events: Int): Int = synchronized(this@DevDropTun) {
            if (tun == null) return@synchronized 0
            val before = other.mask()
            try {
                if ((events and EVENT_ERROR) != 0) return@synchronized failed("fd error")
                if ((events and EVENT_OUTPUT) != 0 && other.pending > 0) other.flush()
                if ((events and EVENT_INPUT) != 0 && pending == 0) {
                    repeat(32) {
                        pending = Os.read(fd, packet, 0, packet.size)
                        if (pending <= 0) return@synchronized failed("EOF")
                        flush()
                    }
                }
            } catch (e: ErrnoException) {
                if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) {
                    return@synchronized failed("errno=${e.errno}")
                }
            } catch (_: InterruptedIOException) {
                // Retry on readiness.
            }
            if (other.mask() != before) other.watch()
            mask()
        }

        private fun failed(reason: String): Int {
            Log.w("DevDropTun", "relay $reason session=$session")
            queue.removeOnFileDescriptorEventListener(other.fd)
            return 0 // keep ownership of the VPN until normal teardown
        }
    }
}
