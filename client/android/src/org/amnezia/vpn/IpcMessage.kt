package org.amnezia.vpn

import android.os.Bundle
import android.os.Message
import kotlin.enums.enumEntries

sealed interface IpcMessage {
    companion object {
        @OptIn(ExperimentalStdlibApi::class)
        inline fun <reified T> extractFromMessage(msg: Message): T
            where T : Enum<T>,
                  T : IpcMessage {
            val values = enumEntries<T>()
            if (msg.what !in values.indices) {
                throw IllegalArgumentException("IPC action or event not found for the message: $msg")
            }
            return values[msg.what]
        }
    }
}

// Both enums are ordinal-coded (Message.what = ordinal): never reorder, append only.
enum class ServiceEvent : IpcMessage {
    STATUS_CHANGED,
    STATUS,
    STATISTICS_UPDATE,
    ERROR,
    // AVPN (upstream nodes, android-ipc-contract.md section 3): {"upstream":{contract section 5}} in
    // MSG_UPSTREAM_STATUS; only for a session with tribeSessionMetadata.upstream == 1.
    UPSTREAM_STATUS
}

enum class Action : IpcMessage {
    REGISTER_CLIENT,
    UNREGISTER_CLIENT,
    CONNECT,
    DISCONNECT,
    REQUEST_STATUS,
    NOTIFICATION_PERMISSION_GRANTED,
    SET_SAVE_LOGS,
    // AVPN (upstream nodes, android-ipc-contract.md section 2): the app's late seat hand-over, the iOS
    // provider message {"action":"upstream_lease_set","upstream_lease":{...}} verbatim in
    // MSG_UPSTREAM_LEASE_SET; always answered with UPSTREAM_STATUS to replyTo.
    UPSTREAM_LEASE_SET
}

// AVPN (upstream nodes, android-ipc-contract.md sections 2-3): Bundle string keys.
const val MSG_UPSTREAM_LEASE_SET = "UPSTREAM_LEASE_SET"
const val MSG_UPSTREAM_STATUS = "UPSTREAM_STATUS"

fun <T> T.packToMessage(): Message
    where T : Enum<T>, T : IpcMessage = Message.obtain().also { it.what = ordinal }

fun <T> T.packToMessage(block: Bundle.() -> Unit): Message
    where T : Enum<T>, T : IpcMessage = packToMessage().also { it.data = Bundle().apply(block) }

inline fun <reified T> Message.extractIpcMessage(): T
    where T : Enum<T>, T : IpcMessage = IpcMessage.extractFromMessage<T>(this)
