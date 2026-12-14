package org.amnezia.vpn.util

import java.util.concurrent.ConcurrentHashMap

// AVPN AND-SW8. Main-thread mutations, concurrent reads from the rebuild worker.
// Each registration owns its link. A late death or failed send belongs only to that registration.
class ServiceClients<K : Any, V : Any>(
    private val clients: ConcurrentHashMap<K, V> = ConcurrentHashMap()
) : Map<K, V> by clients {
    private val links = mutableMapOf<K, () -> Unit>()

    fun register(key: K, client: V, unlink: () -> Unit) {
        links.put(key, unlink)?.invoke()
        clients[key] = client
    }

    fun unregister(key: K, expected: V? = null): V? {
        val current = clients[key] ?: return null
        if (expected != null && current !== expected) return null
        clients.remove(key)
        links.remove(key)?.invoke()
        return current
    }
}
