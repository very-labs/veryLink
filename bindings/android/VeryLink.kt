package com.verylink.sdk

import java.util.concurrent.locks.ReentrantLock
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.withLock
import kotlin.concurrent.write

/**
 * Thread-safe Kotlin facade over `libverylink_jni.so` (C11 `libvlink_core` + `VeryPassBridge`).
 *
 * Concurrency & lifetime guarantee:
 * - One shared `ReentrantLock` per `VeryLinkNode` serializes ALL calls on the node and its child
 *   `VeryLinkSession` / `VeryLinkDataStream` handles (matching `libvlink_core`'s single-threaded model).
 * - Closing a `VeryLinkNode` cascades to invalidate all child sessions & streams under the shared lock;
 *   closing a `VeryLinkSession` cascades to invalidate all child streams (zero UAF / double-free).
 */
class VeryLinkNode private constructor(private var handle: Long) : AutoCloseable {
    internal val nodeLock = ReentrantLock()
    private val childSessions = mutableSetOf<VeryLinkSession>()

    companion object {
        init { System.loadLibrary("verylink_jni") }

        fun open(
            identityHome: String,
            identityName: String,
            bindAddr: String? = null,
            disableUdp: Boolean = false,
            lowMemoryProfile: Boolean = false
        ): VeryLinkNode {
            val h = VeryLink.nativeOpen(identityHome, identityName, bindAddr, disableUdp, lowMemoryProfile)
            require(h != 0L) { "vlink_open failed for home=$identityHome" }
            return VeryLinkNode(h)
        }
    }

    val publicKey: String
        get() = nodeLock.withLock {
            check(handle != 0L) { "VeryLinkNode is closed" }
            VeryLink.nativePublicKey(handle) ?: error("missing node public key")
        }

    fun poll(timeoutMs: Int = 10): Int = nodeLock.withLock {
        check(handle != 0L) { "VeryLinkNode is closed" }
        VeryLink.nativePoll(handle, timeoutMs.coerceIn(0, 60_000))
    }

    fun pairingText(ttlSeconds: Int = 600): String = nodeLock.withLock {
        check(handle != 0L) { "VeryLinkNode is closed" }
        VeryLink.nativePairingText(handle, ttlSeconds) ?: error("pairing text failed")
    }

    fun pairWithText(text: String): VeryLinkSession = nodeLock.withLock {
        check(handle != 0L) { "VeryLinkNode is closed" }
        val sh = VeryLink.nativePairWithText(handle, text)
        require(sh != 0L) { "pairWithText failed" }
        VeryLinkSession(this, sh).also { childSessions.add(it) }
    }

    fun dialPeer(peerId: String, host: String, port: Int, tcp: Boolean = true, timeoutMs: Int = 5000): VeryLinkSession =
        nodeLock.withLock {
            check(handle != 0L) { "VeryLinkNode is closed" }
            val sh = VeryLink.nativeDialPeer(handle, peerId, host, port, tcp, timeoutMs)
            require(sh != 0L) { "dialPeer failed for $host:$port" }
            VeryLinkSession(this, sh).also { childSessions.add(it) }
        }

    internal fun detachSessionLocked(s: VeryLinkSession) { childSessions.remove(s) }

    override fun close() {
        nodeLock.withLock {
            val h = handle
            if (h != 0L) {
                for (s in childSessions.toList()) s.closeLocked()
                childSessions.clear()
                handle = 0L
                VeryLink.nativeClose(h)
            }
        }
    }
}

class VeryLinkSession internal constructor(
    private val owner: VeryLinkNode,
    private var handle: Long
) : AutoCloseable {
    private val childStreams = mutableSetOf<VeryLinkDataStream>()

    val state: Int get() = owner.nodeLock.withLock { if (handle == 0L) 2 else VeryLink.nativeSessionState(handle) }
    val negotiatedCaps: Int get() = owner.nodeLock.withLock { if (handle == 0L) 0 else VeryLink.nativeSessionCaps(handle) }
    val peerDraining: Boolean get() = owner.nodeLock.withLock { handle != 0L && VeryLink.nativeSessionPeerDraining(handle) }

    fun sendCommand(type: Int, payload: ByteArray): Int = owner.nodeLock.withLock {
        check(handle != 0L) { "VeryLinkSession is closed" }
        VeryLink.nativeSendCommand(handle, type, payload)
    }

    fun sendFast(payload: ByteArray, telemetryLane: Boolean = false, coalesceKey: Int = 0, ttlMs: Int = 0): Int =
        owner.nodeLock.withLock {
            check(handle != 0L) { "VeryLinkSession is closed" }
            VeryLink.nativeSendFast(handle, if (telemetryLane) 1 else 0, payload, coalesceKey, ttlMs)
        }

    fun openStream(service: String): VeryLinkDataStream = owner.nodeLock.withLock {
        check(handle != 0L) { "VeryLinkSession is closed" }
        val sth = VeryLink.nativeStreamOpen(handle, service)
        require(sth != 0L) { "streamOpen failed for $service" }
        VeryLinkDataStream(owner, this, sth).also { childStreams.add(it) }
    }

    internal fun detachStreamLocked(st: VeryLinkDataStream) { childStreams.remove(st) }

    internal fun closeLocked() {
        for (st in childStreams.toList()) st.invalidateLocked()
        childStreams.clear()
        val h = handle
        if (h != 0L) {
            handle = 0L
            VeryLink.nativeSessionClose(h)
        }
    }

    override fun close() {
        owner.nodeLock.withLock {
            closeLocked()
            owner.detachSessionLocked(this)
        }
    }
}

class VeryLinkDataStream internal constructor(
    private val owner: VeryLinkNode,
    private val session: VeryLinkSession,
    private var handle: Long
) : AutoCloseable {

    fun write(data: ByteArray): Int = owner.nodeLock.withLock {
        check(handle != 0L) { "VeryLinkDataStream is closed" }
        VeryLink.nativeStreamWrite(handle, data)
    }

    fun read(outBuffer: ByteArray): Int = owner.nodeLock.withLock {
        check(handle != 0L) { "VeryLinkDataStream is closed" }
        VeryLink.nativeStreamRead(handle, outBuffer)
    }

    fun setPriority(weight: Int) = owner.nodeLock.withLock {
        if (handle != 0L) VeryLink.nativeStreamSetPriority(handle, weight)
    }

    fun abort() = owner.nodeLock.withLock {
        val h = handle
        if (h != 0L) {
            handle = 0L
            session.detachStreamLocked(this)
            VeryLink.nativeStreamAbort(h)
        }
    }

    internal fun invalidateLocked() { handle = 0L }

    override fun close() {
        owner.nodeLock.withLock {
            val h = handle
            if (h != 0L) {
                handle = 0L
                session.detachStreamLocked(this)
                VeryLink.nativeStreamClose(h)
            }
        }
    }
}

/** Dual-port QoS local loopback forwarder (parity with Apple `VeryLinkLocalForwarder`). */
class VeryLinkLocalForwarder : AutoCloseable {
    private val lock = ReentrantReadWriteLock()
    private var handle: Long = 0L

    val boundPort: Int get() = lock.read { if (handle == 0L) 0 else VeryLink.nativeForwarderBoundPort(handle) }
    val bulkPort: Int get() = lock.read { if (handle == 0L) 0 else VeryLink.nativeForwarderBulkPort(handle) }

    fun start(
        homePath: String,
        host: String,
        port: Int,
        gatewayId: String,
        service: String = "home/app/service",
        localPort: Int = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6
    ): Int = lock.write {
        stopLocked()
        val fh = VeryLink.nativeForwarderStart(homePath, host, port, gatewayId, service, localPort, maxStreams, bulkMaxStreams)
        require(fh != 0L) { "forwarder start failed for $host:$port" }
        handle = fh
        VeryLink.nativeForwarderBoundPort(fh)
    }

    fun startViaRelay(
        homePath: String,
        relayHost: String,
        relayPort: Int,
        relayId: String,
        gatewayId: String,
        entryRoute: String = "home/mobile/entry",
        service: String = "home/app/service",
        localPort: Int = 0,
        maxStreams: Int = 0,
        bulkMaxStreams: Int = 6
    ): Int = lock.write {
        stopLocked()
        val fh = VeryLink.nativeForwarderStartViaRelay(
            homePath, relayHost, relayPort, relayId, gatewayId, entryRoute, service, localPort, maxStreams, bulkMaxStreams
        )
        require(fh != 0L) { "forwarder startViaRelay failed for $relayHost:$relayPort" }
        handle = fh
        VeryLink.nativeForwarderBoundPort(fh)
    }

    fun notifyNetworkChange(forceReconnect: Boolean) = lock.read {
        if (handle != 0L) VeryLink.nativeForwarderNotifyNetwork(handle, forceReconnect)
    }

    private fun stopLocked() {
        val h = handle
        if (h != 0L) {
            handle = 0L
            VeryLink.nativeForwarderStop(h)
        }
    }

    override fun close() { lock.write { stopLocked() } }

    companion object {
        /** Concurrent racer across single-layer relay and direct/tunnel candidates (parity with Apple `startBest`). */
        fun startBest(
            homePath: String,
            gatewayId: String,
            candidates: List<VeryLinkDialCandidate>,
            service: String = "home/app/service",
            maxStreams: Int = 0,
            bulkMaxStreams: Int = 6,
            relayHeadStartMs: Long = 400L,
            healthCheck: ((boundPort: Int) -> Boolean)? = null,
            onAttempt: ((VeryLinkDialAttempt) -> Unit)? = null
        ): VeryLinkRaceWinner {
            require(candidates.isNotEmpty()) { "no dial candidates" }
            val hasRelay = candidates.any { it is VeryLinkDialCandidate.Relay }
            val won = java.util.concurrent.atomic.AtomicBoolean(false)
            val remaining = java.util.concurrent.atomic.AtomicInteger(candidates.size)
            val winnerRef = java.util.concurrent.atomic.AtomicReference<VeryLinkRaceWinner?>(null)
            val callbackLock = Any()
            val doneLatch = java.util.concurrent.CountDownLatch(1)
            val pool = java.util.concurrent.Executors.newFixedThreadPool(minOf(candidates.size, 6))
            try {
                for (cand in candidates) {
                    pool.execute {
                        try {
                            if (hasRelay && cand is VeryLinkDialCandidate.Direct && relayHeadStartMs > 0L) {
                                var slept = 0L
                                while (slept < relayHeadStartMs && !won.get()) {
                                    Thread.sleep(20L)
                                    slept += 20L
                                }
                                if (won.get()) return@execute
                            }
                            val t0 = System.nanoTime()
                            val fwd = VeryLinkLocalForwarder()
                            var handedOff = false
                            try {
                                val bound = when (cand) {
                                    is VeryLinkDialCandidate.Relay -> fwd.startViaRelay(
                                        homePath, cand.host, cand.port, cand.relayId, gatewayId,
                                        cand.entryRoute, service, 0, maxStreams, bulkMaxStreams
                                    )
                                    is VeryLinkDialCandidate.Direct -> fwd.start(
                                        homePath, cand.host, cand.port, gatewayId,
                                        service, 0, maxStreams, bulkMaxStreams
                                    )
                                }
                                if (won.get()) { fwd.close(); return@execute }
                                val ok = healthCheck?.invoke(bound) ?: true
                                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                                if (ok && won.compareAndSet(false, true)) {
                                    handedOff = true
                                    winnerRef.set(VeryLinkRaceWinner(fwd, cand, bound, fwd.bulkPort, ms))
                                    synchronized(callbackLock) { runCatching { onAttempt?.invoke(VeryLinkDialAttempt(cand.label, ms, true, null)) } }
                                    doneLatch.countDown()
                                } else {
                                    fwd.close()
                                    synchronized(callbackLock) { runCatching { onAttempt?.invoke(VeryLinkDialAttempt(cand.label, ms, false, if (ok) "lost race" else "health failed")) } }
                                }
                            } catch (t: Throwable) {
                                if (!handedOff) fwd.close()
                                val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                                synchronized(callbackLock) { runCatching { onAttempt?.invoke(VeryLinkDialAttempt(cand.label, ms, false, t.message)) } }
                            }
                        } finally {
                            if (remaining.decrementAndGet() == 0) doneLatch.countDown()
                        }
                    }
                }
                doneLatch.await()
            } finally {
                pool.shutdownNow()
            }
            return winnerRef.get() ?: error("all ${candidates.size} candidates failed")
        }

        /** Merge updated relays deduplicating/replacing by `(relayId, name)` with strict 64-hex & route checks. */
        fun mergingRelays(
            existing: List<VeryPassRelayEndpoint>,
            incoming: List<VeryPassRelayEndpoint>
        ): List<VeryPassRelayEndpoint> {
            val out = existing.toMutableList()
            for (item in incoming) {
                val validHex = item.relayId.length == 64 && item.relayId.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
                if (item.host.isEmpty() || item.port !in 1..65535 || !validHex || item.entryRoute.isEmpty()) continue
                val idx = out.indexOfFirst {
                    it.relayId.equals(item.relayId, ignoreCase = true) &&
                    it.name.equals(item.name, ignoreCase = true)
                }
                if (idx >= 0) out[idx] = item else out.add(item)
            }
            return out
        }

        /** Silent zero-biometric read-only `RELAYS` refresh using a Level 1 Data Identity. */
        fun listRelaysWithDataIdentity(
            identity: AndroidKeyStoreIdentity,
            gatewayId: String,
            host: String,
            port: Int
        ): List<VeryPassRelayEndpoint> = identity.withHome(gatewayId) { tempHome ->
            val out = mutableListOf<VeryPassRelayEndpoint>()
            for (cursor in 1..16) {
                val reply = VeryLink.nativeAdminCommand(tempHome, host, port, gatewayId, "RELAYS $cursor") ?: break
                if (reply == "END") break
                val parts = reply.split(" ")
                if (parts.size == 6 && parts[0] == "OK") {
                    val p = parts[3].toIntOrNull() ?: continue
                    out.add(VeryPassRelayEndpoint(parts[1], parts[2], p, parts[4], parts[5]))
                }
            }
            out
        }
    }
}

sealed class VeryLinkDialCandidate(val label: String) {
    class Relay(label: String, val host: String, val port: Int, val relayId: String, val entryRoute: String) : VeryLinkDialCandidate(label)
    class Direct(label: String, val host: String, val port: Int) : VeryLinkDialCandidate(label)
}

data class VeryLinkDialAttempt(val label: String, val elapsedMs: Int, val succeeded: Boolean, val error: String?)
data class VeryLinkRaceWinner(val forwarder: VeryLinkLocalForwarder, val candidate: VeryLinkDialCandidate, val boundPort: Int, val bulkPort: Int, val elapsedMs: Int)
data class VeryPassRelayEndpoint(val name: String, val host: String, val port: Int, val relayId: String, val entryRoute: String)

internal object VeryLink {
    init { System.loadLibrary("verylink_jni") }

    @JvmStatic external fun nativeOpen(home: String, name: String, bindAddr: String?, disableUdp: Boolean, lowMemory: Boolean): Long
    @JvmStatic external fun nativeClose(handle: Long)
    @JvmStatic external fun nativePublicKey(handle: Long): String?
    @JvmStatic external fun nativePoll(handle: Long, timeoutMs: Int): Int
    @JvmStatic external fun nativePairingText(handle: Long, ttlSec: Int): String?
    @JvmStatic external fun nativePairWithText(handle: Long, text: String): Long
    @JvmStatic external fun nativeDialPeer(handle: Long, peerId: String, host: String, port: Int, tcp: Boolean, timeoutMs: Int): Long

    @JvmStatic external fun nativeSessionClose(sh: Long)
    @JvmStatic external fun nativeSessionState(sh: Long): Int
    @JvmStatic external fun nativeSessionCaps(sh: Long): Int
    @JvmStatic external fun nativeSessionPeerDraining(sh: Long): Boolean
    @JvmStatic external fun nativeSendCommand(sh: Long, msgType: Int, data: ByteArray): Int
    @JvmStatic external fun nativeSendFast(sh: Long, lane: Int, data: ByteArray, coalesceKey: Int, ttlMs: Int): Int
    @JvmStatic external fun nativeStreamOpen(sh: Long, service: String): Long
    @JvmStatic external fun nativeStreamWrite(sth: Long, data: ByteArray): Int
    @JvmStatic external fun nativeStreamRead(sth: Long, outBuffer: ByteArray): Int
    @JvmStatic external fun nativeStreamSetPriority(sth: Long, weight: Int)
    @JvmStatic external fun nativeStreamAbort(sth: Long)
    @JvmStatic external fun nativeStreamClose(sth: Long)

    @JvmStatic external fun nativeForwarderStart(
        home: String, host: String, port: Int, gwId: String, svc: String,
        localPort: Int, maxStreams: Int, bulkMaxStreams: Int
    ): Long
    @JvmStatic external fun nativeForwarderStartViaRelay(
        home: String, relayHost: String, relayPort: Int, relayId: String, gwId: String,
        entryRoute: String, svc: String, localPort: Int, maxStreams: Int, bulkMaxStreams: Int
    ): Long
    @JvmStatic external fun nativeForwarderBoundPort(fh: Long): Int
    @JvmStatic external fun nativeForwarderBulkPort(fh: Long): Int
    @JvmStatic external fun nativeForwarderNotifyNetwork(fh: Long, force: Boolean)
    @JvmStatic external fun nativeForwarderStop(fh: Long)
    @JvmStatic external fun nativeAdminCommand(home: String, host: String, port: Int, gwId: String, cmd: String): String?
    @JvmStatic external fun nativeEnroll(home: String, host: String, port: Int, gwId: String, svc: String, ticket: String, pair: String): String?
}
