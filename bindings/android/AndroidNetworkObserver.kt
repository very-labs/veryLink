package com.verylink.sdk

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Android parity equivalent of Apple `VeryLinkNetworkObserver` (`NWPathMonitor` responsibility chain).
 *
 * - Tracks physical non-VPN networks directly from `NetworkCallback` (never queries `cm.activeNetwork`,
 *   which would reflect an active VPN interface and trigger false `WIFI <-> OTHER` reconnect storms).
 * - Thread-safe across `ConnectivityThread` and Main thread; ignores late callbacks after `close()`.
 * - Tracks `networkHandle` so same-medium network/IP transitions emit `Action.REBIND`, while medium
 *   changes (Wi-Fi <-> Cellular) emit `Action.RECONNECT`.
 */
class AndroidNetworkObserver(context: Context, private val debounceMs: Long = 150L) : AutoCloseable {
    enum class Medium { NONE, WIFI, CELLULAR, ETHERNET, OTHER }
    enum class Action { WENT_OFFLINE, REBIND, REPROBE, RECONNECT }

    data class Snapshot(val online: Boolean, val medium: Medium, val networkHandle: Long, val generation: Long)

    fun interface HandlerCallback {
        /** Return `true` to consume the event and stop downstream handlers. */
        fun onNetworkTransition(action: Action, snapshot: Snapshot): Boolean
    }

    private val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private val handlers = CopyOnWriteArrayList<HandlerCallback>()
    private val generation = AtomicLong(0L)

    private val stateLock = Any()
    private val physicalNetworks = LinkedHashMap<Long, Medium>()
    private val vpnNetworks = HashSet<Long>()
    private val vpnFlag = AtomicBoolean(false)
    private var lastMedium = Medium.NONE
    private var lastOnline = false
    private var lastHandle = 0L
    private var pendingRunnable: Runnable? = null
    private var registered = false
    private var closed = false

    /** True when an active VPN (`TRANSPORT_VPN`) overlay is present alongside physical links. */
    val isVPNActive: Boolean get() = vpnFlag.get()

    private val vpnCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(stateLock) { if (!closed) { vpnNetworks.add(network.networkHandle); vpnFlag.set(true) } }
        }
        override fun onLost(network: Network) {
            synchronized(stateLock) {
                if (closed) return
                vpnNetworks.remove(network.networkHandle)
                vpnFlag.set(vpnNetworks.isNotEmpty())
            }
        }
    }

    companion object {
        /** Returns `true` only when a physical Wi-Fi/Ethernet NIC carries an RFC1918 private IPv4
         * (excludes cellular `rmnet*`/`ccmni*` 10.x CGNAT, VPN `tun*`/`ppp*`, and loopback). */
        fun hasPhysicalLANIPv4(): Boolean {
            val ifaces = runCatching { NetworkInterface.getNetworkInterfaces() }.getOrNull() ?: return false
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                val name = nif.name.lowercase()
                val okState = runCatching { nif.isUp && !nif.isLoopback && !nif.isVirtual }.getOrDefault(false)
                if (!okState) continue
                if (!(name.startsWith("wlan") || name.startsWith("eth") || name.startsWith("en"))) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement() as? Inet4Address ?: continue
                    val b = addr.address
                    val b0 = b[0].toInt() and 0xff
                    val b1 = b[1].toInt() and 0xff
                    if (b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)) return true
                }
            }
            return false
        }
    }

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = cm.getNetworkCapabilities(network) ?: return
            updatePhysical(network, caps)
        }
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            updatePhysical(network, caps)
        }
        override fun onLost(network: Network) {
            synchronized(stateLock) {
                if (closed) return
                physicalNetworks.remove(network.networkHandle)
                scheduleEvaluateLocked()
            }
        }
    }

    fun addHandler(cb: HandlerCallback) { handlers.add(cb) }
    fun removeHandler(cb: HandlerCallback) { handlers.remove(cb) }

    fun start() {
        synchronized(stateLock) {
            if (registered || closed) return
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(req, callback)
            val vpnReq = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            runCatching { cm.registerNetworkCallback(vpnReq, vpnCallback) }
            registered = true
        }
    }

    private fun updatePhysical(network: Network, caps: NetworkCapabilities) {
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
        val usable = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                     caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val medium = when {
            !usable -> Medium.NONE
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Medium.ETHERNET
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Medium.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Medium.CELLULAR
            else -> Medium.OTHER
        }
        synchronized(stateLock) {
            if (closed) return
            if (medium == Medium.NONE) physicalNetworks.remove(network.networkHandle)
            else physicalNetworks[network.networkHandle] = medium
            scheduleEvaluateLocked()
        }
    }

    private fun scheduleEvaluateLocked() {
        pendingRunnable?.let { mainHandler.removeCallbacks(it) }
        val r = Runnable { evaluateNow() }
        pendingRunnable = r
        mainHandler.postDelayed(r, debounceMs)
    }

    private fun evaluateNow() {
        val transition: Pair<Action, Snapshot>? = synchronized(stateLock) {
            if (closed) return
            /* Prefer ETHERNET > WIFI > CELLULAR > OTHER among live validated physical networks */
            var bestHandle = 0L
            var bestMedium = Medium.NONE
            for ((h, m) in physicalNetworks) {
                if (rank(m) > rank(bestMedium)) {
                    bestMedium = m
                    bestHandle = h
                }
            }
            val online = bestMedium != Medium.NONE
            if (online == lastOnline && bestMedium == lastMedium && bestHandle == lastHandle) {
                return@synchronized null
            }
            val action = when {
                !online -> Action.WENT_OFFLINE
                !lastOnline || bestMedium != lastMedium -> Action.RECONNECT
                else -> Action.REBIND /* Same medium, different physical network handle/roaming */
            }
            lastOnline = online
            lastMedium = bestMedium
            lastHandle = bestHandle
            action to Snapshot(online, bestMedium, bestHandle, generation.incrementAndGet())
        }
        if (transition != null) {
            val (action, snap) = transition
            for (h in handlers) {
                if (h.onNetworkTransition(action, snap)) break
            }
        }
    }

    private fun rank(m: Medium): Int = when (m) {
        Medium.ETHERNET -> 4
        Medium.WIFI -> 3
        Medium.CELLULAR -> 2
        Medium.OTHER -> 1
        Medium.NONE -> 0
    }

    override fun close() {
        synchronized(stateLock) {
            closed = true
            pendingRunnable?.let { mainHandler.removeCallbacks(it) }
            pendingRunnable = null
            if (registered) {
                runCatching { cm.unregisterNetworkCallback(callback) }
                runCatching { cm.unregisterNetworkCallback(vpnCallback) }
                registered = false
            }
            physicalNetworks.clear()
            vpnNetworks.clear()
            vpnFlag.set(false)
        }
        handlers.clear()
    }
}
