package org.jorgegayoso.odns

import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.util.Log
import odnsmobile.Logger
import odnsmobile.Odnsmobile
import org.json.JSONArray
import org.json.JSONObject

/**
 * A VPN that captures nothing but DNS: it routes only a fake DNS server
 * address into the tunnel, and the Go engine answers the queries that
 * arrive there through ODNS. All other traffic bypasses it. The app
 * excludes itself from its own VPN, so the engine's ODNS queries travel
 * over the real network to the network's own resolver.
 */
class OdnsVpnService : VpnService() {

    companion object {
        const val ACTION_START = "org.jorgegayoso.odns.START"
        const val ACTION_STOP = "org.jorgegayoso.odns.STOP"
        private const val TAG = "ODNS"
        private const val ZONE = "odns.jorgegayoso.com"
        private const val MTU = 4000
        private const val V4_ADDR = "10.111.222.1"
        private const val V4_DNS = "10.111.222.2"
        private const val V6_ADDR = "fd00:6f64:6e73::1"
        private const val V6_DNS = "fd00:6f64:6e73::2"

        @Volatile
        var running = false

        @Volatile
        var lastError: String? = null
    }

    private var callback: ConnectivityManager.NetworkCallback? = null

    private val connectivity: ConnectivityManager
        get() = getSystemService(ConnectivityManager::class.java)!!

    private val logger = object : Logger {
        override fun log(msg: String) {
            Log.i(TAG, msg)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopEngine()
            stopSelf()
            return START_NOT_STICKY
        }
        // ACTION_START from the app, or android.net.VpnService when the
        // system starts us as the always-on VPN.
        if (!running) {
            startEngine()
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopEngine()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopEngine()
        super.onDestroy()
    }

    private fun startEngine() {
        try {
            val root = assets.open("root.pub").bufferedReader().use { it.readText().trim() }
            val config = JSONObject()
                .put("zone", ZONE)
                .put("root_keys", JSONArray().put(root))
                .toString()
            val builder = Builder()
                .setSession("ODNS")
                .setMtu(MTU)
                .addAddress(V4_ADDR, 32)
                .addDnsServer(V4_DNS)
                .addRoute(V4_DNS, 32)
                .addAddress(V6_ADDR, 128)
                .addDnsServer(V6_DNS)
                .addRoute(V6_DNS, 128)
            builder.addDisallowedApplication(packageName)
            if (Build.VERSION.SDK_INT >= 29) {
                builder.setMetered(false)
            }
            val tunnel = builder.establish()
                ?: throw IllegalStateException("VPN permission was not granted")
            // The engine takes ownership of the descriptor and closes it
            // on stop or on a failed start.
            Odnsmobile.start(tunnel.detachFd().toLong(), config, upstreams(), logger)
            running = true
            lastError = null
            watchNetworks()
        } catch (e: Exception) {
            Log.e(TAG, "could not start", e)
            lastError = e.message ?: e.toString()
            running = false
            stopSelf()
        }
    }

    private fun stopEngine() {
        callback?.let {
            try {
                connectivity.unregisterNetworkCallback(it)
            } catch (e: Exception) {
                Log.w(TAG, "unregistering the network callback failed", e)
            }
        }
        callback = null
        Odnsmobile.stop()
        running = false
    }

    /** DNS servers of the real (non-VPN) networks, the current one first. */
    @Suppress("DEPRECATION")
    private fun upstreams(): String {
        val cm = connectivity
        val networks = ArrayList<Network>()
        // This app is excluded from its own VPN, so its active network is
        // the real one (Wi-Fi or mobile data).
        cm.activeNetwork?.let { networks.add(it) }
        networks.addAll(cm.allNetworks)
        val servers = LinkedHashSet<String>()
        for (n in networks) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val props = cm.getLinkProperties(n) ?: continue
            for (address in props.dnsServers) {
                address.hostAddress?.let { servers.add(it) }
            }
        }
        return servers.joinToString(",")
    }

    /** Follows Wi-Fi / mobile data changes and passes the new resolvers on. */
    private fun watchNetworks() {
        val cm = connectivity
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = update()
            override fun onLost(network: Network) = update()
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = update()
        }
        // The default request excludes VPNs, so only real networks report here.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        cm.registerNetworkCallback(request, cb)
        callback = cb
    }

    private fun update() {
        if (running) {
            Odnsmobile.setUpstreams(upstreams())
        }
    }
}
