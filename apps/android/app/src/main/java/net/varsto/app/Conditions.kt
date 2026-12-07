// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.PowerManager
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * The phone's network, battery and temperature, posted to the local service
 * (`POST /api/device/conditions`), which decides what may run now: records
 * always, a folder's blocks by its network rule ("Wi-Fi only" by default on a
 * phone), checks and repairs on the charger (docs/battery-and-mobile-data.md).
 *
 * Wi-Fi means a network with validated internet, so a camera's own Wi-Fi (no
 * internet) never counts. When Wi-Fi and mobile data are both up, the service is
 * pinned to the Wi-Fi: its handle is posted with the conditions (`net_handle`)
 * and the service binds its own sockets to it (the service is a child process,
 * which `bindProcessToNetwork` does not reach), so that it never silently
 * rides mobile data because Android's default network flipped. The conditions
 * describe the network the service is bound to, i.e. the transport actually
 * used. Under a VPN nothing is pinned (that would route around the VPN) and
 * the transport and the metered flag come from the network underneath; while
 * the phone is on a camera's Wi-Fi nothing is pinned either. Posted on every
 * change and every five minutes (every 15 seconds
 * while the service does not answer): the service treats conditions older than twenty
 * minutes as the worst case, and forgets them when it restarts.
 */
class Conditions(private val context: Context) {
    private val thread = HandlerThread("conditions").apply { start() }
    private val worker = Handler(thread.looper)
    private var started = false
    private var lastOk = false
    private val postTask = Runnable { postSafely() }
    private val periodic = object : Runnable {
        override fun run() {
            requestPost(0)
            worker.postDelayed(this, 5 * 60 * 1000L)
        }
    }
    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context?, i: Intent?) = requestPost(1000)
    }
    private val network = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(n: Network) = requestPost(1000)
        override fun onLost(n: Network) = requestPost(1000)
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) = requestPost(2000)
    }
    /** Every Wi-Fi network that can reach the internet, validated or not: its coming and going changes what the service is pinned to. */
    private val wifiWatch = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(n: Network) = requestPost(500)
        override fun onLost(n: Network) = requestPost(200)
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) = requestPost(500)
    }
    private var thermal: Any? = null
    /** The last Wi-Fi name read, with the network it was read on: the name is readable only while the app is shown (location permission), and stays right while the network does. */
    @Volatile private var lastSsid: Pair<Long, String>? = null
    /** Android 12+: the system's best network with validated internet that
     *  is not a VPN, i.e. the one a VPN runs over (`registerBestMatchingNetworkCallback`). */
    @Volatile private var bestCaps: NetworkCapabilities? = null
    private val best = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) {
            // Only a network that works counts (a camera's Wi-Fi never has validated internet).
            bestCaps = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) caps else null
            requestPost(2000)
        }
        override fun onLost(n: Network) {
            bestCaps = null
            requestPost(1000)
        }
    }

    fun start() {
        if (started) return
        started = true
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_POWER_CONNECTED)
            addAction(Intent.ACTION_POWER_DISCONNECTED)
            addAction(Intent.ACTION_BATTERY_LOW)
            addAction(Intent.ACTION_BATTERY_OKAY)
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
            addAction(ConnectivityManager.ACTION_RESTRICT_BACKGROUND_CHANGED)
        }
        ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        try {
            context.getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(network)
        } catch (e: Exception) {
            AppLog.w("conditions", "no network callback", e)
        }
        try {
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            context.getSystemService(ConnectivityManager::class.java).registerNetworkCallback(req, wifiWatch)
        } catch (e: Exception) {
            AppLog.w("conditions", "no wifi callback", e)
        }
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                // VALIDATED cannot be asked for here (the system refuses the request:
                // "Cannot request network with VALIDATED"), so ask for internet that is
                // not a VPN and look at VALIDATED in the callback.
                val req = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                context.getSystemService(ConnectivityManager::class.java).registerBestMatchingNetworkCallback(req, best, worker)
            } catch (e: Exception) {
                AppLog.d("conditions", "no best-network callback", e)
            }
        }
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                val pm = context.getSystemService(PowerManager::class.java)
                val l = PowerManager.OnThermalStatusChangedListener { requestPost(1000) }
                pm.addThermalStatusListener(l)
                thermal = l
            } catch (e: Exception) {
                AppLog.d("conditions", "no thermal listener", e)
            }
        }
        AppLog.i("conditions", "watching network and battery")
        worker.post(periodic)
    }

    fun stop() {
        if (!started) return
        started = false
        try { context.unregisterReceiver(receiver) } catch (e: Exception) { AppLog.d("conditions", "unregister receiver", e) }
        try { context.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(network) } catch (e: Exception) { AppLog.d("conditions", "unregister network callback", e) }
        try { context.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(wifiWatch) } catch (e: Exception) { AppLog.d("conditions", "unregister wifi callback", e) }
        if (Build.VERSION.SDK_INT >= 31) {
            try { context.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(best) } catch (e: Exception) { AppLog.d("conditions", "unregister best-network callback", e) }
        }
        if (Build.VERSION.SDK_INT >= 29) {
            (thermal as? PowerManager.OnThermalStatusChangedListener)?.let {
                try { context.getSystemService(PowerManager::class.java).removeThermalStatusListener(it) } catch (e: Exception) { AppLog.d("conditions", "remove thermal listener", e) }
            }
        }
        worker.removeCallbacksAndMessages(null)
        thread.quitSafely()
    }

    /** Post after [delayMs]; bursts of changes collapse into one post. */
    fun requestPost(delayMs: Long) {
        worker.removeCallbacks(postTask)
        worker.postDelayed(postTask, delayMs)
    }

    private fun postSafely() {
        val body = try {
            read().toString()
        } catch (e: Exception) {
            AppLog.w("conditions", "could not read the conditions", e)
            return
        }
        lastOk = try {
            post(body)
            AppLog.t("conditions", "posted $body")
            true
        } catch (e: Exception) {
            // The service is starting or restarting: try again soon.
            AppLog.d("conditions", "not posted: ${e.message}")
            false
        }
        if (!lastOk) requestPost(15_000)
    }

    /** What the service's `DeviceConditions` takes. */
    fun read(): JSONObject {
        val o = JSONObject()
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val chosen = chosen(cm)
        val caps = chosen.caps
        if (caps == null) {
            o.put("network", "none").put("metered", false)
        } else {
            val kind = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                else -> "unknown"
            }
            var unmetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            if (Build.VERSION.SDK_INT >= 30 && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_TEMPORARILY_NOT_METERED)) unmetered = true
            o.put("network", kind).put("metered", !unmetered)
            if (Build.VERSION.SDK_INT >= 28) o.put("roaming", !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING))
            if (kind == "wifi") wifiName(chosen.network)?.let { o.put("ssid", it) }
        }
        // The service binds its sockets to this network (see the class comment); none: Android routes as it likes.
        chosen.pin?.let { o.put("net_handle", it.networkHandle) }
        // Joined to a camera's Wi-Fi: the service pauses what needs another network.
        o.put("camera_link", GoproLink.joined())
        o.put("data_saver", cm.restrictBackgroundStatus == ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED)
        val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        if (battery != null) {
            o.put("charging", battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0)
            val level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
            val scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
            if (level >= 0 && scale > 0) o.put("battery_pct", (level * 100 / scale).coerceIn(0, 100))
        } else {
            o.put("charging", false)
        }
        val pm = context.getSystemService(PowerManager::class.java)
        o.put("power_save", pm.isPowerSaveMode)
        if (Build.VERSION.SDK_INT >= 29) {
            val t = when (pm.currentThermalStatus) {
                PowerManager.THERMAL_STATUS_NONE -> "none"
                PowerManager.THERMAL_STATUS_LIGHT -> "light"
                PowerManager.THERMAL_STATUS_MODERATE -> "moderate"
                PowerManager.THERMAL_STATUS_SEVERE -> "severe"
                PowerManager.THERMAL_STATUS_CRITICAL -> "critical"
                PowerManager.THERMAL_STATUS_EMERGENCY -> "emergency"
                PowerManager.THERMAL_STATUS_SHUTDOWN -> "shutdown"
                else -> null
            }
            if (t != null) o.put("thermal", t)
        }
        o.put("updated_utc", System.currentTimeMillis() / 1000)
        return o
    }

    /** The network the conditions describe: its capabilities, and [pin] when the service is to be bound to it. */
    private class Chosen(val network: Network?, val caps: NetworkCapabilities?, val pin: Network?)

    /**
     * What the service's traffic goes over. A Wi-Fi network with validated
     * internet wins over mobile data (the service is pinned to it), also when
     * Android's default network is mobile data. Not under a VPN (pinning would
     * route around it: [underlying] says what the VPN runs over) and not while
     * the phone is on a camera's Wi-Fi (the camera link joined a network of
     * its own, without internet, and the home network is gone with one radio).
     * Without a validated Wi-Fi nothing is pinned and the default network is
     * reported as it is: a folder that must stay off mobile data waits.
     */
    @Suppress("DEPRECATION")
    private fun chosen(cm: ConnectivityManager): Chosen {
        val active = cm.activeNetwork
        val activeCaps = active?.let { cm.getNetworkCapabilities(it) }
        val vpn = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        if (!vpn && !GoproLink.joined()) {
            for (n in cm.allNetworks) {
                val c = cm.getNetworkCapabilities(n) ?: continue
                if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                ) return Chosen(n, c, n)
            }
        }
        val caps = underlying(cm)
        return Chosen(if (vpn) null else active, caps, null)
    }

    /**
     * The name of the Wi-Fi [network] is on, or null when it cannot be read:
     * Android shows it to an app only with the location permission, and only
     * while the app is shown, so the name read last is kept for the network it
     * was read on. `<unknown ssid>` is Android's word for "hidden from you".
     */
    @Suppress("DEPRECATION")
    private fun wifiName(network: Network?): String? {
        val handle = network?.networkHandle
        val allowed = hasWifiNameAccess(context)
        if (allowed) {
            try {
                val raw = context.applicationContext.getSystemService(WifiManager::class.java).connectionInfo?.ssid
                val name = raw?.removeSurrounding("\"")
                if (!name.isNullOrEmpty() && name != "<unknown ssid>") {
                    if (handle != null) lastSsid = handle to name
                    return name
                }
            } catch (e: Exception) {
                AppLog.d("conditions", "wifi name", e)
            }
        }
        val kept = lastSsid
        return if (kept != null && kept.first == handle) kept.second else null
    }

    /**
     * The capabilities of the network traffic goes through: the default
     * network, or behind a VPN the network underneath it. Only a network with
     * validated internet counts, so a camera's own Wi-Fi (no internet) joined
     * beside mobile data never does: mobile data under a VPN stays mobile data.
     * Android 12+ names that network itself (the best non-VPN network with
     * validated internet, which the VPN runs over); before, Wi-Fi or Ethernet
     * with validated internet is taken first, as Android routes it.
     */
    @Suppress("DEPRECATION")
    private fun underlying(cm: ConnectivityManager): NetworkCapabilities? {
        val active = cm.activeNetwork ?: return null
        val caps = cm.getNetworkCapabilities(active) ?: return null
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return caps
        if (Build.VERSION.SDK_INT >= 31) bestCaps?.let { return it }
        val others = cm.allNetworks.mapNotNull { cm.getNetworkCapabilities(it) }.filter {
            !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }
        return others.firstOrNull { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || it.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) }
            ?: others.firstOrNull { it.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) }
            ?: caps
    }

    private fun post(body: String) {
        val url = VarstoService.serviceUrl(context.filesDir) ?: throw IllegalStateException("service not started")
        val base = url.substringBefore("/?")
        val token = url.substringAfter("token=")
        val c = URL("$base/api/device/conditions").openConnection() as HttpURLConnection
        try {
            c.requestMethod = "POST"
            c.connectTimeout = 2000
            c.readTimeout = 10_000
            c.doOutput = true
            c.setRequestProperty("X-Varsto-Token", token)
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write(body.toByteArray()) }
            val code = c.responseCode
            if (code !in 200..299) throw IllegalStateException("HTTP $code")
            c.inputStream.use { it.readBytes() }
        } finally {
            c.disconnect()
        }
    }

    companion object {
        /** Whether Android lets this app read the name of the connected Wi-Fi (the precise location permission). */
        fun hasWifiNameAccess(context: Context): Boolean =
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
    }
}
