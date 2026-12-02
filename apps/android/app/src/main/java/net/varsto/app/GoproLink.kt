// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A GoPro camera's own Wi-Fi network, for the GoPro import.
 *
 * The camera's network has no internet, so the phone joins it as a second,
 * non-default network ([WifiNetworkSpecifier], Android 10 and newer): the
 * request carries no INTERNET capability and the process is NEVER bound to
 * the network (`bindProcessToNetwork` would cut the app, and the sync, off
 * from the internet). What must reach the camera goes through a relay: a
 * server socket on 127.0.0.1 that forwards every connection through the
 * camera network's own socket factory to `10.5.5.9:8080`. The Rust service
 * (a child process of the app) is told the relay's address as the camera's
 * address (`POST /api/gopro/settings`, from the page) and talks plain HTTP to
 * it.
 *
 * A phone with a single Wi-Fi radio leaves its home network while it is on
 * the camera's; the page says so. The network is released by [disconnect]
 * (the page calls it when no job needs the camera any more, when a job
 * pauses, finishes or waits for an upload) and when the service stops.
 *
 * The camera's Wi-Fi password never leaves this class: it is kept encrypted
 * with an Android Keystore key (AES-GCM, not exportable) in the app's
 * private preferences, per network name, and is read only to join.
 */
object GoproLink {
    private const val HOST = "10.5.5.9"
    private const val PORT = 8080
    private const val PREFS = "gopro"
    private const val KEY_ALIAS = "varsto_gopro_wifi"
    private const val JOIN_TIMEOUT_MS = 60_000

    private val lock = Any()
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var relay: ServerSocket? = null
    private var ssid: String? = null

    /** Keeps the Wi-Fi radio at full speed while the camera is copied (a screen-off phone slows it down). */
    private var wifiLock: WifiManager.WifiLock? = null

    /** Joins again after a loss without the page asking, this many times in a row at most. */
    private var rejoins = 0
    private const val MAX_REJOINS = 20

    /** `idle`, `connecting`, `connected` or `failed`. */
    @Volatile private var state = "idle"
    @Volatile private var error: String? = null
    @Volatile private var baseUrl: String? = null

    /** Told after every change of state (the service posts the camera link to the sync engine). */
    @Volatile var listener: (() -> Unit)? = null

    /** The phone is on, or is joining, the camera's network: with one Wi-Fi radio it has left every other network. */
    fun joined(): Boolean = state == "connecting" || state == "connected"

    private fun changed() {
        try { listener?.invoke() } catch (e: Exception) { AppLog.d("gopro", "listener", e) }
    }

    /** Join the camera's network and start the relay; [stateJson] says how it goes. */
    fun connect(context: Context, name: String) {
        synchronized(lock) {
            if (ssid == name && (state == "connected" || state == "connecting")) return
            disconnectLocked(context)
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                fail("Joining the camera's Wi-Fi needs Android 10 or newer")
                return
            }
            val password = password(context, name)
            if (password == null) {
                fail("No Wi-Fi password is kept for $name")
                return
            }
            ssid = name
            state = "connecting"
            error = null
            changed()
            val specifier = WifiNetworkSpecifier.Builder().setSsid(name).setWpa2Passphrase(password).build()
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .setNetworkSpecifier(specifier)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    AppLog.i("gopro", "joined the camera network")
                    rejoins = 0
                    startRelay(network)
                    holdWifi(context)
                }

                override fun onUnavailable() {
                    synchronized(lock) { if (callback === this) fail("The camera's Wi-Fi was not found or the join was refused") }
                }

                override fun onLost(network: Network) {
                    AppLog.i("gopro", "left the camera network")
                    synchronized(lock) {
                        if (callback === this) {
                            stopRelay()
                            releaseWifi()
                            // Joined again at once, even when the page is in the background
                            // (the copy carries on from its part file); the page asks too
                            // while a job needs the camera.
                            state = "failed"
                            error = "The connection to the camera was lost"
                            changed()
                            if (rejoins < MAX_REJOINS) {
                                rejoins++
                                val again = this
                                Handler(Looper.getMainLooper()).postDelayed({
                                    synchronized(lock) {
                                        if (callback === again && state == "failed") connect(context, name)
                                    }
                                }, 3000)
                            }
                        }
                    }
                }
            }
            callback = cb
            try {
                context.getSystemService(ConnectivityManager::class.java).requestNetwork(request, cb, JOIN_TIMEOUT_MS)
            } catch (e: Exception) {
                AppLog.w("gopro", "requestNetwork failed", e)
                callback = null
                fail("The camera's Wi-Fi could not be requested: ${e.message}")
            }
        }
    }

    /** Release the camera's network and stop the relay. */
    fun disconnect(context: Context) {
        synchronized(lock) { disconnectLocked(context) }
    }

    fun stateJson(): String {
        val o = JSONObject()
        o.put("state", state)
        error?.let { o.put("error", it) }
        baseUrl?.let { o.put("base_url", it) }
        ssid?.let { o.put("ssid", it) }
        return o.toString()
    }

    private fun fail(why: String) {
        state = "failed"
        error = why
        AppLog.w("gopro", why)
        changed()
    }

    private fun disconnectLocked(context: Context) {
        val cb = callback
        callback = null
        if (cb != null) {
            try {
                context.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb)
            } catch (e: Exception) {
                AppLog.d("gopro", "unregister network callback", e)
            }
        }
        stopRelay()
        releaseWifi()
        ssid = null
        state = "idle"
        error = null
        changed()
    }

    private fun holdWifi(context: Context) {
        synchronized(lock) {
            if (wifiLock?.isHeld == true) return
            try {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                val l = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "varsto-gopro")
                l.setReferenceCounted(false)
                l.acquire()
                wifiLock = l
            } catch (e: Exception) {
                AppLog.d("gopro", "wifi lock", e)
            }
        }
    }

    private fun releaseWifi() {
        try { wifiLock?.let { if (it.isHeld) it.release() } } catch (e: Exception) { AppLog.d("gopro", "wifi unlock", e) }
        wifiLock = null
    }

    private fun stopRelay() {
        try { relay?.close() } catch (e: Exception) { AppLog.d("gopro", "close relay", e) }
        relay = null
        baseUrl = null
    }

    /** Forward connections on 127.0.0.1 to the camera through [network]. */
    private fun startRelay(network: Network) {
        synchronized(lock) {
            stopRelay()
            val server = try {
                ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
            } catch (e: Exception) {
                fail("The relay to the camera could not start: ${e.message}")
                return
            }
            relay = server
            baseUrl = "http://127.0.0.1:${server.localPort}"
            state = "connected"
            error = null
            changed()
            Thread({
                while (!server.isClosed) {
                    val client = try { server.accept() } catch (e: Exception) { break }
                    Thread({ forward(network, client) }, "gopro-relay").start()
                }
            }, "gopro-accept").start()
        }
    }

    private fun forward(network: Network, client: Socket) {
        var camera: Socket? = null
        try {
            val s = network.socketFactory.createSocket()
            camera = s
            s.connect(InetSocketAddress(HOST, PORT), 5000)
            val up = Thread({ pipe(client.getInputStream(), s.getOutputStream(), client, s) }, "gopro-up")
            up.start()
            pipe(s.getInputStream(), client.getOutputStream(), client, s)
            up.join(1000)
        } catch (e: Exception) {
            AppLog.d("gopro", "relay connection ended", e)
        } finally {
            try { client.close() } catch (e: Exception) { AppLog.d("gopro", "close client", e) }
            try { camera?.close() } catch (e: Exception) { AppLog.d("gopro", "close camera", e) }
        }
    }

    private fun pipe(from: InputStream, to: OutputStream, a: Socket, b: Socket) {
        val buf = ByteArray(64 * 1024)
        try {
            while (true) {
                val n = from.read(buf)
                if (n < 0) break
                to.write(buf, 0, n)
                to.flush()
            }
        } catch (e: Exception) {
            // The other side went away: both ends close below.
        }
        try { a.close() } catch (e: Exception) { AppLog.d("gopro", "close", e) }
        try { b.close() } catch (e: Exception) { AppLog.d("gopro", "close", e) }
    }

    // ----- the password, sealed by the Android Keystore ----------------------------------

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    /** Keep the camera network's password, sealed on this device only; "" forgets it. */
    fun setPassword(context: Context, name: String, password: String) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (password.isEmpty()) {
            prefs.edit().remove("pw:$name").apply()
            return
        }
        try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key())
            val sealed = c.doFinal(password.toByteArray(Charsets.UTF_8))
            val blob = Base64.encodeToString(c.iv + sealed, Base64.NO_WRAP)
            prefs.edit().putString("pw:$name", blob).apply()
        } catch (e: Exception) {
            AppLog.w("gopro", "the password could not be sealed", e)
        }
    }

    private fun password(context: Context, name: String): String? {
        val blob = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("pw:$name", null) ?: return null
        return try {
            val raw = Base64.decode(blob, Base64.NO_WRAP)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw, 0, 12))
            String(c.doFinal(raw, 12, raw.size - 12), Charsets.UTF_8)
        } catch (e: Exception) {
            AppLog.w("gopro", "the password could not be opened", e)
            null
        }
    }
}
