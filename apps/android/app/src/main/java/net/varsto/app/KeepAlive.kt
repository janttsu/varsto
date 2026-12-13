// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.content.Context
import android.os.Handler
import android.os.HandlerThread
import android.os.PowerManager
import android.os.SystemClock
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Keeps the phone awake while Varsto is actually working, and writes the
 * "last alive" line.
 *
 * Every [POLL_MS] it asks the service (`GET /api/service/busy`, answered
 * without the engine, so a long sync does not delay it) whether a sync, an
 * upload, an import or any other job runs. While one does, a partial wake
 * lock is held ([LOCK_MS] at a time, renewed at every poll, so a hung service
 * cannot hold it for longer than that); two quiet polls in a row release it.
 * An idle Varsto holds no wake lock.
 *
 * Every [BEAT_MS] it writes one INFO line (what the service is doing, whether
 * the wake lock is held, whether Android's battery optimisation exempts the
 * app) and remembers the time, so a gap in the log shows when the process was
 * frozen or killed, and the watchdog ([ServiceWatchdog]) can tell how long
 * the service was gone.
 *
 * [onCamera] is told when the phone joins or leaves a camera's Wi-Fi, so
 * that the notification can say the sync is paused.
 */
class KeepAlive(private val context: Context, private val onCamera: (Boolean) -> Unit) {
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var wake: PowerManager.WakeLock? = null
    private var quietPolls = 0
    // Wake-lock time, told to the service's counters with the next busy poll.
    private var heldFrom = 0L
    private var heldUntil = 0L
    private var heldUnsent = 0L
    private var lastBeat = 0L
    private var cameraLink = false
    private var answered = false
    private var lastJob = "unknown"

    @Synchronized
    fun start() {
        if (thread != null) return
        val t = HandlerThread("keepalive").apply { start() }
        thread = t
        val h = Handler(t.looper)
        handler = h
        h.post(object : Runnable {
            override fun run() {
                try { poll() } catch (e: Exception) { AppLog.w("keepalive", "poll failed", e) }
                handler?.postDelayed(this, POLL_MS)
            }
        })
    }

    @Synchronized
    fun stop() {
        handler?.removeCallbacksAndMessages(null)
        handler = null
        thread?.quitSafely()
        thread = null
        release("service stopped")
    }

    private fun poll() {
        var busy: Boolean? = null
        try {
            val v = ask()
            busy = v.optBoolean("busy", false)
            lastJob = if (v.isNull("job")) (if (busy) "tasks=${v.optInt("tasks")} uploads=${v.optInt("uploads")}" else "idle") else v.optString("job")
            val cam = v.optBoolean("camera_link", false)
            if (cam != cameraLink) {
                cameraLink = cam
                AppLog.i("keepalive", if (cam) "joined the camera network: sync paused" else "left the camera network: sync resumes")
                onCamera(cam)
            }
            if (!answered) AppLog.i("keepalive", "the service answers")
            answered = true
        } catch (e: Exception) {
            if (answered) AppLog.w("keepalive", "the service does not answer: ${e.message}")
            answered = false
            lastJob = "no answer"
        }
        when (busy) {
            true -> { quietPolls = 0; acquire() }
            false -> if (++quietPolls >= 2) release("idle")
            null -> Unit // unknown: neither extend nor drop the lock; it times out by itself
        }
        val now = System.currentTimeMillis()
        if (now - lastBeat >= BEAT_MS) {
            lastBeat = now
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putLong(LAST_ALIVE, now).apply()
            val exempt = try { context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName) } catch (e: Exception) { false }
            AppLog.i("keepalive", "alive: service $lastJob, wake lock ${if (wake?.isHeld == true) "held" else "off"}, battery optimisation exempt=$exempt, camera link=$cameraLink")
        }
    }

    private fun acquire() {
        val l = wake ?: context.getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "varsto:sync")
            .also { it.setReferenceCounted(false); wake = it }
        val was = l.isHeld
        countHeld()
        l.acquire(LOCK_MS)
        val now = SystemClock.elapsedRealtime()
        if (heldFrom == 0L) heldFrom = now
        heldUntil = now + LOCK_MS
        if (!was) AppLog.i("keepalive", "wake lock held: Varsto is working ($lastJob)")
    }

    private fun release(why: String) {
        val l = wake ?: return
        countHeld()
        heldFrom = 0L
        if (l.isHeld) {
            try { l.release() } catch (e: Exception) { AppLog.d("keepalive", "release", e) }
            AppLog.i("keepalive", "wake lock released: $why")
        }
    }

    /** Add the time the lock was held since the last call (it may have timed out meanwhile). */
    private fun countHeld() {
        if (heldFrom == 0L) return
        val now = SystemClock.elapsedRealtime()
        heldUnsent += (minOf(now, heldUntil) - heldFrom).coerceAtLeast(0L)
        heldFrom = if (now < heldUntil) now else 0L
    }

    private fun ask(): JSONObject {
        val url = VarstoService.serviceUrl(context.filesDir) ?: throw IllegalStateException("service not started")
        val base = url.substringBefore("/?")
        val token = url.substringAfter("token=")
        countHeld()
        val held = heldUnsent
        val c = URL("$base/api/service/busy?wake_lock_ms=$held").openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 2000
            c.readTimeout = 5000
            c.setRequestProperty("X-Varsto-Token", token)
            if (c.responseCode !in 200..299) throw IllegalStateException("HTTP ${c.responseCode}")
            val answer = JSONObject(c.inputStream.bufferedReader().use { it.readText() })
            heldUnsent -= held
            return answer
        } finally {
            c.disconnect()
        }
    }

    companion object {
        const val PREFS = "keepalive"
        const val LAST_ALIVE = "last_alive_ms"
        const val POLL_MS = 15_000L
        const val BEAT_MS = 5 * 60_000L
        /** The wake lock's own timeout: renewed at every busy poll. */
        const val LOCK_MS = 30 * 60_000L

        /** Minutes since the last "alive" line, or -1 when there never was one. */
        fun minutesSinceAlive(c: Context): Long {
            val at = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(LAST_ALIVE, 0L)
            return if (at == 0L) -1 else (System.currentTimeMillis() - at) / 60_000
        }
    }
}
