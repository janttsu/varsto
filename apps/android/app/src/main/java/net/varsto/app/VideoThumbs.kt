// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.content.Context
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Video thumbnails on the phone: the service has no ffmpeg here, so it lists
 * the videos in plain folders that have none, and this makes a frame with
 * Android's own media framework and hands it back (the service checks,
 * encrypts and stores it like any other thumbnail).
 */
class VideoThumbs(private val context: Context) {
    @Volatile private var running = false

    /** Wait between rounds: [BASE_MS] while all goes well, doubling to [MAX_MS] (one hour) after a
     *  round that failed (the service locked or busy, a storage out of reach), back at once after a good one. */
    private var delayMs = BASE_MS

    /** Per video ("folder/path"): failures in a row and when it may be tried again. */
    private val failed = HashMap<String, Pair<Int, Long>>()

    fun start() {
        if (running) return
        running = true
        Thread {
            while (running) {
                val ok = try { round() } catch (e: Exception) {
                    // Locked, starting, or offline: next round, later.
                    AppLog.d("thumbs", "video thumbnail round skipped", e)
                    false
                }
                val next = if (ok) BASE_MS else minOf(delayMs * 2, MAX_MS)
                if (next != delayMs && next > BASE_MS) AppLog.i("thumbs", "video thumbnails: next try in ${next / 60_000} min")
                delayMs = next
                var left = delayMs
                while (running && left > 0) {
                    try { Thread.sleep(minOf(left, 1000L)) } catch (e: InterruptedException) { return@Thread }
                    left -= 1000L
                }
            }
        }.apply { isDaemon = true }.start()
    }

    fun stop() { running = false }

    /** True when the round went well (nothing wanted, or everything wanted was stored or given up on for now). */
    private fun round(): Boolean {
        // The service has not written its state file yet: not a failure, look again soon.
        val url = VarstoService.serviceUrl(context.filesDir) ?: return true
        val base = url.substringBefore("/?")
        val token = url.substringAfter("token=")
        val list = JSONObject(call(base, token, "GET", "/api/thumbnails/wanted", null)).optJSONArray("videos") ?: return true
        val now = System.currentTimeMillis()
        if (failed.size > 2000) failed.clear()
        for (i in 0 until list.length()) {
            val v = list.getJSONObject(i)
            val key = "${v.optString("folder")}/${v.optString("path")}"
            val (n, retryAt) = failed[key] ?: Pair(0, 0L)
            if (now < retryAt) continue
            val jpeg = frame { it.setDataSource(v.getString("file")) }
            if (jpeg == null) {
                AppLog.w("thumbs", "no frame from ${v.optString("file")}")
                failed[key] = Pair(n + 1, now + backoff(n))
                continue
            }
            val body = JSONObject()
                .put("folder", v.getString("folder"))
                .put("path", v.getString("path"))
                .put("jpeg", Base64.encodeToString(jpeg, Base64.NO_WRAP))
            try {
                call(base, token, "POST", "/api/thumbnail", body.toString())
                failed.remove(key)
                AppLog.d("thumbs", "thumbnail stored for $key")
            } catch (e: Exception) {
                // The service refuses while the storage is out of reach (HTTP 400): this file
                // later and later, and no point trying the others in this round.
                failed[key] = Pair(n + 1, now + backoff(n))
                AppLog.w("thumbs", "thumbnail for ${v.optString("path")} not stored (attempt ${n + 1}, next in ${backoff(n) / 60_000} min)", e)
                return false
            }
        }
        return true
    }

    /** 1 min, 2, 4 ... up to an hour. */
    private fun backoff(failures: Int): Long = minOf(BASE_MS shl failures.coerceAtMost(12), MAX_MS)

    companion object {
        private const val BASE_MS = 60_000L
        private const val MAX_MS = 60 * 60_000L

        /** A small JPEG of a gallery video, for a thumbnail sent with its upload. */
        fun frameOf(context: Context, uri: android.net.Uri): ByteArray? = frame { it.setDataSource(context, uri) }

        fun base64(jpeg: ByteArray): String = Base64.encodeToString(jpeg, Base64.NO_WRAP)

    private fun frame(open: (MediaMetadataRetriever) -> Unit): ByteArray? {
        val r = MediaMetadataRetriever()
        return try {
            open(r)
            val bmp = r.getFrameAtTime(1_000_000, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                ?: r.getFrameAtTime(0) ?: return null
            val scale = 256.0 / maxOf(bmp.width, bmp.height)
            val small = if (scale < 1) Bitmap.createScaledBitmap(bmp, (bmp.width * scale).toInt().coerceAtLeast(1), (bmp.height * scale).toInt().coerceAtLeast(1), true) else bmp
            ByteArrayOutputStream().also { small.compress(Bitmap.CompressFormat.JPEG, 80, it) }.toByteArray()
        } catch (e: Exception) {
            AppLog.d("thumbs", "frame extraction failed", e)
            null
        } finally {
            try { r.release() } catch (e: Exception) { }
        }
    }
    }

    private fun call(base: String, token: String, method: String, path: String, json: String?): String {
        val c = URL(base + path).openConnection() as HttpURLConnection
        try {
            c.requestMethod = method
            c.connectTimeout = 2000
            c.readTimeout = 120_000
            c.setRequestProperty("X-Varsto-Token", token)
            if (json != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(json.toByteArray()) }
            }
            if (c.responseCode !in 200..299) {
                val why = try { c.errorStream?.bufferedReader()?.use { it.readText() }?.take(200) } catch (e: Exception) { null }
                throw IllegalStateException("HTTP ${c.responseCode}${if (why.isNullOrBlank()) "" else ": $why"}")
            }
            return c.inputStream.bufferedReader().use { it.readText() }
        } finally {
            c.disconnect()
        }
    }
}
