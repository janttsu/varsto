// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.Manifest
import android.content.BroadcastReceiver
import android.content.ContentUris
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.HandlerThread
import android.provider.MediaStore
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.Calendar

/**
 * Camera upload: new photos and videos in MediaStore go into one Varsto folder,
 * in YYYY/MM subfolders named after the capture date, through the local service
 * (`POST /api/upload`), so they are encrypted and pushed like any other file.
 * When the blocks go to the storages is the folder's network rule ("Sync on",
 * Wi-Fi only by default on a phone; [Conditions]): on mobile data the photos
 * are taken into the folder at once and uploaded on the next Wi-Fi.
 *
 * It runs inside [VarstoService], which is a foreground service anyway: a
 * ContentObserver on the image and video collections reacts to new items at
 * once, and power, network and a 30-minute timer retry what had to wait (vault
 * locked, not charging when asked to wait for the charger, blocks not yet
 * stored to free). WorkManager would add a second
 * scheduler next to a process that already runs for as long as Varsto syncs.
 *
 * Every uploaded item is remembered by its MediaStore id and date added in
 * `camera-upload-done.txt`, so nothing is uploaded twice, also across restarts.
 * Originals are only read, never changed or deleted.
 */
class CameraUpload(private val context: Context, private val progress: (String?) -> Unit) {
    private val thread = HandlerThread("camera-upload").apply { start() }
    private val worker = Handler(thread.looper)
    private val doneFile = File(context.filesDir, "camera-upload-done.txt")
    /** Uploads of a folder kept encrypted on the phone whose blocks could not
     *  be freed yet (not stored on a storage: waiting for Wi-Fi), "folder\tpath". */
    private val freeFile = File(context.filesDir, "camera-upload-free.txt")
    private var done: MutableSet<String>? = null
    private var started = false
    private val scanTask = Runnable { scanSafely() }
    private val periodic = object : Runnable {
        override fun run() {
            requestScan(0)
            worker.postDelayed(this, 30 * 60 * 1000L)
        }
    }
    private val observer = object : ContentObserver(worker) {
        override fun onChange(selfChange: Boolean) = requestScan(3000)
    }
    private val power = object : BroadcastReceiver() {
        override fun onReceive(c: Context?, i: Intent?) = requestScan(1000)
    }
    private val network = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) = requestScan(5000)
    }

    fun start() {
        if (started) return
        started = true
        val cr = context.contentResolver
        for (uri in collections()) cr.registerContentObserver(uri, true, observer)
        ContextCompat.registerReceiver(context, power, IntentFilter(Intent.ACTION_POWER_CONNECTED), ContextCompat.RECEIVER_NOT_EXPORTED)
        try {
            context.getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(network)
        } catch (e: Exception) {
            // Without network callbacks the timer still retries.
            AppLog.w("camera", "no network callback", e)
        }
        AppLog.i("camera", "camera upload watching MediaStore")
        worker.post(periodic)
    }

    fun stop() {
        if (!started) return
        started = false
        context.contentResolver.unregisterContentObserver(observer)
        AppLog.i("camera", "camera upload stopped")
        try { context.unregisterReceiver(power) } catch (e: Exception) { AppLog.d("camera", "unregister power receiver", e) }
        try { context.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(network) } catch (e: Exception) { AppLog.d("camera", "unregister network callback", e) }
        worker.removeCallbacksAndMessages(null)
        thread.quitSafely()
    }

    /** Scan after [delayMs]; bursts of MediaStore changes collapse into one scan. */
    fun requestScan(delayMs: Long) {
        worker.removeCallbacks(scanTask)
        worker.postDelayed(scanTask, delayMs)
    }

    private fun scanSafely() {
        try {
            scan()
        } catch (e: Stopped) {
            AppLog.d("camera", "scan stopped while waiting for Varsto")
        } catch (e: Exception) {
            AppLog.e("camera", "scan failed", e)
            setStatus("error", e.message ?: e.toString())
        } finally {
            progress(null)
        }
    }

    /** Camera upload was stopped while a scan waited for Varsto. */
    private class Stopped : RuntimeException()

    /**
     * Run a call to the service; while it answers "busy" (a sync round, trash,
     * mailbox, scrub ... has the engine) the scan is not failed: the status
     * stays "waiting" and the call is repeated after 15 s, doubling to a cap
     * of 2 min. One DEBUG line per wait, no errors.
     */
    private fun <T> whenFree(call: () -> T): T {
        var wait = BUSY_FIRST_MS
        var told = false
        while (true) {
            try {
                return call()
            } catch (e: Busy) {
                if (!told) {
                    AppLog.d("camera", "waiting for Varsto: ${e.message}")
                    told = true
                }
                setStatus("waiting", "Waiting for Varsto to finish its other work")
                if (!sleepWhileStarted(maxOf(wait, e.retryAfterMs))) throw Stopped()
                wait = minOf(wait * 2, BUSY_MAX_MS)
            }
        }
    }

    private fun sleepWhileStarted(ms: Long): Boolean {
        var left = ms
        while (left > 0) {
            if (!started) return false
            val step = minOf(left, 1000L)
            try { Thread.sleep(step) } catch (e: InterruptedException) { return false }
            left -= step
        }
        return started
    }

    private fun scan() {
        val s = Settings.load(context)
        Settings.migrate(context)
        // Uploads whose blocks could not be freed before: tried once per scan.
        if (freeFile.exists()) freeLater(null, emptyList())
        if (!s.enabled || s.folder.isEmpty()) return AppLog.t("camera", "scan: camera upload off")
        if (!hasPermission(context)) return setStatus("waiting", "Allow access to photos and videos")
        if (s.chargingOnly && !charging()) return setStatus("waiting", "Waiting for the charger")
        val items = newItems(s)
        var oldLeft = items.count { it.old }
        Settings.backfillPending(context, oldLeft)
        AppLog.d("camera", "scan: ${items.size} item(s) for folder ${s.folder} ($oldLeft from before camera upload was turned on)")
        if (items.isEmpty()) return setStatus("idle", null)
        val api = Api.connect(context) ?: return setStatus("waiting", "Waiting for the Varsto service")
        val state = JSONObject(whenFree { api.get("/api/state") })
        if (!state.optBoolean("unlocked")) return setStatus("waiting", "Waiting for Varsto to be unlocked")
        val folders = JSONArray(whenFree { api.get("/api/folders") })
        var encrypted = false
        var found = false
        for (i in 0 until folders.length()) {
            val f = folders.getJSONObject(i)
            if (f.optString("name") == s.folder && !f.isNull("path")) {
                found = true
                encrypted = !f.optBoolean("plain", true)
            }
        }
        if (!found) return setStatus("error", "Folder ${s.folder} is not on this phone")
        // Paths already in the folder, with their sizes: never overwrite a file.
        val existing = HashMap<String, Long>()
        val files = JSONArray(whenFree { api.get("/api/files?folder=" + enc(s.folder)) })
        for (i in 0 until files.length()) {
            val f = files.getJSONObject(i)
            existing[f.getString("path")] = f.optLong("size")
        }
        var uploaded = 0
        var skipped: String? = null
        val toFree = ArrayList<String>()
        for ((n, item) in items.withIndex()) {
            if (s.chargingOnly && !charging()) {
                freeLater(api, toFree)
                return setStatus("waiting", "Waiting for the charger")
            }
            progress(VarstoService.localized(context).getString(R.string.camera_uploading, n + 1, items.size, s.folder))
            if (item.old) { oldLeft--; Settings.backfillPending(context, oldLeft) }
            if (item.size > MAX_UPLOAD) {
                AppLog.w("camera", "skipped ${item.name}: ${item.size} bytes is over the upload limit")
                remember(item.key)
                skipped = "${item.name} is larger than ${MAX_UPLOAD shr 30} GiB and was skipped"
                continue
            }
            var path = item.dir + "/" + item.name
            if (existing[path] == item.size) {
                // Already there (uploaded before the list of done items was lost).
                AppLog.d("camera", "$path already in ${s.folder}")
                remember(item.key)
                continue
            }
            var k = 2
            while (existing.containsKey(path)) {
                val dot = item.name.lastIndexOf('.')
                val base = if (dot > 0) item.name.substring(0, dot) else item.name
                val ext = if (dot > 0) item.name.substring(dot) else ""
                path = "${item.dir}/$base ($k)$ext"
                k++
            }
            AppLog.i("camera", "uploading ${item.name} (${item.size} bytes) to ${s.folder}/$path")
            // A fresh stream for every try: a busy service answers before it
            // reads the file, and the upload is repeated after a wait.
            var opened = true
            val uploadPath = path
            whenFree {
                val stream = context.contentResolver.openInputStream(item.uri)
                if (stream == null) opened = false
                else stream.use { api.upload(s.folder, uploadPath, it, item.size) }
            }
            if (!opened) {
                AppLog.w("camera", "could not open ${item.name} (${item.uri})")
                continue
            }
            setStatus("idle", null) // clears a "waiting" note after a busy spell
            existing[path] = item.size
            remember(item.key)
            uploaded++
            if (item.key.startsWith("video:")) {
                // The service has no ffmpeg on a phone: the frame comes from Android.
                VideoThumbs.frameOf(context, item.uri)?.let { jpeg ->
                    try {
                        whenFree { api.post("/api/thumbnail", JSONObject().put("folder", s.folder).put("path", path)
                            .put("jpeg", VideoThumbs.base64(jpeg)).toString()) }
                    } catch (e: Stopped) {
                        throw e
                    } catch (e: Exception) {
                        AppLog.w("camera", "thumbnail for $path not stored", e)
                    }
                }
            }
            if (encrypted) {
                // Folders kept encrypted on the phone need not keep the uploaded blocks
                // once a storage has them (the service refuses otherwise, e.g. while they
                // wait for Wi-Fi: then they are freed by a later scan); the original is
                // still in the gallery.
                toFree += s.folder + "\t" + path
            }
        }
        // Once for the whole batch, not per photo.
        freeLater(api, toFree)
        Settings.recordUploads(context, uploaded)
        AppLog.i("camera", "scan done: $uploaded uploaded of ${items.size}")
        if (skipped != null) setStatus("error", skipped) else setStatus("idle", null)
    }

    /** One photo or video waiting for upload. */
    private class Item(val key: String, val uri: Uri, val name: String, val size: Long, val dir: String, val added: Long, val old: Boolean)

    private fun collections(): List<Uri> = listOf(
        MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
        MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
    )

    @Suppress("DEPRECATION")
    private fun newItems(s: Settings): List<Item> {
        val seen = loadDone()
        val out = ArrayList<Item>()
        for ((kind, uri) in listOf("image" to collections()[0], "video" to collections()[1])) {
            val cols = mutableListOf(
                MediaStore.MediaColumns._ID,
                MediaStore.MediaColumns.DISPLAY_NAME,
                MediaStore.MediaColumns.SIZE,
                MediaStore.MediaColumns.DATE_ADDED,
                MediaStore.Images.ImageColumns.DATE_TAKEN,
            )
            cols += if (Build.VERSION.SDK_INT >= 29) MediaStore.MediaColumns.RELATIVE_PATH else MediaStore.MediaColumns.DATA
            // Items from before camera upload was turned on are only wanted when the user asked
            // to back up what is already on the phone (photos and videos are chosen separately),
            // from the chosen date on (0 = everything).
            val backfill = if (kind == "image") s.backfill else s.backfillVideos
            val from = if (backfill) s.backfillSince else s.since
            var where = "${MediaStore.MediaColumns.DATE_ADDED} >= ?"
            if (Build.VERSION.SDK_INT >= 29) where += " AND ${MediaStore.MediaColumns.IS_PENDING} = 0"
            context.contentResolver.query(uri, cols.toTypedArray(), where, arrayOf(minOf(from, s.since).toString()),
                "${MediaStore.MediaColumns.DATE_ADDED} ASC")?.use { c ->
                while (c.moveToNext()) {
                    val id = c.getLong(0)
                    val added = c.getLong(3)
                    val key = "$kind:$id:$added"
                    if (key in seen) continue
                    val where5 = c.getString(5) ?: ""
                    if (!wanted(where5, s)) continue
                    val name = (c.getString(1) ?: "$id").replace('/', '_')
                    val taken = c.getLong(4).takeIf { it > 0 } ?: (added * 1000)
                    val cal = Calendar.getInstance().apply { timeInMillis = taken }
                    val dir = "%04d/%02d".format(cal.get(Calendar.YEAR), cal.get(Calendar.MONTH) + 1)
                    out += Item(key, ContentUris.withAppendedId(uri, id), name, c.getLong(2), dir, added, added < s.since)
                }
            }
        }
        // New items first, oldest first as before; the backlog after them, newest first,
        // so an interrupted first upload has already saved the most recent memories.
        return out.sortedWith(compareBy<Item> { it.old }.thenBy { if (it.old) -it.added else it.added })
    }

    /** Camera pictures (DCIM), and screenshots when asked for; other apps' images are left out. */
    private fun wanted(location: String, s: Settings): Boolean {
        val shot = location.contains("Screenshots", ignoreCase = true) || location.contains("Screen recordings", ignoreCase = true)
        if (shot) return s.screenshots
        return location.startsWith("DCIM/") || location.contains("/DCIM/")
    }

    /**
     * Free the blocks of uploads kept encrypted on the phone once a storage
     * holds them: the queue in [freeFile] and [add] ("folder\tpath" each),
     * each asked once. Kept for the next scan only when the service could not
     * be asked or said the blocks are not stored elsewhere yet (they wait
     * for Wi-Fi); any other answer (gone, deleted, no such folder) drops it.
     * At most [FREE_QUEUE_MAX] wait.
     */
    private fun freeLater(given: Api?, add: List<String>) {
        val waiting = LinkedHashSet<String>()
        if (freeFile.exists()) freeFile.forEachLine { if (it.isNotBlank()) waiting += it }
        waiting += add
        if (waiting.isEmpty()) return
        val api = given ?: Api.connect(context)
        val left = ArrayList<String>()
        for (line in waiting) {
            val parts = line.split('\t', limit = 2)
            if (parts.size != 2) continue
            if (api == null) { left += line; continue }
            try {
                api.post("/api/free", JSONObject().put("folder", parts[0]).put("path", parts[1]).toString())
            } catch (e: java.io.IOException) {
                left += line // the service did not answer: later
            } catch (e: Exception) {
                val msg = e.message ?: ""
                if (msg.contains("stored elsewhere") || msg.contains("busy") || msg.contains("locked")) left += line
                else AppLog.d("camera", "free ${parts[1]} dropped: $msg")
            }
        }
        val keep = left.takeLast(FREE_QUEUE_MAX)
        if (keep.isEmpty()) freeFile.delete() else freeFile.writeText(keep.joinToString("\n", postfix = "\n"))
    }

    private fun charging(): Boolean {
        val b = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return false
        return b.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0
    }

    private fun loadDone(): MutableSet<String> {
        done?.let { return it }
        val set = HashSet<String>()
        if (doneFile.exists()) doneFile.forEachLine { if (it.isNotBlank()) set += it.trim() }
        done = set
        return set
    }

    private fun remember(key: String) {
        loadDone() += key
        doneFile.appendText(key + "\n")
    }

    private fun setStatus(state: String, message: String?) {
        AppLog.d("camera", "status $state${if (message.isNullOrEmpty()) "" else ": $message"}")
        Settings.status(context, state, message)
    }

    /** What the user chose in the interface, kept in the app's preferences. */
    data class Settings(
        val enabled: Boolean,
        val folder: String,
        /** Upload only while charging (kept from earlier versions; the
         *  network is the folder's "Sync on" setting now). */
        val chargingOnly: Boolean,
        val screenshots: Boolean,
        /** Items added before this moment (seconds) are not "new". */
        val since: Long,
        /** Also upload photos (videos) that were on the phone before this was turned on. */
        val backfill: Boolean = false,
        val backfillVideos: Boolean = false,
        /** Backlog items added before this moment (seconds) are left out; 0 = everything. */
        val backfillSince: Long = 0,
    ) {
        companion object {
            private const val PREFS = "camera_upload"

            fun load(c: Context): Settings {
                val p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                return Settings(
                    p.getBoolean("enabled", false), p.getString("folder", "") ?: "",
                    p.getBoolean("charging_only", false),
                    p.getBoolean("screenshots", false), p.getLong("since", 0),
                    p.getBoolean("backfill", false), p.getBoolean("backfill_videos", false), p.getLong("backfill_since", 0),
                )
            }

            /** Store settings from the interface; switching on starts "new" from now. */
            fun save(c: Context, json: JSONObject) {
                val p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                val enable = json.optBoolean("enabled")
                val e = p.edit()
                if (enable && !p.getBoolean("enabled", false)) e.putLong("since", System.currentTimeMillis() / 1000)
                e.putBoolean("enabled", enable)
                    .putString("folder", json.optString("folder").trim())
                    .putBoolean("charging_only", json.optBoolean("charging_only"))
                    .putBoolean("screenshots", json.optBoolean("screenshots"))
                    .putBoolean("backfill", json.optBoolean("backfill"))
                    .putBoolean("backfill_videos", json.optBoolean("backfill_videos"))
                    .putLong("backfill_since", json.optLong("backfill_since"))
                    .putString("backfill_range", json.optString("backfill_range", "all"))
                    .apply()
            }

            /**
             * "Only on Wi-Fi" of earlier versions: the folder's network rule decides now
             * ("Sync on", Wi-Fi only by default on a phone, which is what it asked for), so
             * the switch goes. "Only while charging" stays.
             */
            fun migrate(c: Context) {
                val p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                if (!p.contains("wifi_only")) return
                AppLog.i("camera", "camera upload: the Wi-Fi switch is replaced by the folder's network rule (was wifi_only=${p.getBoolean("wifi_only", false)})")
                p.edit().remove("wifi_only").apply()
            }

            fun status(c: Context, state: String, message: String?) {
                c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                    .putString("state", state).putString("message", message ?: "")
                    .putLong("checked", System.currentTimeMillis() / 1000).apply()
            }

            /** How many items from before camera upload was turned on still wait. */
            fun backfillPending(c: Context, n: Int) {
                c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt("backfill_pending", n).apply()
            }

            fun recordUploads(c: Context, n: Int) {
                if (n == 0) return
                val p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                p.edit().putLong("uploaded", p.getLong("uploaded", 0) + n)
                    .putLong("last_upload", System.currentTimeMillis() / 1000).apply()
            }

            /** Settings and status for the interface. */
            fun json(c: Context): String {
                val p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                val s = load(c)
                return JSONObject()
                    .put("enabled", s.enabled).put("folder", s.folder)
                    .put("charging_only", s.chargingOnly)
                    .put("screenshots", s.screenshots).put("since", s.since)
                    .put("backfill", s.backfill).put("backfill_videos", s.backfillVideos)
                    .put("backfill_since", s.backfillSince).put("backfill_range", p.getString("backfill_range", "all"))
                    .put("backfill_pending", p.getInt("backfill_pending", 0))
                    .put("permission", hasPermission(c))
                    .put("state", p.getString("state", "idle")).put("message", p.getString("message", ""))
                    .put("uploaded", p.getLong("uploaded", 0)).put("last_upload", p.getLong("last_upload", 0))
                    .toString()
            }
        }
    }

    /** The service answered "busy, try again" (a job has the engine). */
    private class Busy(message: String, val retryAfterMs: Long) : IllegalStateException(message)

    /** Minimal client of the local service, with the token from its state file. */
    private class Api(private val base: String, private val token: String) {
        companion object {
            fun connect(c: Context): Api? {
                val url = VarstoService.serviceUrl(c.filesDir) ?: return null
                return Api(url.substringBefore("/?"), url.substringAfter("token="))
            }
        }

        private fun open(path: String, method: String): HttpURLConnection {
            val c = URL(base + path).openConnection() as HttpURLConnection
            c.requestMethod = method
            c.connectTimeout = 2000
            c.readTimeout = 10 * 60 * 1000
            c.setRequestProperty("X-Varsto-Token", token)
            return c
        }

        private fun finish(c: HttpURLConnection): String {
            try {
                val code = c.responseCode
                val stream = if (code in 200..299) c.inputStream else c.errorStream
                val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
                if (code !in 200..299) {
                    val msg = try { JSONObject(body).optString("error", body) } catch (e: Exception) { body }
                    // "Busy" is a wait, not a failure: the service answers 503 (with
                    // Retry-After) while a job has the engine.
                    if (code == 503 || msg.startsWith("Varsto is busy")) {
                        val after = c.getHeaderField("Retry-After")?.trim()?.toLongOrNull() ?: 0L
                        throw Busy(msg.ifEmpty { "HTTP $code" }, after * 1000L)
                    }
                    throw IllegalStateException(msg.ifEmpty { "HTTP $code" })
                }
                return body
            } finally {
                c.disconnect()
            }
        }

        fun get(path: String): String = finish(open(path, "GET"))

        fun post(path: String, json: String): String {
            val c = open(path, "POST")
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write(json.toByteArray()) }
            return finish(c)
        }

        fun upload(folder: String, path: String, input: java.io.InputStream, size: Long): String {
            val c = open("/api/upload?folder=" + enc(folder) + "&path=" + enc(path), "POST")
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/octet-stream")
            if (size > 0) c.setFixedLengthStreamingMode(size) else c.setChunkedStreamingMode(64 * 1024)
            c.outputStream.use { input.copyTo(it, 64 * 1024) }
            return finish(c)
        }
    }

    companion object {
        /** Same limit as the service's /api/upload (which streams, nothing is held in memory). */
        const val MAX_UPLOAD = 16L shl 30

        /** Wait before the first retry of a busy answer, doubling up to [BUSY_MAX_MS]. */
        const val BUSY_FIRST_MS = 15_000L
        const val BUSY_MAX_MS = 120_000L

        /** Uploads at most remembered for freeing later. */
        const val FREE_QUEUE_MAX = 5000

        private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

        /** The runtime permissions camera upload asks for on this Android version. */
        fun permissions(): Array<String> =
            if (Build.VERSION.SDK_INT >= 33) arrayOf(Manifest.permission.READ_MEDIA_IMAGES, Manifest.permission.READ_MEDIA_VIDEO)
            else arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)

        fun hasPermission(c: Context): Boolean {
            if (Build.VERSION.SDK_INT >= 30 && Environment.isExternalStorageManager()) return true
            return permissions().all { ContextCompat.checkSelfPermission(c, it) == PackageManager.PERMISSION_GRANTED }
        }
    }
}
