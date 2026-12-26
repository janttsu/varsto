// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.graphics.drawable.Icon
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.os.Build
import android.os.Environment
import android.os.IBinder
import java.io.File
import java.util.Locale

/** Foreground service that runs the Rust `varsto service` binary shipped as a native library. */
class VarstoService : Service() {
    private var process: Process? = null
    /** Another service holds the device directory (exit 73): no new try before this. */
    @Volatile private var heldUntil = 0L
    private var camera: CameraUpload? = null
    private var conditions: Conditions? = null
    private val videoThumbs by lazy { VideoThumbs(this) }
    @Volatile private var watchingUpdates = false
    private val keepAlive by lazy {
        KeepAlive(this) { onCamera ->
            // The notification says why nothing moves while the phone is on the camera's Wi-Fi.
            showStatus(if (onCamera) localized(this).getString(R.string.camera_link_paused) else null)
        }
    }
    private val statusLock = Any()
    /** Whether the notification was posted, and with which text (null: the standing text). */
    private var statusPosted = false
    private var statusText: String? = null

    /**
     * Post the ongoing notification with [text], unless it shows that text already. Every post,
     * also of an unchanged notification, wakes the launcher's badge and a paired watch; a camera
     * scan ends with one, and scans follow every change of the network.
     */
    private fun showStatus(text: String?) {
        synchronized(statusLock) {
            if (statusPosted && statusText == text) return
            statusPosted = true
            statusText = text
        }
        getSystemService(NotificationManager::class.java).notify(1, notification(text))
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        AppLog.init(this)
        running = true
        val silent = KeepAlive.minutesSinceAlive(this)
        AppLog.i("service", "previous \"alive\" line: ${if (silent < 0) "none recorded" else "$silent min ago"}")
        ServiceWatchdog.schedule(this)
        AppLog.i("service", "VarstoService created (app ${appVersion()}, Android ${Build.VERSION.RELEASE}, API ${Build.VERSION.SDK_INT})")
    }

    private fun appVersion(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "?"
    } catch (e: Exception) {
        "?"
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        AppLog.d("service", "onStartCommand action=${intent?.action ?: "none"} startId=$startId")
        try {
            // Android 14+: the type must be declared. specialUse, not dataSync: dataSync is
            // cut off after 6 hours in 24 on Android 15+ (HANDOVER.md, Android keep-alive).
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(1, notification(null), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(1, notification(null))
            }
            synchronized(statusLock) {
                statusPosted = true
                statusText = null
            }
        } catch (e: Exception) {
            AppLog.e("service", "startForeground was refused", e)
            stopSelf()
            return START_NOT_STICKY
        }
        ServiceWatchdog.clearNotice(this)
        ensureRunning()
        // Network and battery for the service, which decides what may run now.
        val cond = conditions ?: Conditions(this).also { conditions = it }
        current = cond
        cond.start()
        // The camera link (GoproLink) pauses sync: tell the service at once, joined or let go.
        GoproLink.listener = { cond.requestPost(0) }
        keepAlive.start()
        // Camera upload lives as long as this service; the interface pokes it after a settings change.
        val cam = camera ?: CameraUpload(this) { text -> showStatus(text) }.also { camera = it }
        cam.start()
        videoThumbs.start()
        cam.requestScan(if (intent?.action == ACTION_CAMERA_SCAN) 500 else 10_000)
        watchUpdates()
        return START_STICKY
    }

    /** Every ten minutes, tells the user (once per build) of an update the service has found or prepared. */
    private fun watchUpdates() {
        if (watchingUpdates) return
        watchingUpdates = true
        Thread {
            try {
                Thread.sleep(2 * 60 * 1000L)
                while (watchingUpdates) {
                    try {
                        AppUpdater.poll(this)
                    } catch (e: Exception) {
                        AppLog.d("service", "update poll failed", e)
                    }
                    Thread.sleep(10 * 60 * 1000L)
                }
            } catch (e: InterruptedException) {
            }
        }.also { it.isDaemon = true }.start()
    }

    private fun ensureRunning() {
        process?.let { if (it.isAlive) return }
        if (System.currentTimeMillis() < heldUntil) return
        val bin = File(applicationInfo.nativeLibraryDir, "libvarsto.so")
        val home = File(filesDir, "vault")
        home.mkdirs()
        // A state file from a previous run would carry a stale token. Not while another
        // service holds the directory (heldUntil set): the file is then its own.
        if (heldUntil == 0L) File(home, "service.json").delete()
        val pb = ProcessBuilder(bin.absolutePath, "--home", home.absolutePath, "service", "run", "--port", "17891", "--interval", "300")
        // Tell the interface it runs on a phone: folders get their place without
        // asking the user for a path. "Encrypted on this phone" folders keep only
        // encrypted blocks in the app's private space; "plain files" folders go
        // under Internal storage/Varsto, which the service can write only once all
        // files access is granted.
        val root = filesDir.resolve("Varsto")
        root.mkdirs()
        pb.environment()["VARSTO_MOBILE"] = "1"
        // The installed APK: the service hashes it to know which build is installed.
        pb.environment()["VARSTO_APK_PATH"] = applicationInfo.sourceDir
        pb.environment()["VARSTO_FOLDER_ROOT"] = root.absolutePath
        pb.environment()["VARSTO_PLAIN_ROOT"] = plainRoot().absolutePath
        // Shown to the user's other devices in their device list.
        pb.environment()["VARSTO_OS"] = "Android"
        pb.environment()["VARSTO_OS_VERSION"] = android.os.Build.VERSION.RELEASE
        pb.environment()["VARSTO_DEVICE_MODEL"] = "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}"
        pb.redirectErrorStream(true)
        pb.redirectOutput(File(home, "service.log"))
        AppLog.i("service", "starting ${pb.command().joinToString(" ")}")
        val started = System.currentTimeMillis()
        process = try {
            pb.start()
        } catch (e: Exception) {
            AppLog.e("service", "could not start the service binary", e)
            throw e
        }
        // A new service process knows nothing of the phone's conditions yet.
        conditions?.requestPost(3000)
        Thread {
            val rc = process?.waitFor() ?: -1
            val secs = (System.currentTimeMillis() - started) / 1000
            // 75 = restart after a self-update; 73 = another service holds the directory, so
            // ask again slowly; otherwise wait a little before restarting.
            val delay = when (rc) { 75 -> 500L; 73 -> 60_000L; else -> 3000L }
            heldUntil = if (rc == 73) System.currentTimeMillis() + delay - 1000 else 0L
            AppLog.log(if (rc == 0 || rc == 75) AppLog.INFO else AppLog.WARN, "service",
                "service process exited with code $rc after $secs s; restarting in $delay ms", null)
            Thread.sleep(delay)
            ensureRunning()
        }.start()
    }

    private fun notification(text: String?): Notification {
        val channelId = "varsto"
        if (Build.VERSION.SDK_INT >= 26) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(channelId, "Varsto", NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, channelId)
            .setContentTitle("Varsto")
            .setContentText(text ?: localized(this).getString(R.string.service_running))
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(open)
            // "Share logs": works when the page or the service is stuck (own process, no service involved).
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_launcher_foreground),
                    localized(this).getString(R.string.share_logs_action),
                    PendingIntent.getActivity(this, 1, LogExport.intent(this), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
                ).build()
            )
            .setOngoing(true)
            .build()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        AppLog.i("service", "the app's task was removed (swiped away); the service keeps running")
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        running = false
        AppLog.i("service", "VarstoService destroyed: stopping the service process")
        watchingUpdates = false
        GoproLink.listener = null
        keepAlive.stop()
        camera?.stop()
        conditions?.stop()
        current = null
        videoThumbs.stop()
        GoproLink.disconnect(this)
        process?.destroy()
        super.onDestroy()
    }

    companion object {
        /** Start (or poke) the service to look for new photos and videos now. */
        const val ACTION_CAMERA_SCAN = "net.varsto.app.CAMERA_SCAN"

        /** Started by [ServiceWatchdog] after finding the service gone. */
        const val ACTION_WATCHDOG = "net.varsto.app.WATCHDOG"

        /** The service is created and not destroyed (this process). */
        @Volatile var running = false

        private var current: Conditions? = null

        /** Post the phone's conditions again soon (after a permission changed what they can say). */
        fun conditionsChanged() {
            current?.requestPost(500)
        }

        /** Where plain-file folders go: Internal storage/Varsto. */
        @Suppress("DEPRECATION")
        fun plainRoot(): File = File(Environment.getExternalStorageDirectory(), "Varsto")

        /** [c] in the language picked in the web UI (`ui-language` in the service home);
         *  without that choice, the system language. */
        fun localized(c: Context): Context {
            val lang = try {
                File(File(c.filesDir, "vault"), "ui-language").readText().trim()
            } catch (e: Exception) {
                return c
            }
            if (lang !in listOf("en", "fi", "sv", "da", "de", "es", "ru")) return c
            val conf = Configuration(c.resources.configuration)
            conf.setLocale(Locale.forLanguageTag(lang))
            return c.createConfigurationContext(conf)
        }

        fun serviceUrl(filesDir: File): String? {
            val f = File(File(filesDir, "vault"), "service.json")
            if (!f.exists()) return null
            val json = org.json.JSONObject(f.readText())
            return "http://127.0.0.1:${json.getInt("port")}/?token=${json.getString("token")}"
        }
    }
}
