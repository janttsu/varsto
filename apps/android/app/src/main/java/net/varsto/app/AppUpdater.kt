// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.content.pm.PackageInfo
import android.os.Build
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Installs the update package that the Rust service has downloaded and verified
 * (`GET /api/update/status`). The service never installs anything: it only
 * prepares `vault/exports/updates/<package>.apk` and reports its SHA-256 (taken
 * from a list signed with the release or the daily key). This object is the only
 * place that hands a package to the system's package installer, and it
 * refuses unless all of these hold:
 *
 *  - the service says the package is verified, and no sync (or other job that
 *    has the engine) is in progress; the install waits for that, up to ten minutes;
 *  - the file lies inside the service's own `exports/updates` folder;
 *  - the archive is this app's package, its version code is not lower than the
 *    installed one, and its signing certificates equal the installed app's;
 *  - its SHA-256, taken while it is copied into the install session, equals the
 *    one the service reported (a mismatch abandons the session).
 *
 * The system then checks the signature once more and, where Android allows it
 * (12+, this app being the installer of record), installs without a prompt;
 * otherwise it shows its confirmation dialog. After the install the service is
 * started again by [PackageReplacedReceiver].
 */
object AppUpdater {
    const val ACTION_INSTALL_UPDATE = "net.varsto.app.INSTALL_UPDATE"
    const val ACTION_RESULT = "net.varsto.app.UPDATE_RESULT"
    private const val CHANNEL = "varsto-updates"
    private const val NOTIFY_ID = 2
    private const val PREFS = "updater"
    private const val WAIT_FOR_IDLE_MS = 10 * 60 * 1000L

    private val installing = AtomicBoolean(false)
    @Volatile private var phase = "idle"
    @Volatile private var phaseMessage: String? = null

    private fun setPhase(p: String, message: String?) {
        phase = p
        phaseMessage = message
        AppLog.i("updater", "install: $p${if (message != null) " ($message)" else ""}")
    }

    // ----- the service ------------------------------------------------------------------------

    private fun call(context: Context, method: String, path: String, body: String? = null): JSONObject? {
        val url = try {
            VarstoService.serviceUrl(context.filesDir)
        } catch (e: Exception) {
            null
        } ?: return null
        val c = URL(url.substringBefore("/?") + path).openConnection() as HttpURLConnection
        return try {
            c.requestMethod = method
            c.connectTimeout = 2000
            c.readTimeout = 10_000
            c.setRequestProperty("X-Varsto-Token", url.substringAfter("token="))
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toByteArray()) }
            }
            val code = c.responseCode
            val text = (if (code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
            if (code in 200..299) JSONObject(text) else null
        } catch (e: Exception) {
            AppLog.d("updater", "service call $method $path failed", e)
            null
        } finally {
            c.disconnect()
        }
    }

    /** Ask the service to look for an update: action is "check", "download" or "resume". */
    fun ask(context: Context, action: String) {
        Thread {
            call(context.applicationContext, "POST", "/api/update", "{\"action\":\"$action\"}")
        }.start()
    }

    private fun serviceStatus(context: Context): JSONObject? = call(context, "GET", "/api/update/status")

    private fun busyOf(s: JSONObject): String? = if (s.isNull("busy")) null else s.optString("busy").ifEmpty { null }

    private fun updatesDir(context: Context): File = File(File(File(context.filesDir, "vault"), "exports"), "updates")

    // ----- what the page reads --------------------------------------------------------------------

    /**
     * The service's update status plus what only the shell knows: `can_install`
     * (the user allowed installs from Varsto), `blocked` (why the package cannot be
     * installed over this app, null when it can) and `install` (state and message
     * of an install under way or the last one). JSON, "{}" when the service does not answer.
     */
    fun statusJson(context: Context): String {
        val app = context.applicationContext
        val s = serviceStatus(app) ?: return JSONObject().put("service", false).toString()
        s.put("service", true)
        s.put("can_install", canInstall(app))
        val verified = s.optBoolean("verified") && !s.isNull("path")
        s.put("blocked", if (verified) blockedReason(app, s) else JSONObject.NULL)
        s.put("install", JSONObject().put("state", phase).put("message", phaseMessage ?: JSONObject.NULL))
        s.put("last_result", lastResult(app) ?: JSONObject.NULL)
        return s.toString()
    }

    private fun canInstall(context: Context): Boolean =
        Build.VERSION.SDK_INT < 26 || context.packageManager.canRequestPackageInstalls()

    // ----- the checks of the shell ---------------------------------------------------------------------

    @Suppress("DEPRECATION")
    private fun signers(info: PackageInfo?): Set<String> {
        if (info == null) return emptySet()
        val sigs = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        val md = { b: ByteArray -> MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) } }
        return sigs?.map { md(it.toByteArray()) }?.toSet() ?: emptySet()
    }

    @Suppress("DEPRECATION")
    private fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun signingFlag(): Int =
        if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES

    /**
     * Why the package at [file] must not be installed over this app: another package
     * name, an older version code, or other signing certificates. Null when it is
     * this app's own, newer or equal, and signed with the same certificate.
     */
    private fun archiveProblem(context: Context, file: File): String? {
        val pm = context.packageManager
        @Suppress("DEPRECATION")
        val archive = pm.getPackageArchiveInfo(file.path, signingFlag())
            ?: return "the package cannot be read"
        if (archive.packageName != context.packageName) return "the package is another app (${archive.packageName})"
        val installed = try {
            pm.getPackageInfo(context.packageName, signingFlag())
        } catch (e: Exception) {
            return "the installed app cannot be read"
        }
        if (versionCode(archive) < versionCode(installed)) return "older_version"
        val a = signers(archive)
        val b = signers(installed)
        if (a.isEmpty() || a != b) return "other_certificate"
        return null
    }

    private fun blockedReason(context: Context, s: JSONObject): String? {
        val file = fileOf(context, s) ?: return "no_file"
        return archiveProblem(context, file)
    }

    /** The package file the service reported, only when it lies inside `exports/updates`. */
    private fun fileOf(context: Context, s: JSONObject): File? {
        if (s.isNull("path")) return null
        val f = File(s.optString("path")).canonicalFile
        val dir = updatesDir(context).canonicalFile
        if (f.parentFile != dir || !f.isFile || !f.name.endsWith(".apk")) return null
        return f
    }

    // ----- installing ---------------------------------------------------------------------------------------

    /** Start installing the prepared package. Answers at once: {"ok":…, "state":…}; progress is in [statusJson]. */
    fun install(context: Context): String {
        val app = context.applicationContext
        if (!canInstall(app)) return reply(false, "needs_permission")
        if (!installing.compareAndSet(false, true)) return reply(false, "running")
        setPhase("starting", null)
        Thread({
            try {
                doInstall(app)
            } catch (e: Exception) {
                AppLog.e("updater", "install failed", e)
                fail(app, "error", e.message)
            } finally {
                installing.set(false)
            }
        }, "app-update").start()
        return reply(true, "started")
    }

    private fun reply(ok: Boolean, state: String): String = JSONObject().put("ok", ok).put("state", state).toString()

    private fun fail(context: Context, state: String, message: String?) {
        setPhase(state, message)
        saveResult(context, false, state, message)
    }

    private fun doInstall(context: Context) {
        var s = serviceStatus(context) ?: return fail(context, "no_service", null)
        if (!s.optBoolean("verified") || s.isNull("sha256")) return fail(context, "not_ready", null)
        // Not while a sync (or any job that has the engine) runs; wait for it.
        val deadline = System.currentTimeMillis() + WAIT_FOR_IDLE_MS
        while (busyOf(s) != null) {
            if (System.currentTimeMillis() > deadline) return fail(context, "busy", busyOf(s))
            setPhase("waiting", busyOf(s))
            Thread.sleep(5000)
            s = serviceStatus(context) ?: return fail(context, "no_service", null)
        }
        if (!s.optBoolean("verified") || s.isNull("sha256")) return fail(context, "not_ready", null)
        val file = fileOf(context, s) ?: return fail(context, "no_file", null)
        val expected = s.optString("sha256").lowercase()
        setPhase("verifying", null)
        archiveProblem(context, file)?.let { return fail(context, it, null) }

        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(context.packageName)
        params.setSize(file.length())
        if (Build.VERSION.SDK_INT >= 31) {
            // Needs UPDATE_PACKAGES_WITHOUT_USER_ACTION and this app as installer of
            // record; otherwise Android asks as for any install.
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val id = installer.createSession(params)
        val session = installer.openSession(id)
        try {
            setPhase("installing", null)
            val md = MessageDigest.getInstance("SHA-256")
            session.openWrite("base.apk", 0, file.length()).use { out ->
                file.inputStream().use { input ->
                    val buf = ByteArray(256 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        md.update(buf, 0, n)
                        out.write(buf, 0, n)
                    }
                }
                session.fsync(out)
            }
            val actual = md.digest().joinToString("") { "%02x".format(it) }
            if (actual != expected) {
                session.abandon()
                return fail(context, "sha256_mismatch", null)
            }
            val intent = Intent(context, UpdateResultReceiver::class.java).setAction(ACTION_RESULT).setPackage(context.packageName)
            // Mutable: the system adds the status and the confirmation intent as extras.
            val pending = PendingIntent.getBroadcast(
                context, id, intent,
                PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
            )
            session.commit(pending.intentSender)
        } catch (e: IOException) {
            session.abandon()
            throw e
        } finally {
            session.close()
        }
    }

    // ----- the system's answer -----------------------------------------------------------------------------

    /** The package installer reports here ([UpdateResultReceiver]). */
    fun onResult(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        AppLog.i("updater", "installer status $status ${message ?: ""}")
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                // Android wants the user's go-ahead: show its dialog from here (the app is
                // in front: the user has just tapped Install) or, failing that, from a notification.
                @Suppress("DEPRECATION")
                val confirm = if (Build.VERSION.SDK_INT >= 33) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                } ?: return
                setPhase("confirm", null)
                try {
                    context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                } catch (e: Exception) {
                    AppLog.w("updater", "the confirmation could not be shown from here", e)
                    notifyConfirm(context, confirm)
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                setPhase("done", null)
                saveResult(context, true, "done", null)
                startService(context)
            }
            else -> {
                val state = if (status == PackageInstaller.STATUS_FAILURE_ABORTED) "aborted" else "failed"
                setPhase(state, message)
                saveResult(context, false, state, message)
            }
        }
    }

    /** Start the sync service again (after an update has replaced the app). */
    fun startService(context: Context) {
        try {
            androidx.core.content.ContextCompat.startForegroundService(context, Intent(context, VarstoService::class.java))
        } catch (e: Exception) {
            // Background start refused: the next time the app is opened starts it.
            AppLog.w("updater", "the service could not be started after the update", e)
        }
    }

    private fun saveResult(context: Context, ok: Boolean, state: String, message: String?) {
        val j = JSONObject().put("ok", ok).put("state", state).put("message", message ?: JSONObject.NULL)
            .put("at", System.currentTimeMillis() / 1000)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("last_result", j.toString()).apply()
    }

    private fun lastResult(context: Context): JSONObject? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("last_result", null)?.let {
            try { JSONObject(it) } catch (e: Exception) { null }
        }

    // ----- notifications ----------------------------------------------------------------------------------------

    private fun channel(context: Context): String {
        val nm = context.getSystemService(NotificationManager::class.java)
        val name = VarstoService.localized(context).getString(R.string.update_channel_name)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, name, NotificationManager.IMPORTANCE_DEFAULT))
        return CHANNEL
    }

    private fun notifyConfirm(context: Context, confirm: Intent) {
        val res = VarstoService.localized(context)
        val open = PendingIntent.getActivity(context, 23, confirm, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(context, channel(context))
            .setContentTitle(res.getString(R.string.update_ready_title))
            .setContentText(res.getString(R.string.update_confirm_text))
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        context.getSystemService(NotificationManager::class.java).notify(NOTIFY_ID, n)
    }

    /**
     * Look at the service's status and tell the user once per build: that one is
     * downloaded and verified (with an Install button), or that one exists and is
     * waiting for a tap in Settings (metered network). Called every few minutes by [VarstoService].
     */
    fun poll(context: Context) {
        val app = context.applicationContext
        val s = serviceStatus(app) ?: return
        if (!s.optBoolean("newer") || s.isNull("available")) return
        val build = s.getJSONObject("available").optString("build")
        val ready = s.optBoolean("verified") && !s.isNull("path")
        val key = (if (ready) "ready:" else "available:") + build + ":" + s.optString("sha256")
        val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getString("notified", null) == key) return
        if (ready && blockedReason(app, s) != null) return
        prefs.edit().putString("notified", key).apply()
        val res = VarstoService.localized(app)
        val open = PendingIntent.getActivity(app, 21, Intent(app, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val b = Notification.Builder(app, channel(app))
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(open)
            .setAutoCancel(true)
        if (ready) {
            val go = Intent(app, MainActivity::class.java).setAction(ACTION_INSTALL_UPDATE)
            val install = PendingIntent.getActivity(app, 22, go, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            b.setContentTitle(res.getString(R.string.update_ready_title))
                .setContentText(res.getString(R.string.update_ready_text, build))
                .addAction(Notification.Action.Builder(null, res.getString(R.string.update_install_action), install).build())
        } else {
            b.setContentTitle(res.getString(R.string.update_available_title))
                .setContentText(res.getString(R.string.update_available_text, build))
        }
        app.getSystemService(NotificationManager::class.java).notify(NOTIFY_ID, b.build())
    }
}

/** The package installer's answer to an install session of [AppUpdater]. */
class UpdateResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == AppUpdater.ACTION_RESULT) AppUpdater.onResult(context.applicationContext, intent)
    }
}

/** After an update has replaced the app, start the sync service again. */
class PackageReplacedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) AppUpdater.startService(context.applicationContext)
    }
}
