// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Collects Varsto's own log files straight from the vault home and hands them to the share sheet.
 *
 * This path needs no Rust service, no HTTP and no WebView, so the logs can be got out when
 * Varsto is "totally stuck". Only these go in: the files of `vault/logs` (the loggers' own
 * output, already scrubbed when written; rotated `*.log.zst` files as they are), the end of
 * `vault/service.log` and `vault/restic-run.log`, and a small `about.json`. Never a key, a vault
 * file, `passphrase.cred` or the configuration.
 */
object LogExport {
    /** The end of a large plain file that goes in, as the Rust bundle does. */
    private const val TAIL = 4L * 1024 * 1024
    private val stamp = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC)
    // Last guard for text that did not pass the Rust scrubber (service stderr, restic output).
    private val secretRes = listOf(
        Regex("(?i)(token|passphrase|password|secret)=[^&\\s]+") to "$1=[redacted]",
        Regex("(?i)(X-Varsto-Token:\\s*)\\S+") to "$1[redacted]",
        Regex("(?i)(Bearer\\s+)\\S+") to "$1[redacted]",
        Regex("\\b(vmk_|vst[12]\\.|vot1\\.)[A-Za-z0-9_.\\-]+") to "[redacted]",
    )

    /** The zip in the cache directory (always has about.json, so is never empty). */
    fun build(context: Context): File {
        val cache = context.cacheDir
        cache.listFiles { f -> f.name.startsWith("varsto-logs-") && f.name.endsWith(".zip") }?.forEach { it.delete() }
        val out = File(cache, "varsto-logs-${stamp.format(Instant.now())}.zip")
        val home = File(context.filesDir, "vault")
        val names = mutableListOf<String>()
        ZipOutputStream(out.outputStream().buffered()).use { zip ->
            val logs = File(home, "logs")
            logs.listFiles { f -> f.isFile }?.sortedBy { it.name }?.forEach { f ->
                if (f.name.endsWith(".zst")) add(zip, "varsto-logs/${f.name}", f.readBytes(), f.lastModified(), names)
                else add(zip, "varsto-logs/${f.name}", masked(tail(f)), f.lastModified(), names)
            }
            for (extra in listOf("service.log", "restic-run.log")) {
                val f = File(home, extra)
                if (f.isFile) add(zip, "varsto-logs/$extra", masked(tail(f)), f.lastModified(), names)
            }
            add(zip, "varsto-logs/about.json", about(context, names).toByteArray(), System.currentTimeMillis(), names)
        }
        return out
    }

    private fun add(zip: ZipOutputStream, name: String, data: ByteArray, mtime: Long, names: MutableList<String>) {
        try {
            val e = ZipEntry(name)
            if (mtime > 0) e.time = mtime
            zip.putNextEntry(e)
            zip.write(data)
            zip.closeEntry()
            names.add(name)
        } catch (e: Exception) {
            // A file that cannot be read is skipped; the rest still goes.
            AppLog.w("logexport", "skipped $name", e)
        }
    }

    private fun tail(f: File): ByteArray = RandomAccessFile(f, "r").use { r ->
        val len = r.length()
        val from = (len - TAIL).coerceAtLeast(0)
        r.seek(from)
        ByteArray((len - from).toInt()).also { r.readFully(it) }
    }

    private fun masked(b: ByteArray): ByteArray {
        var s = String(b, Charsets.UTF_8)
        for ((re, to) in secretRes) s = re.replace(s, to)
        return s.toByteArray(Charsets.UTF_8)
    }

    private fun about(context: Context, names: List<String>): String {
        val version = try { context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "?" } catch (e: Exception) { "?" }
        return JSONObject()
            .put("version", version)
            .put("created_utc", Instant.now().toString())
            .put("exported_by", "android app shell (no service involved)")
            .put("os", "android")
            .put("android_release", Build.VERSION.RELEASE)
            .put("android_sdk", Build.VERSION.SDK_INT)
            .put("device", "${Build.MANUFACTURER} ${Build.MODEL}")
            .put("abi", Build.SUPPORTED_ABIS.joinToString(","))
            .put("note", "Files ending in .zst are zstd-compressed (zstd -d). Look through the files before you share them: they hold file and folder names, device and storage names.")
            .put("files", org.json.JSONArray(names))
            .toString(2)
    }

    /** The share sheet for [zip]. [context] may be any context; the sheet opens in a new task. */
    fun share(context: Context, zip: File) {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", zip)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "application/zip"
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(send, VarstoService.localized(context).getString(R.string.share_with))
        chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(chooser)
    }

    /** Intent that starts the export from a notification, a shortcut or the page. */
    fun intent(context: Context): Intent =
        Intent(context, ShareLogsActivity::class.java).setAction(ShareLogsActivity.ACTION)
}
