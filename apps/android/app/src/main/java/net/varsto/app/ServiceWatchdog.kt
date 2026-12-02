// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequest
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * Every 15 minutes (the shortest period WorkManager allows) checks that
 * [VarstoService] is running and starts it when it is not. Nothing else is
 * scheduled: no other periodic work, no alarms.
 *
 * A phone's vendor may stop the service (a "battery optimiser", a swiped-away
 * task) without START_STICKY bringing it back, and then sync stays stopped
 * until the app is opened. Since Android 12 an app in the background may not
 * start a foreground service unless it is exempt from battery optimisation;
 * when the start is refused a notification asks the user to tap it (that is a
 * start from the foreground). Every restart and every refusal is logged in the
 * app log with how long the service had been silent.
 */
class ServiceWatchdog(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        val c = applicationContext
        AppLog.init(c)
        if (VarstoService.running) {
            AppLog.t("watchdog", "the service is running")
            return Result.success()
        }
        val silent = KeepAlive.minutesSinceAlive(c)
        AppLog.w("watchdog", "VarstoService is not running (last alive ${if (silent < 0) "never recorded" else "$silent min ago"}); starting it")
        try {
            ContextCompat.startForegroundService(c, Intent(c, VarstoService::class.java).setAction(VarstoService.ACTION_WATCHDOG))
        } catch (e: Exception) {
            // Android 12+: not allowed from the background unless exempt from battery optimisation.
            AppLog.e("watchdog", "the service could not be started from the background", e)
            tell(c)
        }
        return Result.success()
    }

    private fun tell(c: Context) {
        try {
            val nm = c.getSystemService(NotificationManager::class.java)
            if (Build.VERSION.SDK_INT >= 26) {
                nm.createNotificationChannel(NotificationChannel(CHANNEL, "Varsto stopped", NotificationManager.IMPORTANCE_DEFAULT))
            }
            val loc = VarstoService.localized(c)
            val open = PendingIntent.getActivity(c, 2, Intent(c, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            nm.notify(
                2,
                android.app.Notification.Builder(c, CHANNEL)
                    .setContentTitle("Varsto")
                    .setContentText(loc.getString(R.string.service_stopped))
                    .setSmallIcon(R.drawable.ic_launcher_foreground)
                    .setContentIntent(open)
                    .setAutoCancel(true)
                    .build()
            )
        } catch (e: Exception) {
            AppLog.w("watchdog", "could not post the notification", e)
        }
    }

    companion object {
        private const val NAME = "varsto-watchdog"
        private const val CHANNEL = "varsto-stopped"

        /** Idempotent: an existing schedule is kept (KEEP), so it can be called at every start. */
        fun schedule(c: Context) {
            try {
                val req = PeriodicWorkRequest.Builder(ServiceWatchdog::class.java, 15, TimeUnit.MINUTES).build()
                WorkManager.getInstance(c).enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.KEEP, req)
            } catch (e: Exception) {
                AppLog.w("watchdog", "could not schedule the watchdog", e)
            }
        }

        /** The user opened the app or the notification: it is running, take the "stopped" note away. */
        fun clearNotice(c: Context) {
            try { c.getSystemService(NotificationManager::class.java).cancel(2) } catch (e: Exception) { }
        }
    }
}
