// SPDX-License-Identifier: AGPL-3.0-only
package net.varsto.app

import android.app.Activity
import android.os.Bundle
import android.widget.Toast

/**
 * "Share logs": no screen of its own. Declared with `android:process=":logs"`, so it runs in a
 * process of its own, apart from the WebView and the service shell, and works when those hang.
 * Started from the foreground-service notification, the app shortcut and the page's button.
 */
class ShareLogsActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = applicationContext
        Thread {
            try {
                val zip = LogExport.build(app)
                runOnUiThread {
                    try {
                        LogExport.share(this, zip)
                    } catch (e: Exception) {
                        failed(e)
                    }
                    finish()
                }
            } catch (e: Exception) {
                runOnUiThread { failed(e); finish() }
            }
        }.start()
    }

    private fun failed(e: Exception) {
        val text = VarstoService.localized(this).getString(R.string.log_export_failed, e.message ?: e.javaClass.simpleName)
        Toast.makeText(this, text, Toast.LENGTH_LONG).show()
    }

    companion object {
        const val ACTION = "net.varsto.app.SHARE_LOGS"
    }
}
