package fulguris.focus

import android.app.Activity
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.view.Gravity
import fulguris.extensions.KDuration
import fulguris.extensions.makeSnackbar
import fulguris.view.WebPageTab

/**
 * Tracks active foreground browsing seconds for DAILY_LIMIT Focus rules
 * only while the browser activity is resumed and the device screen is interactive.
 */
class FocusUsageTracker(
    private val activity: Activity,
    private val currentTabProvider: () -> WebPageTab?
) {

    private val handler = Handler(Looper.getMainLooper())
    private var running = false
    private var warnedMinuteForKey: String? = null

    private val ticker = object : Runnable {
        override fun run() {
            if (!running) return
            try {
                if (isScreenInteractive()) {
                    val tab = currentTabProvider()
                    val url = tab?.url
                    if (!url.isNullOrBlank()) {
                        val hit = FocusManager.tickUsage(activity, url, 1)
                        if (hit != null) {
                            tab.webView?.let { webView ->
                                FocusManager.showBlockedPage(webView, url, hit)
                            }
                            activity.makeSnackbar(hit.reason, KDuration, Gravity.BOTTOM).show()
                        } else {
                            val remMin = FocusManager.getRemainingMinutesForUrl(activity, url)
                            if (remMin == 1) {
                                val warnKey = "${TrustedClock.todayDateKey()}:${tab.id}"
                                if (warnedMinuteForKey != warnKey) {
                                    warnedMinuteForKey = warnKey
                                    activity.makeSnackbar("Less than 1 minute left on this site today", KDuration, Gravity.BOTTOM).show()
                                }
                            }
                        }
                    }
                }
            } finally {
                if (running) {
                    handler.postDelayed(this, 1000L)
                }
            }
        }
    }

    fun start() {
        if (running) return
        running = true
        handler.postDelayed(ticker, 1000L)
    }

    fun stop() {
        running = false
        handler.removeCallbacks(ticker)
    }

    @Suppress("DEPRECATION")
    private fun isScreenInteractive(): Boolean {
        val pm = activity.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return true
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.KITKAT_WATCH) {
            pm.isInteractive
        } else {
            pm.isScreenOn
        }
    }
}
