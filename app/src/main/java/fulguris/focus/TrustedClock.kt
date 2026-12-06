package fulguris.focus

import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import okhttp3.CacheControl
import okhttp3.OkHttpClient
import okhttp3.Request
import timber.log.Timber
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

/**
 * Anti-tamper clock anchored against HTTP server Date headers and monotonic uptime.
 * Prevents users from bypassing lock timers or schedules by changing the device clock.
 */
object TrustedClock {

    private val TIME_ENDPOINTS = listOf(
        "https://www.google.com/generate_204",
        "https://1.1.1.1/cdn-cgi/trace",
        "https://www.cloudflare.com"
    )

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .cache(null)
            .connectTimeout(3500, TimeUnit.MILLISECONDS)
            .readTimeout(3500, TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .build()
    }

    @Volatile
    private var serverEpochAtSyncMs: Long = 0L

    @Volatile
    private var elapsedAtSyncMs: Long = 0L

    @Volatile
    private var syncedThisBoot: Boolean = false

    @Volatile
    private var lastPersistedServerMs: Long = 0L

    @Volatile
    private var lastPersistedElapsedMs: Long = 0L

    @Volatile
    private var syncInFlight: Boolean = false

    fun restorePersistedAnchor(lastServerMs: Long, lastElapsedMs: Long) {
        if (lastServerMs <= 0L) return
        if (lastServerMs > lastPersistedServerMs) {
            lastPersistedServerMs = lastServerMs
            lastPersistedElapsedMs = lastElapsedMs
        }
    }

    fun getAnchorForPersistence(): Pair<Long, Long> {
        val currentNow = nowMs()
        val currentElapsed = SystemClock.elapsedRealtime()
        return if (isLockTimeVerified()) {
            currentNow to currentElapsed
        } else {
            lastPersistedServerMs to lastPersistedElapsedMs
        }
    }

    fun isLockTimeVerified(): Boolean {
        if (syncedThisBoot) return true
        val nowElapsed = SystemClock.elapsedRealtime()
        return lastPersistedServerMs > 0L &&
            lastPersistedElapsedMs > 0L &&
            nowElapsed >= lastPersistedElapsedMs
    }

    fun isSyncedFromNetwork(): Boolean = syncedThisBoot

    fun nowMs(): Long {
        val nowElapsed = SystemClock.elapsedRealtime()
        if (syncedThisBoot) {
            return serverEpochAtSyncMs + (nowElapsed - elapsedAtSyncMs).coerceAtLeast(0L)
        }
        if (lastPersistedServerMs > 0L && lastPersistedElapsedMs > 0L && nowElapsed >= lastPersistedElapsedMs) {
            return lastPersistedServerMs + (nowElapsed - lastPersistedElapsedMs)
        }
        return maxOf(lastPersistedServerMs, System.currentTimeMillis())
    }

    fun todayDateKey(): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        sdf.timeZone = TimeZone.getDefault()
        return sdf.format(nowMs())
    }

    /**
     * Bit index 0 = Sunday .. 6 = Saturday, matching java.util.Calendar.DAY_OF_WEEK - 1.
     */
    fun currentDayOfWeekBit(): Int {
        val cal = Calendar.getInstance()
        cal.timeInMillis = nowMs()
        val dayIndex = (cal.get(Calendar.DAY_OF_WEEK) - Calendar.SUNDAY).coerceIn(0, 6)
        return 1 shl dayIndex
    }

    fun currentMinuteOfDay(): Int {
        val cal = Calendar.getInstance()
        cal.timeInMillis = nowMs()
        return cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE)
    }

    fun syncFromNetworkAsync(force: Boolean = false, onSynced: (() -> Unit)? = null) {
        if (syncInFlight) return
        if (syncedThisBoot && !force) return
        syncInFlight = true
        CoroutineScope(Dispatchers.IO).launch {
            try {
                for (endpoint in TIME_ENDPOINTS) {
                    val fetchedMs = fetchHttpDateMs(endpoint)
                    if (fetchedMs != null && fetchedMs > 1_700_000_000_000L) {
                        val nowElapsed = SystemClock.elapsedRealtime()
                        serverEpochAtSyncMs = fetchedMs
                        elapsedAtSyncMs = nowElapsed
                        syncedThisBoot = true
                        lastPersistedServerMs = fetchedMs
                        lastPersistedElapsedMs = nowElapsed
                        Timber.i("TrustedClock synced from $endpoint -> $fetchedMs")
                        onSynced?.invoke()
                        break
                    }
                }
            } catch (e: Exception) {
                Timber.w(e, "TrustedClock network sync failed")
            } finally {
                syncInFlight = false
            }
        }
    }

    private fun fetchHttpDateMs(url: String): Long? {
        return try {
            val req = Request.Builder()
                .url(url)
                .head()
                .cacheControl(CacheControl.FORCE_NETWORK)
                .build()
            httpClient.newCall(req).execute().use { resp ->
                val dateHeader = resp.header("Date") ?: return null
                parseHttpDate(dateHeader)
            }
        } catch (e: Exception) {
            Timber.d("TrustedClock probe failed for $url: ${e.message}")
            null
        }
    }

    private fun parseHttpDate(header: String): Long? {
        val formats = arrayOf(
            "EEE, dd MMM yyyy HH:mm:ss z",
            "EEE, dd MMM yyyy HH:mm:ss Z"
        )
        for (pattern in formats) {
            try {
                val sdf = SimpleDateFormat(pattern, Locale.US)
                sdf.timeZone = TimeZone.getTimeZone("GMT")
                val parsed = sdf.parse(header.trim())
                if (parsed != null) return parsed.time
            } catch (_: Exception) {
            }
        }
        return null
    }
}
