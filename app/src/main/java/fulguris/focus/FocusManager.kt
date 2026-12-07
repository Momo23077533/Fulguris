package fulguris.focus

import android.content.Context
import android.net.Uri
import android.webkit.WebResourceResponse
import android.webkit.WebView
import fulguris.utils.isAppScheme
import fulguris.utils.isSpecialUrl
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

data class FocusBlockResult(
    val title: String,
    val reason: String,
    val detail: String
)

/**
 * Coordinates Focus Mode rules, Shorts/Reels blockers, daily usage quotas,
 * schedules, strict locks, and 3-copy encrypted hidden storage.
 */
object FocusManager {

    private val lock = Any()

    @Volatile
    private var loaded = false

    @Volatile
    private var loadedWithExternalAccess = false

    @Volatile
    private var config: FocusConfig = FocusConfig()

    @Volatile
    private var compiledWildcards: Map<String, Regex> = emptyMap()

    @Volatile
    private var lastQuotaFlushElapsedMs: Long = 0L

    fun ensureLoaded(context: Context) {
        val hasPerm = FocusStorage.hasAllFilesPermission(context)
        if (loaded && (!hasPerm || loadedWithExternalAccess)) {
            return
        }
        synchronized(lock) {
            val permNow = FocusStorage.hasAllFilesPermission(context)
            if (loaded && (!permNow || loadedWithExternalAccess)) {
                return
            }
            val loadedCfg = FocusStorage.loadAndHeal(context)
            config = loadedCfg
            loadedWithExternalAccess = permNow
            loaded = true
            rebuildCompiledPatterns()
            TrustedClock.restorePersistedAnchor(loadedCfg.lastServerTimeMs, loadedCfg.lastElapsedMs)
            TrustedClock.syncFromNetworkAsync {
                persistServerClockAnchor(context)
            }
        }
    }

    fun reloadFromStorage(context: Context) {
        synchronized(lock) {
            loaded = false
            loadedWithExternalAccess = false
        }
        ensureLoaded(context)
    }

    private fun persistServerClockAnchor(context: Context) {
        synchronized(lock) {
            if (!FocusStorage.hasAllFilesPermission(context)) return
            val (srv, elap) = TrustedClock.getAnchorForPersistence()
            if (srv <= 0L) return
            val updated = config.copy(
                lastServerTimeMs = srv,
                lastElapsedMs = elap
            )
            config = updated
            FocusStorage.saveAll(context, updated)
        }
    }

    private fun saveConfigLocked(context: Context, updated: FocusConfig) {
        val (srv, elap) = TrustedClock.getAnchorForPersistence()
        val withBump = updated.copy(
            revision = maxOf(config.revision + 1L, updated.revision),
            updatedAtMs = TrustedClock.nowMs(),
            lastServerTimeMs = if (srv > 0L) srv else updated.lastServerTimeMs,
            lastElapsedMs = if (elap > 0L) elap else updated.lastElapsedMs
        )
        config = withBump
        rebuildCompiledPatterns()
        FocusStorage.saveAll(context, withBump)
    }

    private fun rebuildCompiledPatterns() {
        val map = HashMap<String, Regex>()
        for (rule in config.rules) {
            val norm = normalizePattern(rule.pattern)
            if (norm.contains("*")) {
                map[rule.id] = wildcardToRegex(norm)
            }
        }
        compiledWildcards = map
    }

    fun getConfig(context: Context): FocusConfig {
        ensureLoaded(context)
        return config
    }

    fun isLocked(context: Context): Boolean {
        ensureLoaded(context)
        synchronized(lock) {
            val current = config
            return when (current.lockMode) {
                FocusLockMode.NONE -> false
                FocusLockMode.TIMER -> {
                    if (!TrustedClock.isLockTimeVerified()) {
                        true // Fail-closed until online/monotonic clock verifies
                    } else if (TrustedClock.nowMs() >= current.lockUntilMs) {
                        saveConfigLocked(
                            context,
                            current.copy(lockMode = FocusLockMode.NONE, lockUntilMs = 0L)
                        )
                        false
                    } else {
                        true
                    }
                }
                FocusLockMode.CHALLENGE, FocusLockMode.PIN -> true
            }
        }
    }

    fun getRemainingLockMs(context: Context): Long {
        ensureLoaded(context)
        val current = config
        if (current.lockMode != FocusLockMode.TIMER) return 0L
        if (!TrustedClock.isLockTimeVerified()) return -1L
        return (current.lockUntilMs - TrustedClock.nowMs()).coerceAtLeast(0L)
    }

    fun lockWithTimer(context: Context, durationMs: Long): Boolean {
        if (durationMs <= 0L) return false
        ensureLoaded(context)
        synchronized(lock) {
            val current = config
            val newUntil = TrustedClock.nowMs() + durationMs
            // If already timer-locked, only allow extending the lock
            if (current.lockMode == FocusLockMode.TIMER && newUntil < current.lockUntilMs) {
                return false
            }
            if (current.lockMode == FocusLockMode.PIN || current.lockMode == FocusLockMode.CHALLENGE) {
                return false
            }
            saveConfigLocked(
                context,
                current.copy(lockMode = FocusLockMode.TIMER, lockUntilMs = newUntil)
            )
            return true
        }
    }
    fun lockWithChallenge(context: Context): Boolean {
        ensureLoaded(context)
        synchronized(lock) {
            val current = config
            if (current.lockMode != FocusLockMode.NONE) return false
            saveConfigLocked(context, current.copy(lockMode = FocusLockMode.CHALLENGE))
            return true
        }
    }

    fun lockWithPin(context: Context, pin: String): Boolean {
        if (pin.length < 4) return false
        ensureLoaded(context)
        synchronized(lock) {
            val current = config
            if (current.lockMode != FocusLockMode.NONE) return false
            saveConfigLocked(
                context,
                current.copy(lockMode = FocusLockMode.PIN, pinHash = sha256(pin))
            )
            return true
        }
    }

    fun unlockWithChallenge(context: Context): Boolean {
        ensureLoaded(context)
        synchronized(lock) {
            val current = config
            if (current.lockMode != FocusLockMode.CHALLENGE) return false
            saveConfigLocked(context, current.copy(lockMode = FocusLockMode.NONE))
            return true
        }
    }

    fun unlockWithPin(context: Context, pin: String): Boolean {
        ensureLoaded(context)
        synchronized(lock) {
            val current = config
            if (current.lockMode != FocusLockMode.PIN) return false
            if (sha256(pin) != current.pinHash) return false
            saveConfigLocked(context, current.copy(lockMode = FocusLockMode.NONE, pinHash = ""))
            return true
        }
    }

    fun setShortsConfig(context: Context, newShorts: ShortsConfig): Boolean {
        ensureLoaded(context)
        synchronized(lock) {
            val old = config.shorts
            if (isLockedInternal()) {
                // While locked, user can turn blockers ON, never OFF
                val weakened = (old.blockYoutubeShorts && !newShorts.blockYoutubeShorts) ||
                    (old.blockInstagramReels && !newShorts.blockInstagramReels) ||
                    (old.blockFacebookReels && !newShorts.blockFacebookReels) ||
                    (old.blockTiktok && !newShorts.blockTiktok)
                if (weakened) return false
            }
            saveConfigLocked(context, config.copy(shorts = newShorts))
            return true
        }
    }

    fun addOrUpdateRule(context: Context, rule: FocusRule): Boolean {
        val cleanPattern = normalizePattern(rule.pattern)
        if (cleanPattern.isEmpty()) return false
        ensureLoaded(context)
        synchronized(lock) {
            val current = config
            val existingIdx = current.rules.indexOfFirst { it.id == rule.id }
            val normalizedRule = rule.copy(pattern = cleanPattern)

            if (existingIdx >= 0) {
                val old = current.rules[existingIdx]
                if (isLockedInternal()) {
                    // Only allow tightening while locked (no disabling, no increasing daily limit)
                    if (!normalizedRule.enabled && old.enabled) return false
                    if (old.mode == FocusRuleMode.ALWAYS_BLOCK && normalizedRule.mode != FocusRuleMode.ALWAYS_BLOCK) return false
                    if (old.mode == FocusRuleMode.DAILY_LIMIT &&
                        normalizedRule.mode == FocusRuleMode.DAILY_LIMIT &&
                        normalizedRule.dailyLimitMinutes > old.dailyLimitMinutes
                    ) {
                        return false
                    }
                    if (normalizedRule.pattern != old.pattern) return false
                }
                val mutable = current.rules.toMutableList()
                mutable[existingIdx] = normalizedRule
                saveConfigLocked(context, current.copy(rules = mutable))
                return true
            } else {
                val duplicate = current.rules.any { normalizePattern(it.pattern) == cleanPattern && it.mode == normalizedRule.mode }
                if (duplicate) return false
                val mutable = current.rules.toMutableList()
                mutable.add(normalizedRule)
                saveConfigLocked(context, current.copy(rules = mutable))
                return true
            }
        }
    }

    fun deleteRule(context: Context, ruleId: String): Boolean {
        ensureLoaded(context)
        synchronized(lock) {
            if (isLockedInternal()) return false
            val mutable = config.rules.filterNot { it.id == ruleId }
            if (mutable.size == config.rules.size) return false
            saveConfigLocked(context, config.copy(rules = mutable))
            return true
        }
    }

    private fun isLockedInternal(): Boolean {
        val current = config
        return when (current.lockMode) {
            FocusLockMode.NONE -> false
            FocusLockMode.TIMER -> {
                !TrustedClock.isLockTimeVerified() || TrustedClock.nowMs() < current.lockUntilMs
            }
            FocusLockMode.CHALLENGE, FocusLockMode.PIN -> true
        }
    }

    fun checkBlocked(context: Context, rawUrl: String?): FocusBlockResult? {
        if (rawUrl.isNullOrBlank()) return null
        if (rawUrl.isSpecialUrl() || rawUrl.isAppScheme()) return null
        if (rawUrl.startsWith("data:", ignoreCase = true) || rawUrl.startsWith("javascript:", ignoreCase = true)) {
            return null
        }

        ensureLoaded(context)

        val uri = try {
            Uri.parse(rawUrl)
        } catch (_: Exception) {
            return null
        }

        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        val path = uri.encodedPath?.takeIf { it.isNotEmpty() }?.lowercase() ?: "/"
        val query = (uri.encodedQuery ?: "").lowercase()
        val current = config

        // 1. Dedicated Shorts & Reels Blocker
        val shorts = current.shorts
        if (shorts.blockYoutubeShorts &&
            hostMatches(host, "youtube.com") &&
            (path == "/shorts" || path.startsWith("/shorts/"))
        ) {
            return FocusBlockResult(
                title = "Shorts Blocked",
                reason = "YouTube Shorts Blocker is active",
                detail = "youtube.com/shorts"
            )
        }
        if (shorts.blockInstagramReels &&
            hostMatches(host, "instagram.com") &&
            (path == "/reels" || path.startsWith("/reels/") || path == "/reel" || path.startsWith("/reel/"))
        ) {
            return FocusBlockResult(
                title = "Reels Blocked",
                reason = "Instagram Reels Blocker is active",
                detail = "instagram.com/reels"
            )
        }

        if (shorts.blockFacebookReels &&
            (hostMatches(host, "facebook.com") || hostMatches(host, "fb.watch")) &&
            (path == "/reel" || path.startsWith("/reel/") || path == "/reels" || path.startsWith("/reels/"))
        ) {
            return FocusBlockResult(
                title = "Reels Blocked",
                reason = "Facebook Reels Blocker is active",
                detail = "facebook.com/reels"
            )
        }

        if (shorts.blockTiktok && hostMatches(host, "tiktok.com")) {
            return FocusBlockResult(
                title = "TikTok Blocked",
                reason = "TikTok Blocker is active",
                detail = "tiktok.com"
            )
        }

        // 2. Focus Site Rules
        val todayKey = TrustedClock.todayDateKey()
        val dayBit = TrustedClock.currentDayOfWeekBit()
        val minuteOfDay = TrustedClock.currentMinuteOfDay()

        for (rule in current.rules) {
            if (!rule.enabled) continue
            if (!matchesRule(rawUrl, host, path, query, rule)) continue

            when (rule.mode) {
                FocusRuleMode.ALWAYS_BLOCK -> {
                    return FocusBlockResult(
                        title = "Blocked by Focus Mode",
                        reason = "Blocked site rule: ${rule.pattern}",
                        detail = rule.pattern
                    )
                }
                FocusRuleMode.SCHEDULE -> {
                    if (isScheduleActive(rule, dayBit, minuteOfDay)) {
                        return FocusBlockResult(
                            title = "Blocked by Focus Schedule",
                            reason = "Active schedule (${formatMinutes(rule.scheduleStartMinute)} - ${formatMinutes(rule.scheduleEndMinute)})",
                            detail = rule.pattern
                        )
                    }
                }
                FocusRuleMode.DAILY_LIMIT -> {
                    val used = if (rule.lastUsageDateKey == todayKey) rule.usedSecondsToday else 0
                    if (used >= rule.dailyLimitMinutes * 60) {
                        return FocusBlockResult(
                            title = "Daily Limit Reached",
                            reason = "Daily limit of ${rule.dailyLimitMinutes} min reached for ${rule.pattern}",
                            detail = "${used / 60}m / ${rule.dailyLimitMinutes}m used today"
                        )
                    }
                }
            }
        }

        return null
    }

    /**
     * Increments usage for any matching DAILY_LIMIT rule by [deltaSec] when active in foreground.
     * Returns a [FocusBlockResult] immediately if a daily quota just ran out.
     */
    fun tickUsage(context: Context, rawUrl: String?, deltaSec: Int = 1): FocusBlockResult? {
        if (rawUrl.isNullOrBlank() || deltaSec <= 0) return null
        if (rawUrl.isSpecialUrl() || rawUrl.isAppScheme()) return null
        ensureLoaded(context)

        val uri = try {
            Uri.parse(rawUrl)
        } catch (_: Exception) {
            return null
        }
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        val path = uri.encodedPath?.takeIf { it.isNotEmpty() }?.lowercase() ?: "/"
        val query = (uri.encodedQuery ?: "").lowercase()
        val todayKey = TrustedClock.todayDateKey()

        synchronized(lock) {
            var changed = false
            var triggered: FocusBlockResult? = null
            val mutable = config.rules.map { rule ->
                if (!rule.enabled || rule.mode != FocusRuleMode.DAILY_LIMIT) {
                    rule
                } else if (!matchesRule(rawUrl, host, path, query, rule)) {
                    rule
                } else {
                    changed = true
                    val prevUsed = if (rule.lastUsageDateKey == todayKey) rule.usedSecondsToday else 0
                    val nextUsed = prevUsed + deltaSec
                    val limitSec = rule.dailyLimitMinutes * 60
                    if (nextUsed >= limitSec && triggered == null) {
                        triggered = FocusBlockResult(
                            title = "Daily Limit Reached",
                            reason = "Daily limit of ${rule.dailyLimitMinutes} min reached for ${rule.pattern}",
                            detail = "${nextUsed / 60}m / ${rule.dailyLimitMinutes}m used today"
                        )
                    }
                    rule.copy(usedSecondsToday = nextUsed, lastUsageDateKey = todayKey)
                }
            }

            if (changed) {
                val updated = config.copy(rules = mutable)
                config = updated
                val nowElapsed = android.os.SystemClock.elapsedRealtime()
                if (triggered != null || nowElapsed - lastQuotaFlushElapsedMs >= 10_000L) {
                    lastQuotaFlushElapsedMs = nowElapsed
                    saveConfigLocked(context, updated)
                }
            }
            return triggered
        }
    }

    fun getRemainingMinutesForUrl(context: Context, rawUrl: String?): Int? {
        if (rawUrl.isNullOrBlank()) return null
        ensureLoaded(context)
        val uri = try {
            Uri.parse(rawUrl)
        } catch (_: Exception) {
            return null
        }
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        val path = uri.encodedPath?.takeIf { it.isNotEmpty() }?.lowercase() ?: "/"
        val query = (uri.encodedQuery ?: "").lowercase()
        val todayKey = TrustedClock.todayDateKey()

        var minRemaining: Int? = null
        for (rule in config.rules) {
            if (!rule.enabled || rule.mode != FocusRuleMode.DAILY_LIMIT) continue
            if (!matchesRule(rawUrl, host, path, query, rule)) continue
            val used = if (rule.lastUsageDateKey == todayKey) rule.usedSecondsToday else 0
            val remSec = (rule.dailyLimitMinutes * 60 - used).coerceAtLeast(0)
            val remMin = (remSec + 59) / 60
            if (minRemaining == null || remMin < minRemaining) {
                minRemaining = remMin
            }
        }
        return minRemaining
    }
    fun getShortsInjectionJs(context: Context, rawUrl: String?): String? {
        if (rawUrl.isNullOrBlank()) return null
        ensureLoaded(context)
        val uri = try {
            Uri.parse(rawUrl)
        } catch (_: Exception) {
            return null
        }
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        val shorts = config.shorts

        return when {
            shorts.blockYoutubeShorts && hostMatches(host, "youtube.com") -> {
                """
                (function() {
                    if (!document.getElementById('fg-shorts-style')) {
                        var st = document.createElement('style');
                        st.id = 'fg-shorts-style';
                        st.textContent = 'ytm-reel-shelf-renderer,ytd-reel-shelf-renderer,ytd-rich-shelf-renderer[is-shorts],ytm-shorts-lockup-view-model,ytm-reel-item-renderer,a[href*="/shorts"]{display:none!important;}';
                        (document.head || document.documentElement).appendChild(st);
                    }
                    function hideYtShorts() {
                        document.querySelectorAll('ytm-reel-shelf-renderer,ytd-reel-shelf-renderer,ytd-rich-shelf-renderer[is-shorts],ytm-shorts-lockup-view-model,ytm-reel-item-renderer').forEach(function(el) {
                            el.style.setProperty('display', 'none', 'important');
                        });
                        document.querySelectorAll('a[href*="/shorts"]').forEach(function(el) {
                            var card = el.closest('ytm-reel-shelf-renderer,ytd-reel-shelf-renderer,ytd-rich-shelf-renderer[is-shorts],ytm-shorts-lockup-view-model,ytm-reel-item-renderer,ytm-video-with-context-renderer,ytd-video-renderer,ytm-compact-video-renderer,ytm-rich-item-renderer,ytm-pivot-bar-item-renderer,ytd-guide-entry-renderer,ytd-mini-guide-entry-renderer');
                            if (card) card.style.setProperty('display', 'none', 'important');
                            else el.style.setProperty('display', 'none', 'important');
                        });
                        document.querySelectorAll('ytm-pivot-bar-item-renderer,yt-chip-cloud-chip-renderer').forEach(function(el) {
                            if (el.textContent && el.textContent.trim().toLowerCase() === 'shorts') {
                                el.style.setProperty('display', 'none', 'important');
                            }
                        });
                    }
                    hideYtShorts();
                    if (!window.__fgYtShortsObs) {
                        window.__fgYtShortsObs = new MutationObserver(hideYtShorts);
                        window.__fgYtShortsObs.observe(document.documentElement, { childList: true, subtree: true });
                    }
                })();
                """.trimIndent()
            }
            shorts.blockInstagramReels && hostMatches(host, "instagram.com") -> {
                """
                (function() {
                    if (!document.getElementById('fg-reels-style')) {
                        var st = document.createElement('style');
                        st.id = 'fg-reels-style';
                        st.textContent = 'a[href*="/reels"],a[href*="/reel/"]{display:none!important;}';
                        (document.head || document.documentElement).appendChild(st);
                    }
                })();
                """.trimIndent()
            }
            shorts.blockFacebookReels && hostMatches(host, "facebook.com") -> {
                """
                (function() {
                    if (!document.getElementById('fg-fb-reels-style')) {
                        var st = document.createElement('style');
                        st.id = 'fg-fb-reels-style';
                        st.textContent = 'a[href*="/reel"],[aria-label*="Reels"],[aria-label*="ريلز"]{display:none!important;}';
                        (document.head || document.documentElement).appendChild(st);
                    }
                })();
                """.trimIndent()
            }
            else -> null
        }
    }

    private fun isScheduleActive(rule: FocusRule, dayBit: Int, minuteOfDay: Int): Boolean {
        if ((rule.daysMask and dayBit) == 0) return false
        val start = rule.scheduleStartMinute
        val end = rule.scheduleEndMinute
        return when {
            start == end -> true
            start < end -> minuteOfDay in start until end
            else -> minuteOfDay >= start || minuteOfDay < end
        }
    }

    private fun matchesRule(
        rawUrl: String,
        host: String,
        path: String,
        query: String,
        rule: FocusRule
    ): Boolean {
        val pattern = normalizePattern(rule.pattern)
        if (pattern.isEmpty()) return false

        if (pattern.contains("*")) {
            val regex = compiledWildcards[rule.id] ?: wildcardToRegex(pattern)
            val hostNoWww = host.removePrefix("www.")
            val pathWithQuery = if (query.isNotEmpty()) "$path?$query" else path
            val targetNoWww = "$hostNoWww$pathWithQuery"
            val decoded = safeDecode(targetNoWww)
            val rawLower = rawUrl.lowercase()
            return regex.containsMatchIn(targetNoWww) ||
                regex.containsMatchIn(decoded) ||
                regex.containsMatchIn(rawLower)
        }

        if (pattern.contains("/")) {
            val slash = pattern.indexOf('/')
            val ruleHost = pattern.substring(0, slash)
            val rulePath = pattern.substring(slash)
            if (!hostMatches(host, ruleHost)) return false
            return path == rulePath || path.startsWith("$rulePath/") || path.startsWith("$rulePath?")
        }

        return hostMatches(host, pattern)
    }
    fun normalizePattern(raw: String): String {
        return raw.trim()
            .lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .removePrefix("www.")
            .trimEnd('/')
    }

    private fun hostMatches(host: String, domain: String): Boolean {
        return host == domain || host.endsWith(".$domain")
    }

    private fun wildcardToRegex(pattern: String): Regex {
        val sb = StringBuilder()
        for (ch in pattern) {
            if (ch == '*') sb.append(".*") else sb.append(Regex.escape(ch.toString()))
        }
        return Regex(sb.toString(), RegexOption.IGNORE_CASE)
    }

    private fun safeDecode(s: String): String {
        return try {
            URLDecoder.decode(s, "UTF-8").lowercase()
        } catch (_: Exception) {
            s
        }
    }

    fun formatMinutes(totalMin: Int): String {
        val h = (totalMin / 60).coerceIn(0, 23)
        val m = (totalMin % 60).coerceIn(0, 59)
        return String.format("%02d:%02d", h, m)
    }

    private fun sha256(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(StandardCharsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun createBlockedResponse(blockedUrl: String, result: FocusBlockResult): WebResourceResponse {
        val html = buildBlockedHtml(blockedUrl, result.title, result.reason, result.detail)
        return htmlResponse(html)
    }

    fun createPermissionRequiredResponse(blockedUrl: String): WebResourceResponse {
        val html = buildBlockedHtml(
            blockedUrl,
            "Storage Protection Required",
            "Grant 'All Files Access' in the permission prompt to protect Focus rules and locks before browsing.",
            "Permission: All Files Access"
        )
        return htmlResponse(html)
    }

    private fun htmlResponse(html: String): WebResourceResponse {
        val response = WebResourceResponse(
            "text/html",
            "UTF-8",
            ByteArrayInputStream(html.toByteArray(StandardCharsets.UTF_8))
        )
        response.responseHeaders = HashMap<String, String>().apply {
            put("Cache-Control", "no-store, no-cache, must-revalidate")
        }
        return response
    }

    fun showBlockedPage(view: WebView, blockedUrl: String, result: FocusBlockResult) {
        view.stopLoading()
        view.loadDataWithBaseURL(
            "about:blank",
            buildBlockedHtml(blockedUrl, result.title, result.reason, result.detail),
            "text/html",
            "UTF-8",
            "about:blank"
        )
    }

    private fun buildBlockedHtml(
        blockedUrl: String,
        title: String,
        reason: String,
        detail: String
    ): String {
        return """
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width,initial-scale=1,minimum-scale=1">
              <title>${escapeHtml(title)}</title>
              <style>
                body{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh;box-sizing:border-box}
                .card{max-width:460px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:24px;text-align:center;box-shadow:0 10px 25px rgba(0,0,0,.35)}
                .icon{font-size:42px;margin-bottom:8px}
                h1{margin:0 0 8px;font-size:21px;color:#fbbf24}
                p{margin:0 0 16px;color:#cbd5e1;font-size:14px;line-height:1.5}
                .box{background:#0f172a;border-radius:8px;padding:10px 12px;margin:8px 0;font-size:12px;color:#94a3b8;word-break:break-all;text-align:left}
                .label{display:block;color:#64748b;font-size:11px;margin-bottom:4px;text-transform:uppercase}
              </style>
            </head>
            <body>
              <div class="card">
                <div class="icon">⏳</div>
                <h1>${escapeHtml(title)}</h1>
                <p>${escapeHtml(reason)}</p>
                <div class="box"><span class="label">Detail</span>${escapeHtml(detail)}</div>
                <div class="box"><span class="label">URL</span>${escapeHtml(blockedUrl)}</div>
              </div>
            </body>
            </html>
        """.trimIndent()
    }

    private fun escapeHtml(text: String): String {
        return text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")
    }
}
