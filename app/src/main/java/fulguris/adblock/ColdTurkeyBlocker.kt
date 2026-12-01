package fulguris.adblock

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

/**
 * Hardcoded, non-bypassable Cold Turkey rule & SafeSearch enforcer
 * backed by `assets/coldturkey_blocklist.txt`.
 */
object ColdTurkeyBlocker {

    private const val ASSET_FILE = "coldturkey_blocklist.txt"

    private val SEARCH_PARAM_KEYS = setOf(
        "q", "oq", "as_q", "query", "search_query", "p", "s", "k", "keyword", "keywords", "term", "text", "wd"
    )

    private val EXPLICIT_SEARCH_ROOTS = listOf(
        "porn", "pornhub", "xnxx", "xvideos", "xhamster", "brazzers",
        "redtube", "youporn", "spankbang", "hentai", "onlyfans",
        "chaturbate", "stripchat", "bongacams", "camsoda", "rule34",
        "nhentai", "desimms", "viralkand", "viralmms", "spicymms",
        "mmsleak", "mmstown", "ero-sceny", "erosceny",
        "سكس", "اباحي", "إباحي", "اباحية", "إباحية",
        "بورن", "شرموط", "قحب", "زباوي", "متناك"
    )

    private val EXPLICIT_SEARCH_WORD_REGEX = Regex(
        "(?<![\\p{L}\\p{N}])(?:xxx|nsfw|milf|boobs|tits|pussy|blowjob|handjob|creampie|gangbang|bukkake|bdsm|sextube|sexvideo|sexvideos|نيك|طيز|كسم)(?![\\p{L}\\p{N}])",
        RegexOption.IGNORE_CASE
    )

    private data class DomainPathRule(
        val host: String,
        val pathPrefix: String,
        val rawRule: String
    )

    private data class SearchTermRule(
        val engine: String,
        val term: String,
        val rawRule: String
    )

    @Volatile
    private var initialized = false
    private val lock = Any()

    private var exactDomains: HashSet<String> = HashSet()
    private var suffixWildcards: List<String> = emptyList()
    private var prefixWildcards: List<String> = emptyList()
    private var domainPathRules: List<DomainPathRule> = emptyList()
    private var searchTermRules: List<SearchTermRule> = emptyList()
    private var schemeRules: List<String> = emptyList()
    private var extraWildcardRegexes: List<Pair<Regex, String>> = emptyList()

    fun ensureLoaded(context: Context) {
        if (initialized) return
        synchronized(lock) {
            if (initialized) return
            val domains = HashSet<String>(1024)
            val suffixes = ArrayList<String>()
            val prefixes = ArrayList<String>()
            val paths = ArrayList<DomainPathRule>()
            val searchTerms = ArrayList<SearchTermRule>()
            val schemes = ArrayList<String>()
            val regexes = ArrayList<Pair<Regex, String>>()

            try {
                context.applicationContext.assets.open(ASSET_FILE)
                    .bufferedReader(StandardCharsets.UTF_8)
                    .useLines { lines ->
                        lines.forEach { rawLine ->
                            val rule = rawLine.trim().lowercase()
                            if (rule.isEmpty() || rule.startsWith("#")) return@forEach

                            when {
                                rule.contains("://") -> schemes.add(rule)
                                rule.startsWith("*.") -> suffixes.add(rule.substring(1))
                                rule.endsWith(".*") && !rule.contains("/") -> prefixes.add(rule.dropLast(2))
                                rule.startsWith("google.com/search?*") && rule.endsWith("*") -> {
                                    val term = rule.removePrefix("google.com/search?*").removeSuffix("*")
                                    if (term.isNotEmpty()) searchTerms.add(SearchTermRule("google", term, rule))
                                }
                                rule.startsWith("bing.com/search?*") && rule.endsWith("*") -> {
                                    val term = rule.removePrefix("bing.com/search?*").removeSuffix("*")
                                    if (term.isNotEmpty()) searchTerms.add(SearchTermRule("bing", term, rule))
                                }
                                rule.contains("*") -> regexes.add(wildcardToRegex(rule) to rule)
                                rule.contains("/") -> {
                                    val slashIdx = rule.indexOf('/')
                                    val host = rule.substring(0, slashIdx)
                                    val path = rule.substring(slashIdx)
                                    paths.add(DomainPathRule(host, path, rule))
                                }
                                else -> domains.add(rule)
                            }
                        }
                    }
            } catch (e: Exception) {
                Timber.e(e, "Failed to load $ASSET_FILE")
            }

            exactDomains = domains
            suffixWildcards = suffixes
            prefixWildcards = prefixes
            domainPathRules = paths
            searchTermRules = searchTerms
            schemeRules = schemes
            extraWildcardRegexes = regexes
            initialized = true
        }
    }

    private fun isGoogleWebSearchHost(host: String): Boolean {
        return host.startsWith("google.") ||
            host.startsWith("www.google.") ||
            host.startsWith("m.google.") ||
            host.startsWith("images.google.") ||
            host.startsWith("encrypted.google.")
    }

    private fun isBingHost(host: String): Boolean {
        return host == "bing.com" || host.endsWith(".bing.com")
    }

    /**
     * Rewrites Google/Bing search URLs to enforce strict SafeSearch (`safe=active` / `adlt=strict`)
     * regardless of device VPN or cookies. Returns `null` if no rewrite is needed.
     */
    fun enforceSafeSearchUrl(rawUrl: String?): String? {
        if (rawUrl.isNullOrBlank()) return null
        if (rawUrl.isSpecialUrl() || rawUrl.isAppScheme()) return null
        if (!rawUrl.startsWith("http://", ignoreCase = true) &&
            !rawUrl.startsWith("https://", ignoreCase = true)
        ) {
            return null
        }

        val uri = try {
            Uri.parse(rawUrl)
        } catch (_: Exception) {
            return null
        }

        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        val path = (uri.encodedPath ?: "/").lowercase()
        val rawQuery = uri.encodedQuery ?: ""
        val parts = rawQuery.split("&").filter { it.isNotEmpty() }
        val hasQ = parts.any { it.lowercase().startsWith("q=") }

        if (isGoogleWebSearchHost(host)) {
            if (path.startsWith("/search") || path.startsWith("/imghp") || path.startsWith("/webhp") || hasQ) {
                val safeParts = parts.filter { it.lowercase().startsWith("safe=") }
                if (safeParts.size == 1 && safeParts[0].equals("safe=active", ignoreCase = true)) {
                    return null
                }
                val newParts = parts.filterNot { it.lowercase().startsWith("safe=") }.toMutableList()
                newParts.add("safe=active")
                return uri.buildUpon().encodedQuery(newParts.joinToString("&")).build().toString()
            }
        }

        if (isBingHost(host)) {
            if (path.startsWith("/search") ||
                path.startsWith("/images/search") ||
                path.startsWith("/videos/search") ||
                hasQ
            ) {
                val adltParts = parts.filter { it.lowercase().startsWith("adlt=") }
                if (adltParts.size == 1 && adltParts[0].equals("adlt=strict", ignoreCase = true)) {
                    return null
                }
                val newParts = parts.filterNot { it.lowercase().startsWith("adlt=") }.toMutableList()
                newParts.add("adlt=strict")
                return uri.buildUpon().encodedQuery(newParts.joinToString("&")).build().toString()
            }
        }

        return null
    }

    /**
     * Returns the matched rule string if [rawUrl] is blocked, or null if allowed.
     */
    fun matchBlockedRule(context: Context, rawUrl: String?): String? {
        if (rawUrl.isNullOrBlank()) return null
        if (rawUrl.isSpecialUrl() || rawUrl.isAppScheme()) return null
        if (rawUrl.startsWith("data:", ignoreCase = true) || rawUrl.startsWith("javascript:", ignoreCase = true)) {
            return null
        }

        ensureLoaded(context)

        val lowerUrl = rawUrl.trim().lowercase()

        for (schemeRule in schemeRules) {
            if (lowerUrl.startsWith(schemeRule)) return schemeRule
        }

        val uri = try {
            Uri.parse(rawUrl)
        } catch (_: Exception) {
            return null
        }

        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        val path = (uri.encodedPath ?: "/").lowercase()

        // Lock Google & Bing SafeSearch settings pages so SafeSearch cannot be turned off
        if (isGoogleWebSearchHost(host) && (path.startsWith("/safesearch") || path.startsWith("/preferences"))) {
            return "safesearch-settings-locked"
        }
        if (isBingHost(host) && path.startsWith("/account")) {
            return "safesearch-settings-locked"
        }

        // 1. Exact + subdomain lookup
        var probe = host
        while (true) {
            if (exactDomains.contains(probe)) return probe
            val dot = probe.indexOf('.')
            if (dot < 0 || dot + 1 >= probe.length) break
            probe = probe.substring(dot + 1)
        }

        // 2. Suffix wildcards (*.xxx)
        for (suffix in suffixWildcards) {
            if (host.endsWith(suffix)) return "*$suffix"
        }

        // 3. Prefix wildcards (croxy.*, yandex.*, translate.google.*)
        for (prefix in prefixWildcards) {
            if (host.startsWith("$prefix.") || host.contains(".$prefix.")) {
                return "$prefix.*"
            }
        }

        // 4. Domain + path rules (e.g., youtube.com/shorts, archive.org/web)
        for (rule in domainPathRules) {
            if (hostMatches(host, rule.host) &&
                (path == rule.pathPrefix || path.startsWith("${rule.pathPrefix}/"))
            ) {
                return rule.rawRule
            }
        }

        // 5. Cold Turkey search wildcard rules
        val isGoogle = isGoogleWebSearchHost(host)
        val isBing = isBingHost(host)
        val isSearchPath = path.startsWith("/search") ||
            (isBing && (path.startsWith("/images/search") || path.startsWith("/videos/search")))

        if (isSearchPath && (isGoogle || isBing)) {
            val rawQuery = ((uri.encodedQuery ?: "") + "&" + (uri.encodedFragment ?: "")).lowercase()
            val decodedPreservePlus = safeDecodePreservingPlus(rawQuery)
            val decodedSpaces = decodedPreservePlus.replace('+', ' ')
            for (rule in searchTermRules) {
                if ((rule.engine == "google" && isGoogle) || (rule.engine == "bing" && isBing)) {
                    if (rawQuery.contains(rule.term) ||
                        decodedPreservePlus.contains(rule.term) ||
                        decodedSpaces.contains(rule.term)
                    ) {
                        return rule.rawRule
                    }
                }
            }
        }

        // 6. Explicit search keyword blocker (blocks searching "porn", etc. before results appear)
        val rawQueryAndFrag = (uri.encodedQuery ?: "") + "&" + (uri.encodedFragment ?: "")
        if (rawQueryAndFrag.length > 1) {
            val extracted = StringBuilder()
            for (part in rawQueryAndFrag.split("&")) {
                val eq = part.indexOf('=')
                if (eq > 0) {
                    val key = part.substring(0, eq).lowercase()
                    if (key in SEARCH_PARAM_KEYS || isSearchPath) {
                        val value = safeDecodePreservingPlus(part.substring(eq + 1)).replace('+', ' ')
                        if (value.isNotBlank()) {
                            extracted.append(value).append(' ')
                        }
                    }
                }
            }
            val haystack = extracted.toString().trim()
            if (haystack.isNotEmpty()) {
                for (root in EXPLICIT_SEARCH_ROOTS) {
                    if (haystack.contains(root)) {
                        return "search-keyword:$root"
                    }
                }
                EXPLICIT_SEARCH_WORD_REGEX.find(haystack)?.let { match ->
                    return "search-keyword:${match.value}"
                }
            }
        }

        // 7. Any extra wildcard rules added in coldturkey_blocklist.txt
        if (extraWildcardRegexes.isNotEmpty()) {
            val decodedTarget = safeDecodePreservingPlus(lowerUrl).replace('+', ' ')
            for ((regex, rawRule) in extraWildcardRegexes) {
                if (regex.containsMatchIn(lowerUrl) || regex.containsMatchIn(decodedTarget)) {
                    return rawRule
                }
            }
        }

        return null
    }

    private fun hostMatches(host: String, targetDomain: String): Boolean {
        return host == targetDomain || host.endsWith(".$targetDomain")
    }

    private fun safeDecodePreservingPlus(input: String): String {
        return try {
            val placeholder = "__PLUS_SIGN__"
            URLDecoder.decode(input.replace("+", placeholder), "UTF-8")
                .replace(placeholder, "+")
                .lowercase()
        } catch (_: Exception) {
            input.lowercase()
        }
    }

    private fun wildcardToRegex(pattern: String): Regex {
        val sb = StringBuilder()
        for (ch in pattern) {
            if (ch == '*') {
                sb.append(".*")
            } else {
                sb.append(Regex.escape(ch.toString()))
            }
        }
        return Regex(sb.toString(), RegexOption.IGNORE_CASE)
    }

    fun createBlockedResponse(blockedUrl: String, matchedRule: String): WebResourceResponse {
        val html = buildBlockedHtml(blockedUrl, matchedRule)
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

    fun createEmptyResponse(): WebResourceResponse {
        val response = WebResourceResponse(
            "text/plain",
            "UTF-8",
            ByteArrayInputStream(ByteArray(0))
        )
        response.responseHeaders = HashMap<String, String>().apply {
            put("Cache-Control", "no-store, no-cache, must-revalidate")
        }
        return response
    }

    fun showBlockedPage(view: WebView, blockedUrl: String, matchedRule: String) {
        view.stopLoading()
        view.loadDataWithBaseURL(
            "about:blank",
            buildBlockedHtml(blockedUrl, matchedRule),
            "text/html",
            "UTF-8",
            "about:blank"
        )
    }

    fun buildBlockedHtml(blockedUrl: String, matchedRule: String): String {
        val escapedUrl = escapeHtml(blockedUrl)
        val escapedRule = escapeHtml(matchedRule)
        return """
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width,initial-scale=1,minimum-scale=1">
              <title>Blocked</title>
              <style>
                body{margin:0;padding:24px;font-family:system-ui,-apple-system,sans-serif;background:#111827;color:#f9fafb;display:flex;align-items:center;justify-content:center;min-height:100vh;box-sizing:border-box}
                .card{max-width:460px;width:100%;background:#1f2937;border:1px solid #374151;border-radius:16px;padding:24px;text-align:center;box-shadow:0 10px 25px rgba(0,0,0,.35)}
                .icon{font-size:42px;margin-bottom:8px}
                h1{margin:0 0 8px;font-size:22px;color:#f87171}
                p{margin:0 0 16px;color:#d1d5db;font-size:14px;line-height:1.5}
                .box{background:#111827;border-radius:8px;padding:10px 12px;margin:8px 0;font-size:12px;color:#9ca3af;word-break:break-all;text-align:left}
                .label{display:block;color:#6b7280;font-size:11px;margin-bottom:4px;text-transform:uppercase}
              </style>
            </head>
            <body>
              <div class="card">
                <div class="icon">🛡️</div>
                <h1>Site Blocked</h1>
                <p>This website or search query is blocked by SafeGuard &amp; Strict SafeSearch.</p>
                <div class="box"><span class="label">Matched Rule</span>$escapedRule</div>
                <div class="box"><span class="label">Blocked URL</span>$escapedUrl</div>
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
