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
 * Hardcoded, non-bypassable Cold Turkey rule enforcer backed by
 * `assets/coldturkey_blocklist.txt`.
 */
object ColdTurkeyBlocker {

    private const val ASSET_FILE = "coldturkey_blocklist.txt"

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

        var probe = host
        while (true) {
            if (exactDomains.contains(probe)) return probe
            val dot = probe.indexOf('.')
            if (dot < 0 || dot + 1 >= probe.length) break
            probe = probe.substring(dot + 1)
        }

        for (suffix in suffixWildcards) {
            if (host.endsWith(suffix)) return "*$suffix"
        }

        for (prefix in prefixWildcards) {
            if (host.startsWith("$prefix.") || host.contains(".$prefix.")) {
                return "$prefix.*"
            }
        }

        for (rule in domainPathRules) {
            if (hostMatches(host, rule.host) &&
                (path == rule.pathPrefix || path.startsWith("${rule.pathPrefix}/"))
            ) {
                return rule.rawRule
            }
        }

        val isGoogle = host == "google.com" || host.startsWith("google.") || host.contains(".google.")
        val isBing = host == "bing.com" || host.endsWith(".bing.com")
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
            input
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
                <p>This website or search query is blocked by the built-in SafeGuard rules.</p>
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
