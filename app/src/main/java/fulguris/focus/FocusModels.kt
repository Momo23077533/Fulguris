package fulguris.focus

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

enum class FocusRuleMode {
    ALWAYS_BLOCK,
    DAILY_LIMIT,
    SCHEDULE;

    companion object {
        fun fromName(name: String?): FocusRuleMode {
            return values().firstOrNull { it.name == name } ?: ALWAYS_BLOCK
        }
    }
}

enum class FocusLockMode {
    NONE,
    TIMER,
    CHALLENGE,
    PIN;

    companion object {
        fun fromName(name: String?): FocusLockMode {
            return values().firstOrNull { it.name == name } ?: NONE
        }
    }
}

data class ShortsConfig(
    val blockYoutubeShorts: Boolean = true,
    val blockInstagramReels: Boolean = true,
    val blockFacebookReels: Boolean = true,
    val blockTiktok: Boolean = false
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("yt", blockYoutubeShorts)
        put("ig", blockInstagramReels)
        put("fb", blockFacebookReels)
        put("tt", blockTiktok)
    }

    companion object {
        fun fromJson(obj: JSONObject?): ShortsConfig {
            if (obj == null) return ShortsConfig()
            return ShortsConfig(
                blockYoutubeShorts = obj.optBoolean("yt", true),
                blockInstagramReels = obj.optBoolean("ig", true),
                blockFacebookReels = obj.optBoolean("fb", true),
                blockTiktok = obj.optBoolean("tt", false)
            )
        }
    }
}

data class FocusRule(
    val id: String = UUID.randomUUID().toString(),
    val pattern: String,
    val mode: FocusRuleMode = FocusRuleMode.ALWAYS_BLOCK,
    val dailyLimitMinutes: Int = 15,
    val usedSecondsToday: Int = 0,
    val lastUsageDateKey: String = "",
    val scheduleStartMinute: Int = 9 * 60,
    val scheduleEndMinute: Int = 17 * 60,
    val daysMask: Int = 127,
    val enabled: Boolean = true
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("pattern", pattern)
        put("mode", mode.name)
        put("dailyLimitMinutes", dailyLimitMinutes)
        put("usedSecondsToday", usedSecondsToday)
        put("lastUsageDateKey", lastUsageDateKey)
        put("scheduleStartMinute", scheduleStartMinute)
        put("scheduleEndMinute", scheduleEndMinute)
        put("daysMask", daysMask)
        put("enabled", enabled)
    }

    companion object {
        fun fromJson(obj: JSONObject): FocusRule? {
            val pattern = obj.optString("pattern", "").trim().lowercase()
            if (pattern.isEmpty()) return null
            return FocusRule(
                id = obj.optString("id", UUID.randomUUID().toString()),
                pattern = pattern,
                mode = FocusRuleMode.fromName(obj.optString("mode")),
                dailyLimitMinutes = obj.optInt("dailyLimitMinutes", 15).coerceIn(1, 1440),
                usedSecondsToday = obj.optInt("usedSecondsToday", 0).coerceAtLeast(0),
                lastUsageDateKey = obj.optString("lastUsageDateKey", ""),
                scheduleStartMinute = obj.optInt("scheduleStartMinute", 9 * 60).coerceIn(0, 1439),
                scheduleEndMinute = obj.optInt("scheduleEndMinute", 17 * 60).coerceIn(0, 1439),
                daysMask = obj.optInt("daysMask", 127).coerceIn(1, 127),
                enabled = obj.optBoolean("enabled", true)
            )
        }
    }
}

data class FocusConfig(
    val revision: Long = 1L,
    val updatedAtMs: Long = 0L,
    val lastServerTimeMs: Long = 0L,
    val lastElapsedMs: Long = 0L,
    val shorts: ShortsConfig = ShortsConfig(),
    val rules: List<FocusRule> = emptyList(),
    val lockMode: FocusLockMode = FocusLockMode.NONE,
    val lockUntilMs: Long = 0L,
    val pinHash: String = ""
) {
    fun toJsonString(): String {
        val root = JSONObject().apply {
            put("revision", revision)
            put("updatedAtMs", updatedAtMs)
            put("lastServerTimeMs", lastServerTimeMs)
            put("lastElapsedMs", lastElapsedMs)
            put("shorts", shorts.toJson())
            put("lockMode", lockMode.name)
            put("lockUntilMs", lockUntilMs)
            put("pinHash", pinHash)
            val arr = JSONArray()
            for (r in rules) {
                arr.put(r.toJson())
            }
            put("rules", arr)
        }
        return root.toString()
    }

    companion object {
        fun fromJsonString(json: String): FocusConfig? {
            return try {
                val root = JSONObject(json)
                val arr = root.optJSONArray("rules") ?: JSONArray()
                val parsedRules = ArrayList<FocusRule>(arr.length())
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    FocusRule.fromJson(item)?.let { parsedRules.add(it) }
                }
                FocusConfig(
                    revision = root.optLong("revision", 1L),
                    updatedAtMs = root.optLong("updatedAtMs", 0L),
                    lastServerTimeMs = root.optLong("lastServerTimeMs", 0L),
                    lastElapsedMs = root.optLong("lastElapsedMs", 0L),
                    shorts = ShortsConfig.fromJson(root.optJSONObject("shorts")),
                    rules = parsedRules,
                    lockMode = FocusLockMode.fromName(root.optString("lockMode")),
                    lockUntilMs = root.optLong("lockUntilMs", 0L),
                    pinHash = root.optString("pinHash", "")
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}
