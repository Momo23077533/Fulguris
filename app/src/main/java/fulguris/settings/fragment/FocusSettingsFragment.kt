package fulguris.settings.fragment

import android.Manifest
import android.app.TimePickerDialog
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.ActionMode
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.app.ActivityCompat
import androidx.preference.Preference
import androidx.preference.PreferenceGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import fulguris.R
import fulguris.extensions.launch
import fulguris.focus.FocusLockMode
import fulguris.focus.FocusManager
import fulguris.focus.FocusRule
import fulguris.focus.FocusRuleMode
import fulguris.focus.FocusStorage
import fulguris.focus.TrustedClock
import java.security.SecureRandom

/**
 * StayFocusd-inspired Focus Mode settings:
 * - Strict Locks (Timer / Challenge / PIN)
 * - Dedicated Shorts & Reels blockers
 * - Custom domain/path/wildcard rules with Daily Quotas & Schedules
 * - 3-copy encrypted hidden storage protection & server-time status
 */
class FocusSettingsFragment : AbstractSettingsFragment() {

    private var rulesCategory: PreferenceGroup? = null

    override fun titleResourceId(): Int = R.string.settings_focus

    override fun providePreferencesXmlResource(): Int = R.xml.preference_focus

    override fun onCreatePreferences(savedInstanceState: Bundle?, rootKey: String?) {
        super.onCreatePreferences(savedInstanceState, rootKey)
        rulesCategory = findPreference("pref_category_focus_rules")
        refreshUi()
    }

    override fun onResume() {
        super.onResume()
        val ctx = context ?: return
        FocusManager.reloadFromStorage(ctx)
        TrustedClock.syncFromNetworkAsync(force = true) {
            activity?.runOnUiThread {
                if (isAdded) refreshUi()
            }
        }
        refreshUi()
    }

    private fun refreshUi() {
        val ctx = context ?: return
        val cfg = FocusManager.getConfig(ctx)
        val locked = FocusManager.isLocked(ctx)

        // 1. Lock Status
        findPreference<Preference>("pref_focus_lock_status")?.apply {
            summary = when (cfg.lockMode) {
                FocusLockMode.NONE -> "Unlocked (Tap to lock Focus settings)"
                FocusLockMode.TIMER -> {
                    val rem = FocusManager.getRemainingLockMs(ctx)
                    if (rem < 0L) {
                        "Locked (Timer) • Connect to internet to verify expiry"
                    } else {
                        "Locked (Timer) • ${formatDuration(rem)} remaining (Tap to extend)"
                    }
                }
                FocusLockMode.CHALLENGE -> "Locked (Challenge) • Tap to enter unlock code"
                FocusLockMode.PIN -> "Locked (PIN) • Tap to enter PIN to unlock"
            }
            onPreferenceClickListener = Preference.OnPreferenceClickListener {
                onLockPreferenceClicked()
                true
            }
        }

        // 2. Trusted Time Status
        findPreference<Preference>("pref_focus_time_status")?.apply {
            summary = if (TrustedClock.isSyncedFromNetwork()) {
                "Verified online (${TrustedClock.todayDateKey()} ${FocusManager.formatMinutes(TrustedClock.currentMinuteOfDay())})"
            } else if (TrustedClock.isLockTimeVerified()) {
                "Monotonic anchor active (${TrustedClock.todayDateKey()}); tap to sync online"
            } else {
                "Waiting for network time verification; tap to retry"
            }
            onPreferenceClickListener = Preference.OnPreferenceClickListener {
                TrustedClock.syncFromNetworkAsync(force = true) {
                    activity?.runOnUiThread {
                        if (isAdded) {
                            Toast.makeText(ctx, "Server time synced", Toast.LENGTH_SHORT).show()
                            refreshUi()
                        }
                    }
                }
                true
            }
        }

        // 3. Storage Protection Status
        findPreference<Preference>("pref_focus_storage_status")?.apply {
            val hasPerm = FocusStorage.hasAllFilesPermission(ctx)
            val copies = FocusStorage.countHealthyExternalCopies(ctx)
            summary = if (hasPerm) {
                "Protected: $copies/3 hidden encrypted backups active (survives Clear Data)"
            } else {
                "Action required: Tap to grant 'All Files Access' to protect against Clear Data"
            }
            onPreferenceClickListener = Preference.OnPreferenceClickListener {
                if (!FocusStorage.hasAllFilesPermission(ctx)) {
                    openAllFilesPermissionSettings()
                } else {
                    FocusManager.reloadFromStorage(ctx)
                    Toast.makeText(ctx, "3-copy encrypted storage verified", Toast.LENGTH_SHORT).show()
                    refreshUi()
                }
                true
            }
        }

        // 4. Shorts & Reels Toggles
        bindShortsSwitch("pref_focus_shorts_yt", cfg.shorts.blockYoutubeShorts) { checked ->
            cfg.shorts.copy(blockYoutubeShorts = checked)
        }
        bindShortsSwitch("pref_focus_shorts_ig", cfg.shorts.blockInstagramReels) { checked ->
            cfg.shorts.copy(blockInstagramReels = checked)
        }
        bindShortsSwitch("pref_focus_shorts_fb", cfg.shorts.blockFacebookReels) { checked ->
            cfg.shorts.copy(blockFacebookReels = checked)
        }
        bindShortsSwitch("pref_focus_tiktok", cfg.shorts.blockTiktok) { checked ->
            cfg.shorts.copy(blockTiktok = checked)
        }

        // 5. Rules List
        val cat = rulesCategory ?: return
        cat.removeAll()

        val addPref = Preference(ctx).apply {
            title = "+ Add Site or Wildcard Rule"
            summary = "Block domains, paths (*/*), schedules, or daily time quotas"
            onPreferenceClickListener = Preference.OnPreferenceClickListener {
                if (ensureStorageReady()) showAddOrEditRuleDialog(null)
                true
            }
        }
        cat.addPreference(addPref)

        val hasX = cfg.rules.any { it.pattern == "x.com" || it.pattern == "twitter.com" }
        if (!hasX) {
            val presetX = Preference(ctx).apply {
                title = "Quick Preset: X (Twitter)"
                summary = "Tap to block or set a daily limit / schedule for x.com"
                onPreferenceClickListener = Preference.OnPreferenceClickListener {
                    if (ensureStorageReady()) {
                        showAddOrEditRuleDialog(FocusRule(pattern = "x.com", mode = FocusRuleMode.DAILY_LIMIT, dailyLimitMinutes = 15))
                    }
                    true
                }
            }
            cat.addPreference(presetX)
        }

        for (rule in cfg.rules) {
            val item = Preference(ctx).apply {
                title = rule.pattern + if (!rule.enabled) " (Paused)" else ""
                summary = buildRuleSummary(rule)
                onPreferenceClickListener = Preference.OnPreferenceClickListener {
                    if (ensureStorageReady()) showRuleActionDialog(rule, locked)
                    true
                }
            }
            cat.addPreference(item)
        }
    }

    private fun bindShortsSwitch(
        key: String,
        currentVal: Boolean,
        updater: (Boolean) -> fulguris.focus.ShortsConfig
    ) {
        val ctx = context ?: return
        findPreference<x.SwitchPreference>(key)?.apply {
            isChecked = currentVal
            onPreferenceChangeListener = Preference.OnPreferenceChangeListener { _, newValue ->
                if (!ensureStorageReady()) return@OnPreferenceChangeListener false
                val target = newValue as Boolean
                val ok = FocusManager.setShortsConfig(ctx, updater(target))
                if (!ok) {
                    showLockedToast()
                    false
                } else {
                    true
                }
            }
        }
    }

    private fun ensureStorageReady(): Boolean {
        val ctx = context ?: return false
        if (FocusStorage.hasAllFilesPermission(ctx)) return true
        Toast.makeText(ctx, "Grant 'All Files Access' first to save protected rules", Toast.LENGTH_LONG).show()
        openAllFilesPermissionSettings()
        return false
    }

    private fun openAllFilesPermissionSettings() {
        val act = activity ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                val intent = Intent(
                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:${act.packageName}")
                )
                startActivity(intent)
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
            }
        } else {
            ActivityCompat.requestPermissions(
                act,
                arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE, Manifest.permission.READ_EXTERNAL_STORAGE),
                1001
            )
        }
    }

    private fun onLockPreferenceClicked() {
        val ctx = context ?: return
        if (!ensureStorageReady()) return
        val cfg = FocusManager.getConfig(ctx)

        if (!FocusManager.isLocked(ctx)) {
            val options = arrayOf(
                "Lock with Timer (1h – 7d)",
                "Lock with Challenge (32-char code)",
                "Lock with PIN"
            )
            MaterialAlertDialogBuilder(ctx)
                .setTitle("Lock Focus Settings")
                .setItems(options) { _, which ->
                    when (which) {
                        0 -> showTimerLockDialog(isExtend = false)
                        1 -> {
                            if (FocusManager.lockWithChallenge(ctx)) {
                                Toast.makeText(ctx, "Focus settings locked with Challenge", Toast.LENGTH_SHORT).show()
                                refreshUi()
                            }
                        }
                        2 -> showSetPinDialog()
                    }
                }
                .setNegativeButton(R.string.action_cancel, null)
                .launch()
            return
        }

        when (cfg.lockMode) {
            FocusLockMode.TIMER -> showTimerLockDialog(isExtend = true)
            FocusLockMode.CHALLENGE -> showUnlockChallengeDialog()
            FocusLockMode.PIN -> showUnlockPinDialog()
            FocusLockMode.NONE -> refreshUi()
        }
    }

    private fun showTimerLockDialog(isExtend: Boolean) {
        val ctx = context ?: return
        val labels = arrayOf("1 Hour", "6 Hours", "12 Hours", "24 Hours", "3 Days", "7 Days")
        val durationsMs = longArrayOf(
            1L * 3600_000L,
            6L * 3600_000L,
            12L * 3600_000L,
            24L * 3600_000L,
            72L * 3600_000L,
            168L * 3600_000L
        )
        MaterialAlertDialogBuilder(ctx)
            .setTitle(if (isExtend) "Extend Lock Timer (Cannot Shorten)" else "Select Lock Duration")
            .setItems(labels) { _, which ->
                if (FocusManager.lockWithTimer(ctx, durationsMs[which])) {
                    Toast.makeText(ctx, "Locked for ${labels[which]}", Toast.LENGTH_SHORT).show()
                    refreshUi()
                } else {
                    Toast.makeText(ctx, "Cannot shorten an active lock timer", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .launch()
    }

    private fun showSetPinDialog() {
        val ctx = context ?: return
        val input = EditText(ctx).apply {
            hint = "Enter PIN (at least 4 digits)"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        }
        val box = wrapInPadding(input)
        MaterialAlertDialogBuilder(ctx)
            .setTitle("Set Focus Lock PIN")
            .setView(box)
            .setPositiveButton(R.string.action_ok) { _, _ ->
                val pin = input.text.toString().trim()
                if (FocusManager.lockWithPin(ctx, pin)) {
                    Toast.makeText(ctx, "Focus settings locked with PIN", Toast.LENGTH_SHORT).show()
                    refreshUi()
                } else {
                    Toast.makeText(ctx, "PIN must be at least 4 characters", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .launch()
    }

    private fun showUnlockPinDialog() {
        val ctx = context ?: return
        val input = EditText(ctx).apply {
            hint = "Enter PIN"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle("Unlock with PIN")
            .setView(wrapInPadding(input))
            .setPositiveButton(R.string.action_ok) { _, _ ->
                if (FocusManager.unlockWithPin(ctx, input.text.toString().trim())) {
                    Toast.makeText(ctx, "Unlocked", Toast.LENGTH_SHORT).show()
                    refreshUi()
                } else {
                    Toast.makeText(ctx, "Wrong PIN", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .launch()
    }

    private fun showUnlockChallengeDialog() {
        val ctx = context ?: return
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val rnd = SecureRandom()
        val challenge = (1..32).map { alphabet[rnd.nextInt(alphabet.length)] }.joinToString("")

        val layout = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad / 2, pad, pad / 2)
        }
        val prompt = TextView(ctx).apply {
            text = "Type this exact 32-character code to unlock (copy/paste disabled):"
        }
        val codeView = TextView(ctx).apply {
            text = challenge
            textSize = 15f
            setTextIsSelectable(false)
            isLongClickable = false
            setPadding(0, 16, 0, 16)
        }
        val input = EditText(ctx).apply {
            hint = "Type code manually"
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            isLongClickable = false
            setTextIsSelectable(false)
            customSelectionActionModeCallback = object : ActionMode.Callback {
                override fun onCreateActionMode(mode: ActionMode?, menu: Menu?) = false
                override fun onPrepareActionMode(mode: ActionMode?, menu: Menu?) = false
                override fun onActionItemClicked(mode: ActionMode?, item: MenuItem?) = false
                override fun onDestroyActionMode(mode: ActionMode?) {}
            }
        }
        layout.addView(prompt)
        layout.addView(codeView)
        layout.addView(input)

        MaterialAlertDialogBuilder(ctx)
            .setTitle("Challenge Unlock")
            .setView(layout)
            .setPositiveButton(R.string.action_ok) { _, _ ->
                if (input.text.toString().trim().equals(challenge, ignoreCase = false)) {
                    FocusManager.unlockWithChallenge(ctx)
                    Toast.makeText(ctx, "Focus settings unlocked", Toast.LENGTH_SHORT).show()
                    refreshUi()
                } else {
                    Toast.makeText(ctx, "Code mismatch", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .launch()
    }

    private fun showRuleActionDialog(rule: FocusRule, locked: Boolean) {
        val ctx = context ?: return
        if (locked) {
            MaterialAlertDialogBuilder(ctx)
                .setTitle(rule.pattern)
                .setMessage("${buildRuleSummary(rule)}\n\nFocus settings are currently locked. You can still add new blocks, but existing rules cannot be weakened or deleted.")
                .setPositiveButton(R.string.action_ok, null)
                .launch()
            return
        }

        val items = arrayOf("Edit Rule", if (rule.enabled) "Pause Rule" else "Resume Rule", "Delete Rule")
        MaterialAlertDialogBuilder(ctx)
            .setTitle(rule.pattern)
            .setItems(items) { _, which ->
                when (which) {
                    0 -> showAddOrEditRuleDialog(rule)
                    1 -> {
                        FocusManager.addOrUpdateRule(ctx, rule.copy(enabled = !rule.enabled))
                        refreshUi()
                    }
                    2 -> {
                        if (FocusManager.deleteRule(ctx, rule.id)) {
                            refreshUi()
                        } else {
                            showLockedToast()
                        }
                    }
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .launch()
    }

    private fun showAddOrEditRuleDialog(existing: FocusRule?) {
        val ctx = context ?: return
        val pad = (18 * resources.displayMetrics.density).toInt()
        val scroll = ScrollView(ctx)
        val container = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, pad / 2)
        }
        scroll.addView(container)

        val patternEdit = EditText(ctx).apply {
            hint = "Domain or wildcard (e.g. x.com, reddit.com/r/*, *news*)"
            setText(existing?.pattern ?: "")
        }
        container.addView(patternEdit)

        val radioGroup = RadioGroup(ctx).apply {
            setPadding(0, 12, 0, 8)
        }
        val rbAlways = RadioButton(ctx).apply { id = View.generateViewId(); text = "Always Block" }
        val rbDaily = RadioButton(ctx).apply { id = View.generateViewId(); text = "Daily Time Limit" }
        val rbSchedule = RadioButton(ctx).apply { id = View.generateViewId(); text = "Block by Schedule" }
        radioGroup.addView(rbAlways)
        radioGroup.addView(rbDaily)
        radioGroup.addView(rbSchedule)
        container.addView(radioGroup)

        val dailyLayout = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val dailyMinutesEdit = EditText(ctx).apply {
            hint = "Allowed minutes per day (e.g. 15)"
            inputType = InputType.TYPE_CLASS_NUMBER
            setText((existing?.dailyLimitMinutes ?: 15).toString())
        }
        dailyLayout.addView(dailyMinutesEdit)
        container.addView(dailyLayout)

        var startMin = existing?.scheduleStartMinute ?: (9 * 60)
        var endMin = existing?.scheduleEndMinute ?: (17 * 60)
        val dayLabels = arrayOf("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
        val initialDaysMask = existing?.daysMask ?: 127
        val dayBoxes = ArrayList<CheckBox>()

        val scheduleLayout = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val startBtn = Button(ctx).apply {
            text = "Start Time: ${FocusManager.formatMinutes(startMin)}"
            setOnClickListener {
                TimePickerDialog(ctx, { _, h, m ->
                    startMin = h * 60 + m
                    text = "Start Time: ${FocusManager.formatMinutes(startMin)}"
                }, startMin / 60, startMin % 60, true).show()
            }
        }
        val endBtn = Button(ctx).apply {
            text = "End Time: ${FocusManager.formatMinutes(endMin)}"
            setOnClickListener {
                TimePickerDialog(ctx, { _, h, m ->
                    endMin = h * 60 + m
                    text = "End Time: ${FocusManager.formatMinutes(endMin)}"
                }, endMin / 60, endMin % 60, true).show()
            }
        }
        scheduleLayout.addView(startBtn)
        scheduleLayout.addView(endBtn)

        val daysRow1 = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        val daysRow2 = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        for (i in dayLabels.indices) {
            val cb = CheckBox(ctx).apply {
                text = dayLabels[i]
                isChecked = (initialDaysMask and (1 shl i)) != 0
            }
            dayBoxes.add(cb)
            if (i < 4) daysRow1.addView(cb) else daysRow2.addView(cb)
        }
        scheduleLayout.addView(daysRow1)
        scheduleLayout.addView(daysRow2)
        container.addView(scheduleLayout)

        fun updateSections(checkedId: Int) {
            dailyLayout.visibility = if (checkedId == rbDaily.id) View.VISIBLE else View.GONE
            scheduleLayout.visibility = if (checkedId == rbSchedule.id) View.VISIBLE else View.GONE
        }

        val initialMode = existing?.mode ?: FocusRuleMode.ALWAYS_BLOCK
        val initialCheckId = when (initialMode) {
            FocusRuleMode.ALWAYS_BLOCK -> rbAlways.id
            FocusRuleMode.DAILY_LIMIT -> rbDaily.id
            FocusRuleMode.SCHEDULE -> rbSchedule.id
        }
        radioGroup.check(initialCheckId)
        updateSections(initialCheckId)
        radioGroup.setOnCheckedChangeListener { _, checkedId -> updateSections(checkedId) }

        MaterialAlertDialogBuilder(ctx)
            .setTitle(if (existing == null) "Add Focus Rule" else "Edit Focus Rule")
            .setView(scroll)
            .setPositiveButton(R.string.action_ok) { _, _ ->
                val rawPattern = patternEdit.text.toString()
                val mode = when (radioGroup.checkedRadioButtonId) {
                    rbDaily.id -> FocusRuleMode.DAILY_LIMIT
                    rbSchedule.id -> FocusRuleMode.SCHEDULE
                    else -> FocusRuleMode.ALWAYS_BLOCK
                }
                val mins = (dailyMinutesEdit.text.toString().toIntOrNull() ?: 15).coerceIn(1, 1440)
                var mask = 0
                for (i in dayBoxes.indices) {
                    if (dayBoxes[i].isChecked) mask = mask or (1 shl i)
                }
                if (mask == 0) mask = 127

                val rule = (existing ?: FocusRule(pattern = rawPattern)).copy(
                    pattern = rawPattern,
                    mode = mode,
                    dailyLimitMinutes = mins,
                    scheduleStartMinute = startMin,
                    scheduleEndMinute = endMin,
                    daysMask = mask
                )
                if (!FocusManager.addOrUpdateRule(ctx, rule)) {
                    Toast.makeText(ctx, "Invalid, duplicate, or blocked by active Lock", Toast.LENGTH_SHORT).show()
                }
                refreshUi()
            }
            .setNegativeButton(R.string.action_cancel, null)
            .launch()
    }

    private fun buildRuleSummary(rule: FocusRule): String {
        val today = TrustedClock.todayDateKey()
        return when (rule.mode) {
            FocusRuleMode.ALWAYS_BLOCK -> "Always blocked"
            FocusRuleMode.DAILY_LIMIT -> {
                val usedMin = if (rule.lastUsageDateKey == today) rule.usedSecondsToday / 60 else 0
                "Daily limit: ${usedMin}m / ${rule.dailyLimitMinutes}m used today"
            }
            FocusRuleMode.SCHEDULE -> {
                "Schedule: ${FocusManager.formatMinutes(rule.scheduleStartMinute)}–${FocusManager.formatMinutes(rule.scheduleEndMinute)} (${formatDays(rule.daysMask)})"
            }
        }
    }

    private fun formatDays(mask: Int): String {
        if (mask == 127) return "Every day"
        val names = arrayOf("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
        val selected = ArrayList<String>()
        for (i in names.indices) {
            if ((mask and (1 shl i)) != 0) selected.add(names[i])
        }
        return if (selected.isEmpty()) "Every day" else selected.joinToString(", ")
    }

    private fun formatDuration(ms: Long): String {
        val totalMin = (ms / 60_000L).coerceAtLeast(1L)
        val days = totalMin / (24 * 60)
        val hours = (totalMin % (24 * 60)) / 60
        val mins = totalMin % 60
        return when {
            days > 0 -> "${days}d ${hours}h ${mins}m"
            hours > 0 -> "${hours}h ${mins}m"
            else -> "${mins}m"
        }
    }

    private fun wrapInPadding(view: View): LinearLayout {
        val ctx = requireContext()
        val pad = (20 * resources.displayMetrics.density).toInt()
        return LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, pad / 2)
            addView(view)
        }
    }

    private fun showLockedToast() {
        context?.let {
            Toast.makeText(it, "Focus settings are locked! Cannot disable or weaken.", Toast.LENGTH_SHORT).show()
        }
    }
}
