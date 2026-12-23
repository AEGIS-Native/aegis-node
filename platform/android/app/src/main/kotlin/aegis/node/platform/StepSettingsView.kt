package aegis.node.platform

import android.app.Activity
import android.graphics.Typeface
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.Switch
import android.widget.TextView

/** Step 2: Settings. Recommended values fill only fields the owner never set,
 * and the Recommended badge stands beside a value only while it is the recommended one. */
internal class StepSettingsView(
    private val activity: Activity,
    private val totalRamMiB: Long,
    initial: SettingsDraft,
    private val onSave: (SettingsDraft) -> Unit
) {
    val scrollView: ScrollView
    val body: LinearLayout
    val moreLimits: FoldSection

    private val batteryTitle: TextView
    private val batteryCheck: CheckBox
    private val batteryLabel: TextView
    private val batteryChip: TextView
    private val batterySeek: SeekBar
    private val powerTitle: TextView
    private val powerValue: TextView
    private val powerChip: TextView
    private val chargingSwitch: Switch
    private val powerNote: TextView
    private val thermalTitle: TextView
    private val thermalValue: TextView
    private val thermalChip: TextView
    private val thermalNote: TextView
    private val cpuTitle: TextView
    private val cpuCheck: CheckBox
    private val cpuLabel: TextView
    private val cpuChip: TextView
    private val cpuSeek: SeekBar
    private val cpuNote: TextView
    private val memoryTitle: TextView
    private val memoryLabel: TextView
    private val memoryChip: TextView
    private val memorySeek: SeekBar
    private val memoryNote: TextView
    private val saverTitle: TextView
    private val saverValue: TextView
    private val saverChip: TextView
    private val saverSwitch: Switch
    private val saverNote: TextView
    private val saveBtn: Button
    private val feedback: TextView

    private var updating = false
    private var lastSample: AndroidResourceSample? = null

    private var batteryCap = initial.batteryCap
    private var batteryPercent = initial.batteryPercent.coerceIn(0, 100)
    private var chargingOnly = initial.chargingOnly
    private var memoryMiB = initial.memoryMiB.coerceIn(1L, totalRamMiB.coerceAtLeast(1L))
    private var cpuCap = initial.cpuCap
    private var cpuMinutes = initial.cpuMinutes.coerceIn(0, ContinuousAllocation.MAX_SERIAL_MINUTES)
    private var allowPowerSaver = initial.allowPowerSaver
    private var startAfterRestart = initial.startAfterRestart
    private val againSwitch: Switch

    init {
        val c = activity
        val maxMem = totalRamMiB.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        scrollView = ScrollView(c).apply {
            isFillViewport = true
            clipToPadding = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT
            )
        }
        body = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(c.dpInt(16), c.dpInt(14), c.dpInt(16), c.dpInt(24))
        }
        body.addView(TextView(c).apply {
            text = c.getString(R.string.action_settings)
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.HEADLINE))
            setPadding(0, 0, 0, c.dpInt(10))
        })

        val card = makeCardBase(c)

        batteryTitle = TextView(c).apply {
            text = c.getString(R.string.settings_battery_title)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.LABEL))
        }
        batteryCheck = CheckBox(c).apply {
            text = c.getString(R.string.limits_set_battery)
            isChecked = batteryCap
        }
        batteryLabel = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.LABEL))
        }
        batteryChip = makeRecommendedChip(c)
        batterySeek = SeekBar(c).apply {
            max = 100
            progress = batteryPercent
            isEnabled = batteryCap
        }
        powerTitle = TextView(c).apply {
            text = c.getString(R.string.settings_power_mode)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.LABEL))
            setPadding(0, c.dpInt(12), 0, 0)
        }
        powerValue = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.LABEL))
        }
        powerChip = makeRecommendedChip(c)
        chargingSwitch = Switch(c).apply {
            text = c.getString(R.string.limits_charging)
            isChecked = chargingOnly
            setPadding(0, c.dpInt(6), 0, c.dpInt(2))
        }
        powerNote = TextView(c).apply {
            text = c.getString(R.string.settings_power_note)
            textSize = 12f
            setTextColor(color(Palette.NOTE))
        }
        thermalTitle = TextView(c).apply {
            text = c.getString(R.string.settings_thermal_guard)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.LABEL))
            setPadding(0, c.dpInt(12), 0, 0)
        }
        thermalValue = TextView(c).apply {
            text = c.getString(R.string.settings_thermal_standard)
            textSize = 13f
            setTextColor(color(Palette.LABEL))
        }
        thermalChip = makeRecommendedChip(c).apply { visibility = View.VISIBLE }
        thermalNote = TextView(c).apply {
            text = c.getString(R.string.settings_thermal_note)
            textSize = 12f
            setTextColor(color(Palette.NOTE))
        }
        cpuTitle = TextView(c).apply {
            text = c.getString(R.string.settings_cpu_title)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.LABEL))
            setPadding(0, c.dpInt(12), 0, 0)
        }
        cpuCheck = CheckBox(c).apply {
            text = c.getString(R.string.limits_set_cpu)
            isChecked = cpuCap
        }
        cpuLabel = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.LABEL))
        }
        cpuChip = makeRecommendedChip(c)
        cpuSeek = SeekBar(c).apply {
            max = ContinuousAllocation.MAX_SERIAL_MINUTES
            progress = cpuMinutes
            isEnabled = cpuCap
        }
        cpuNote = TextView(c).apply {
            text = c.getString(R.string.settings_cpu_note)
            textSize = 12f
            setTextColor(color(Palette.NOTE))
        }
        card.addView(batteryTitle)
        card.addView(batteryCheck)
        card.addView(makeValueRow(c, batteryLabel, batteryChip))
        card.addView(batterySeek)
        card.addView(powerTitle)
        card.addView(makeValueRow(c, powerValue, powerChip))
        card.addView(chargingSwitch)
        card.addView(powerNote)
        card.addView(thermalTitle)
        card.addView(makeValueRow(c, thermalValue, thermalChip))
        card.addView(thermalNote)
        card.addView(cpuTitle)
        card.addView(cpuCheck)
        card.addView(makeValueRow(c, cpuLabel, cpuChip))
        card.addView(cpuSeek)
        card.addView(cpuNote)

        moreLimits = makeFold(c, c.getString(R.string.settings_more_limits), startOpen = false)
        memoryTitle = TextView(c).apply {
            text = c.getString(R.string.settings_memory_title)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.LABEL))
        }
        memoryLabel = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.LABEL))
        }
        memoryChip = makeRecommendedChip(c)
        memorySeek = SeekBar(c).apply {
            max = maxMem.coerceAtLeast(1)
            progress = memoryMiB.coerceAtMost(maxMem.toLong()).toInt().coerceAtLeast(1)
        }
        memoryNote = TextView(c).apply {
            text = c.getString(R.string.settings_memory_note)
            textSize = 12f
            setTextColor(color(Palette.NOTE))
        }
        saverTitle = TextView(c).apply {
            text = c.getString(R.string.settings_power_saver_title)
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.LABEL))
            setPadding(0, c.dpInt(12), 0, 0)
        }
        saverValue = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.LABEL))
        }
        saverChip = makeRecommendedChip(c)
        saverSwitch = Switch(c).apply {
            text = c.getString(R.string.limits_power_saver)
            isChecked = allowPowerSaver
            setPadding(0, c.dpInt(6), 0, c.dpInt(2))
        }
        saverNote = TextView(c).apply {
            text = c.getString(R.string.settings_power_saver_note)
            textSize = 12f
            setTextColor(color(Palette.NOTE))
        }
        moreLimits.content.addView(memoryTitle)
        moreLimits.content.addView(makeValueRow(c, memoryLabel, memoryChip))
        moreLimits.content.addView(memorySeek)
        moreLimits.content.addView(memoryNote)
        moreLimits.content.addView(saverTitle)
        moreLimits.content.addView(makeValueRow(c, saverValue, saverChip))
        moreLimits.content.addView(saverSwitch)
        moreLimits.content.addView(saverNote)

        saveBtn = Button(c).apply {
            text = c.getString(R.string.settings_save_start)
            textSize = 16f
            minimumHeight = c.dpInt(48)
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = c.dpInt(4) }
            stylePrimaryButton(this, Palette.PRIMARY, Palette.ON_PRIMARY, c)
        }
        feedback = TextView(c).apply {
            textSize = 12f
            setTextColor(color(Palette.SUB))
            setPadding(0, c.dpInt(6), 0, 0)
        }

        againSwitch = Switch(c).apply {
            text = c.getString(R.string.start_again_title)
            textSize = 15f
            isChecked = startAfterRestart
            setPadding(0, c.dpInt(14), 0, c.dpInt(2))
            setOnCheckedChangeListener { _, checked -> if (!updating) startAfterRestart = checked }
        }
        card.addView(againSwitch)
        card.addView(TextView(c).apply {
            text = c.getString(R.string.start_again_note)
            textSize = 12f
            setTextColor(color(Palette.NOTE))
        })
        body.addView(card)
        body.addView(moreLimits.card)
        body.addView(saveBtn)
        body.addView(feedback)
        scrollView.addView(body)

        batteryCheck.setOnCheckedChangeListener { _, checked ->
            if (updating) return@setOnCheckedChangeListener
            batteryCap = checked
            batterySeek.isEnabled = checked
            renderLabels(lastSample ?: AndroidResources.read(c))
            renderRecommended()
        }
        cpuCheck.setOnCheckedChangeListener { _, checked ->
            if (updating) return@setOnCheckedChangeListener
            cpuCap = checked
            cpuSeek.isEnabled = checked
            renderLabels(lastSample ?: AndroidResources.read(c))
            renderRecommended()
        }
        chargingSwitch.setOnCheckedChangeListener { _, checked ->
            if (updating) return@setOnCheckedChangeListener
            chargingOnly = checked
            renderLabels(lastSample ?: AndroidResources.read(c))
            renderRecommended()
        }
        saverSwitch.setOnCheckedChangeListener { _, checked ->
            if (updating) return@setOnCheckedChangeListener
            allowPowerSaver = checked
            renderLabels(lastSample ?: AndroidResources.read(c))
            renderRecommended()
        }
        batterySeek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                if (updating) return
                batteryPercent = progress
                renderLabels(lastSample ?: AndroidResources.read(c))
                renderRecommended()
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        memorySeek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                if (updating) return
                memoryMiB = progress.toLong()
                renderLabels(lastSample ?: AndroidResources.read(c))
                renderRecommended()
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        cpuSeek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                if (updating) return
                cpuMinutes = progress
                renderLabels(lastSample ?: AndroidResources.read(c))
                renderRecommended()
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        saveBtn.setOnClickListener {
            hideKeyboard(activity, scrollView, activity.currentFocus)
            val draft = currentDraft()
            val err = NodeLiveStatus.validateSliderLimits(
                draft.ownerBatteryChoice(),
                draft.memoryMiB,
                totalRamMiB,
                draft.ownerCpuChoice()
            )
            if (err != null) {
                showResult(activity, feedback, err)
                return@setOnClickListener
            }
            onSave(draft)
        }

        renderLabels(AndroidResources.read(c))
        renderRecommended()
    }

    fun currentDraft(): SettingsDraft = SettingsDraft(
        batteryCap = batteryCap,
        batteryPercent = batteryPercent,
        chargingOnly = chargingOnly,
        memoryMiB = memoryMiB,
        cpuCap = cpuCap,
        cpuMinutes = cpuMinutes,
        allowPowerSaver = allowPowerSaver,
        startAfterRestart = startAfterRestart
    )

    fun setDraft(next: SettingsDraft) {
        updating = true
        batteryCap = next.batteryCap
        batteryPercent = next.batteryPercent.coerceIn(0, 100)
        chargingOnly = next.chargingOnly
        memoryMiB = next.memoryMiB.coerceIn(1L, totalRamMiB.coerceAtLeast(1L))
        cpuCap = next.cpuCap
        cpuMinutes = next.cpuMinutes.coerceIn(0, ContinuousAllocation.MAX_SERIAL_MINUTES)
        allowPowerSaver = next.allowPowerSaver
        startAfterRestart = next.startAfterRestart
        batteryCheck.isChecked = batteryCap
        batterySeek.isEnabled = batteryCap
        batterySeek.progress = batteryPercent
        chargingSwitch.isChecked = chargingOnly
        memorySeek.progress = memoryMiB.coerceAtMost(memorySeek.max.toLong()).toInt().coerceAtLeast(1)
        cpuCheck.isChecked = cpuCap
        cpuSeek.isEnabled = cpuCap
        cpuSeek.progress = cpuMinutes
        saverSwitch.isChecked = allowPowerSaver
        againSwitch.isChecked = startAfterRestart
        updating = false
        renderLabels(lastSample ?: AndroidResources.read(activity))
        renderRecommended()
    }

    fun setFromRunning(fromRunning: Boolean) {
        saveBtn.setTextIfChanged(
            activity.getString(if (fromRunning) R.string.settings_save_changes else R.string.settings_save_start)
        )
    }

    fun setFeedback(message: String) {
        feedback.setTextIfChanged(message)
    }

    fun updateSample(sample: AndroidResourceSample?) {
        lastSample = sample
        renderLabels(sample)
        renderRecommended()
    }

    private fun currentDraftForFlags(): SettingsDraft = currentDraft()

    private fun renderLabels(sample: AndroidResourceSample?) {
        val c = activity
        val unknown = c.getString(R.string.limits_unknown)
        val curBat = sample?.batteryPercent?.let { "$it%" } ?: unknown
        batteryLabel.setTextIfChanged(
            if (batteryCap) {
                c.getString(R.string.limits_battery_label, batteryPercent, curBat)
            } else {
                c.getString(R.string.limits_battery_label_none, curBat)
            }
        )
        val draft = currentDraftForFlags()
        powerValue.setTextIfChanged(
            if (chargingOnly) {
                c.getString(R.string.settings_power_charger_only)
            } else {
                c.getString(R.string.settings_power_allow, draft.effectiveBatteryPercent())
            }
        )
        val curAvail = sample?.availableMemoryBytes?.let { "${it / 1048576L} MiB" } ?: unknown
        memoryLabel.setTextIfChanged(
            c.getString(R.string.limits_memory_label, memoryMiB, totalRamMiB, curAvail)
        )
        cpuLabel.setTextIfChanged(
            if (cpuCap) c.getString(R.string.limits_cpu_label, cpuMinutes)
            else c.getString(R.string.limits_cpu_label_none)
        )
        saverValue.setTextIfChanged(
            c.getString(if (allowPowerSaver) R.string.settings_power_saver_on else R.string.settings_power_saver_off)
        )
    }

    private fun renderRecommended() {
        val draft = currentDraftForFlags()
        batteryChip.setVisibilityIfChanged(if (draft.isBatteryRecommended()) View.VISIBLE else View.GONE)
        powerChip.setVisibilityIfChanged(if (draft.isPowerRecommended()) View.VISIBLE else View.GONE)
        thermalChip.setVisibilityIfChanged(View.VISIBLE)
        cpuChip.setVisibilityIfChanged(if (draft.isCpuRecommended()) View.VISIBLE else View.GONE)
        memoryChip.setVisibilityIfChanged(if (draft.isMemoryRecommended(totalRamMiB)) View.VISIBLE else View.GONE)
        saverChip.setVisibilityIfChanged(if (draft.isPowerSaverRecommended()) View.VISIBLE else View.GONE)
    }
}
