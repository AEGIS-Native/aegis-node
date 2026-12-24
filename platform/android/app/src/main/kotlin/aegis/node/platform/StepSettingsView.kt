package aegis.node.platform

import android.app.Activity
import android.view.Gravity
import android.view.View
import android.view.ViewOutlineProvider
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.Switch
import android.widget.TextView

/** Step 2: Settings. Recommended values fill only fields the owner never set,
 * and the sentence under the title says whether these are the recommended ones. */
internal class StepSettingsView(
    private val activity: Activity,
    private val totalRamMiB: Long,
    initial: SettingsDraft,
    private val onSave: (SettingsDraft) -> Unit
) {
    val root: LinearLayout
    val scrollView: ScrollView
    private val foot: LinearLayout
    val body: LinearLayout
    val moreLimits: FoldSection

    private val introText: TextView
    private val batteryValue: TextView
    private val batterySeek: SeekBar
    private val chargingSwitch: Switch
    private val cpuValue: TextView
    private val cpuSeek: SeekBar
    private val memoryLabel: TextView
    private val memorySeek: SeekBar
    private val saverSwitch: Switch
    private val updateSwitch: Switch
    private val seeSwitch: Switch
    private val testsSwitch: Switch
    private val testsRow: LinearLayout
    private val updateBlocked: TextView
    private lateinit var updateMobile: TextView
    private var mobileBuild = ""
    private var askedAt = 0L
    private var pressedAt = -1L
    private val startMeans: TextView
    val updateByItself get() = updateSwitch.isChecked
    val seeByItself get() = seeSwitch.isChecked
    val testsOn get() = testsSwitch.isChecked
    /** Shown only where the Hub gives such work. */
    fun showTests(shown: Boolean) = testsRow.setVisibilityIfChanged(if (shown) View.VISIBLE else View.GONE)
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
            overScrollMode = View.OVER_SCROLL_NEVER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT
            )
        }
        body = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(c.dpInt(20), c.dpInt(22), c.dpInt(20), c.dpInt(24))
        }
        body.addView(TextView(c).apply {
            text = c.getString(R.string.settings_headline)
            words(25f, Palette.HEADLINE, 700)
            letterSpacing = -0.02f
        })
        introText = TextView(c).apply {
            words(15f, Palette.SUB)
            breakStrategy = android.graphics.text.LineBreaker.BREAK_STRATEGY_BALANCED
            setLineSpacing(0f, 1.2f)
            setPadding(0, c.dpInt(6), 0, c.dpInt(12))
        }
        body.addView(introText)

        // One limit: its name, its value or switch at the right, a slider under both, one quiet sentence.
        fun row(into: LinearLayout, name: Int, right: View?, slider: SeekBar? = null, noteText: Int? = null) {
            if (into.childCount > 0 && into !== body) into.addView(hairline(c))
            into.addView(LinearLayout(c).apply {
                orientation = LinearLayout.VERTICAL
                val room = c.dpInt(if (right is Switch) 6 else 16) // a switch is 48 high for the finger already
                setPadding(0, room, 0, if (noteText != null) c.dpInt(16) else room)
                addView(LinearLayout(c).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    addView(TextView(c).apply {
                        text = c.getString(name)
                        words(16f, Palette.TEXT, 600)
                        if (right is Switch) importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO // the switch says its name itself
                    }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = c.dpInt(14) })
                    if (right != null) addView(right)
                })
                if (slider != null) {
                    slider.contentDescription = c.getString(name)
                    shapeSlider(slider)
                    addView(slider, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, c.dpInt(36)).apply { topMargin = c.dpInt(2) })
                }
                if (noteText != null) addView(TextView(c).apply {
                    text = c.getString(noteText)
                    words(13.5f, Palette.NOTE)
                    setPadding(0, c.dpInt(4), 0, 0)
                })
            })
        }
        fun value() = TextView(c).apply {
            words(16f, Palette.LINK, 600)
            fontFeatureSettings = "tnum"
        }
        fun switch(name: Int, on: Boolean) = Switch(c).apply {
            contentDescription = c.getString(name)
            minimumHeight = c.dpInt(48)
            isChecked = on
            shapeSwitch(this)
        }

        val rows = LinearLayout(c).apply { orientation = LinearLayout.VERTICAL }
        batteryValue = value()
        batterySeek = SeekBar(c).apply { max = SettingsScale.BATTERY_STEPS }
        cpuValue = value()
        cpuSeek = SeekBar(c).apply { max = SettingsScale.CPU_STEPS }
        chargingSwitch = switch(R.string.limits_charging, chargingOnly)
        againSwitch = switch(R.string.start_again_title, startAfterRestart)
        row(rows, R.string.settings_battery_title, batteryValue, batterySeek, R.string.settings_battery_note)
        row(rows, R.string.settings_cpu_title, cpuValue, cpuSeek, R.string.settings_cpu_note)
        row(rows, R.string.limits_charging, chargingSwitch)
        row(rows, R.string.start_again_title, againSwitch, noteText = R.string.start_again_note)
        row(rows, R.string.settings_thermal_guard, value().apply { text = c.getString(R.string.settings_thermal_standard) }, noteText = R.string.settings_thermal_note)

        moreLimits = makeFold(c, c.getString(R.string.settings_more_limits), startOpen = false)
        moreLimits.card.background = null
        moreLimits.card.setPadding(0, c.dpInt(4), 0, 0)
        memoryLabel = TextView(c).apply { words(13.5f, Palette.SUB) }
        memorySeek = SeekBar(c).apply {
            max = maxMem.coerceAtLeast(1)
            progress = memoryMiB.coerceAtMost(maxMem.toLong()).toInt().coerceAtLeast(1)
        }
        saverSwitch = switch(R.string.limits_power_saver, allowPowerSaver)
        row(moreLimits.content, R.string.settings_memory_title, null, memorySeek, R.string.settings_memory_note)
        moreLimits.content.addView(memoryLabel)
        row(moreLimits.content, R.string.limits_power_saver, saverSwitch, noteText = R.string.settings_power_saver_note)
        updateSwitch = switch(R.string.updater_switch_title, UpdateStore.read(c).auto)
        seeSwitch = switch(R.string.see_switch_title, SeeLooks.byItself(c))
        testsSwitch = switch(R.string.tests_switch_title, TestsWork.on(c))
        // A quiet line, no question: it opens a page for whoever looks.
        fun quiet(words: Int, open: () -> Unit) = TextView(c).apply {
            text = c.getString(words)
            words(13.5f, Palette.LINK)
            minimumHeight = c.dpInt(48)
            gravity = Gravity.CENTER_VERTICAL
            setOnClickListener { runCatching(open) }
        }
        row(moreLimits.content, R.string.updater_switch_title, updateSwitch, noteText = R.string.updater_switch_note)
        updateBlocked = quiet(R.string.updater_perm_still_off) { activity.startActivity(installPage(activity)) }
        moreLimits.content.addView(updateBlocked)
        updateMobile = quiet(R.string.update_mobile_on) {
            if (mobileBuild.isNotEmpty()) { UpdateJob.now(c.applicationContext, pressed = true, mobile = mobileBuild); mobileBuild = ""; pressedAt = askedAt; updateMobile.text = c.getString(R.string.update_mobile_on) }
        }.apply { visibility = View.GONE }
        moreLimits.content.addView(updateMobile)
        row(moreLimits.content, R.string.see_switch_title, seeSwitch, noteText = R.string.see_switch_note)
        testsRow = LinearLayout(c).apply { orientation = LinearLayout.VERTICAL; visibility = View.GONE }
        row(testsRow, R.string.tests_switch_title, testsSwitch, noteText = R.string.tests_switch_note)
        moreLimits.content.addView(testsRow)
        moreLimits.content.addView(hairline(c))
        moreLimits.content.addView(quiet(R.string.sleep_line_title) { activity.startActivity(android.content.Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) })
        moreLimits.content.addView(TextView(c).apply { text = c.getString(R.string.sleep_line_note); words(13.5f, Palette.NOTE) })
        moreLimits.content.addView(quiet(R.string.licences_title) { Licences.show(activity) })

        saveBtn = Button(c).apply {
            text = c.getString(R.string.settings_save_start)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = c.dpInt(4) }
            styleMainButton(this, c)
        }
        startMeans = TextView(c).apply {
            words(13.5f, Palette.SUB)
            setLineSpacing(0f, 1.15f)
            setPadding(0, 0, 0, c.dpInt(8))
        }
        feedback = TextView(c).apply {
            words(13.5f, Palette.SUB)
            visibility = View.GONE
            setPadding(0, c.dpInt(6), 0, 0)
        }
        body.addView(startMeans)
        body.addView(rows)
        body.addView(hairline(c))
        body.addView(moreLimits.card)
        scrollView.addView(body)
        scrollView.outlineProvider = ViewOutlineProvider.BOUNDS
        scrollView.clipToOutline = true // nothing of it shows behind or under the button
        scrollView.isVerticalFadingEdgeEnabled = true
        scrollView.setFadingEdgeLength(c.dpInt(28))
        // The button always stands there whole; the limits scroll away behind its edge.
        foot = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            addView(saveBtn)
            addView(feedback)
        }
        root = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            addView(scrollView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
            addView(foot)
        }
        setBottomBar(0)

        fun changed() {
            renderLabels(lastSample ?: AndroidResources.read(c))
        }
        againSwitch.setOnCheckedChangeListener { _, checked -> if (!updating) startAfterRestart = checked }
        chargingSwitch.setOnCheckedChangeListener { _, checked -> if (!updating) { chargingOnly = checked; changed() } }
        saverSwitch.setOnCheckedChangeListener { _, checked -> if (!updating) { allowPowerSaver = checked; changed() } }
        // Only a person's own move writes a value: a value between two steps stays as it was saved until it is moved.
        fun moved(seek: SeekBar, take: (Int) -> Unit) = seek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                if (updating || !fromUser) return
                take(progress)
                changed()
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })
        moved(batterySeek) { batteryCap = true; batteryPercent = SettingsScale.battery(it) }
        moved(cpuSeek) {
            val minutes = SettingsScale.cpuMinutes(it)
            cpuCap = minutes != null
            if (minutes != null) cpuMinutes = minutes
        }
        moved(memorySeek) { memoryMiB = it.toLong().coerceAtLeast(1L) }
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
                feedback.visibility = View.VISIBLE
                return@setOnClickListener
            }
            onSave(draft)
        }

        setDraft(currentDraft())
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
        batterySeek.progress = SettingsScale.batteryStep(currentDraft().effectiveBatteryPercent()) // the slider stands where the words say
        chargingSwitch.isChecked = chargingOnly
        memorySeek.progress = memoryMiB.coerceAtMost(memorySeek.max.toLong()).toInt().coerceAtLeast(1)
        cpuSeek.progress = SettingsScale.cpuStep(if (cpuCap) cpuMinutes else null)
        saverSwitch.isChecked = allowPowerSaver
        againSwitch.isChecked = startAfterRestart
        updating = false
        renderLabels(lastSample ?: AndroidResources.read(activity))
    }

    fun setBottomBar(px: Int) = activity.dpInt(20).let { foot.setPadding(it, activity.dpInt(8), it, activity.dpInt(16) + px) }

    fun setFromRunning(fromRunning: Boolean) {
        startMeans.setVisibilityIfChanged(if (fromRunning) View.GONE else View.VISIBLE)
        saveBtn.setTextIfChanged(
            activity.getString(if (fromRunning) R.string.settings_save_changes else R.string.settings_save_start)
        )
    }

    fun setFeedback(message: String) {
        feedback.setTextIfChanged(message)
        feedback.setVisibilityIfChanged(if (message.isEmpty()) View.GONE else View.VISIBLE)
    }

    /** One quiet line, only for a large version that waits for Wi-Fi: its size, and the one press that loads it over mobile data (NR-A-LOAD). */
    fun showLargeUpdate(s: UpdateState) {
        askedAt = s.askedAt
        if (pressedAt == s.askedAt) return // the press waits for its look; the line says so
        if (s.word == "loading" && updateMobile.visibility == View.VISIBLE) { mobileBuild = ""; return } // it goes on: the words stay, the press is gone
        val waits = s.word == "only_wifi" && s.build.isNotEmpty()
        mobileBuild = if (waits) s.build else ""
        if (waits) updateMobile.text = updateMobile.context.getString(R.string.update_mobile, s.version, UpdatePlan.megabytes(s.bytes))
        updateMobile.setVisibilityIfChanged(if (waits) View.VISIBLE else View.GONE)
    }

    /** Shown each time this screen opens; Android's page may have changed the answer. */
    fun showInstallAllowed(allowed: Boolean) = updateBlocked.setVisibilityIfChanged(if (allowed) View.GONE else View.VISIBLE)

    fun updateSample(sample: AndroidResourceSample?) {
        lastSample = sample
        renderLabels(sample)
    }

    private fun renderLabels(sample: AndroidResourceSample?) {
        val c = activity
        val unknown = c.getString(R.string.limits_unknown)
        val draft = currentDraft()
        introText.setTextIfChanged(c.getString(if (draft.isRecommended(totalRamMiB)) R.string.settings_recommended else R.string.settings_own))
        startMeans.setTextIfChanged(c.getString(R.string.sentence_ready, draft.effectiveBatteryPercent()))
        batteryValue.setTextIfChanged(c.getString(R.string.settings_battery_from, draft.effectiveBatteryPercent()))
        cpuValue.setTextIfChanged(
            if (!cpuCap) c.getString(R.string.settings_cpu_no_limit)
            else HomeScreen.cpuWords(cpuMinutes * 60_000_000L).let { (key, n) -> c.getString(homeStringRes(key), *n.toTypedArray()) }
        )
        val curAvail = sample?.availableMemoryBytes?.let { "${it / 1048576L} MiB" } ?: unknown
        memoryLabel.setTextIfChanged(
            c.getString(R.string.limits_memory_label, memoryMiB, totalRamMiB, curAvail)
        )
    }
}
