package aegis.node.platform

import android.app.Activity
import android.graphics.Paint
import android.graphics.drawable.GradientDrawable
import android.graphics.text.LineBreaker
import android.graphics.Typeface
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Step 3: Running. Headline and sentence, AEGIS shield stage, month and last job,
 * engine terminal strip, Start/Stop, Settings and Connection, folded Details. */
internal class StepRunningView(
    private val activity: Activity,
    private val onStart: () -> Unit,
    private val onStop: () -> Unit,
    private val onOpenSettings: () -> Unit,
    private val onOpenConnection: () -> Unit,
    private val onRefreshStatus: () -> Unit,
    private val onRepairLedger: () -> Unit,
    private val onLookForVersion: () -> Unit,
    private val onOpenLastJob: (String) -> Unit
) {
    val root: FrameLayout
    val scrollView: ScrollView
    private val page: StageScroll
    private val fade: View
    val body: LinearLayout
    val detailsFold: FoldSection

    private val headlineGroup: LinearLayout
    private val headlineText: TextView
    private val missionsFact: TextView
    private val cpuFact: TextView
    private val batteryFact: TextView
    private val happened: LinearLayout
    private var lastHappened: List<Happened.Line>? = null
    private val sentenceText: TextView
    private val scheduleText: TextView
    private val stageView: AegisShieldStageView
    private val lastJobLink: TextView
    private val missionLink: TextView
    private var missionUrl: String? = null
    private val terminalText: TextView
    private val actionButton: Button
    private val newWordsButton: Button
    private val feedback: TextView
    private val stateBadge: TextView
    private val wakeSummary: TextView
    private val countersText: TextView
    private val cpuProgressBar: ProgressBar
    private val activeMissionText: TextView
    private val limitsSummaryText: TextView
    private val deviceStatusText: TextView
    private val refreshBtn: Button
    private val repairBtn: Button
    private val updateBtn: Button

    private var currentLastJobUrl: String? = null
    private var lastAction: HomeAction? = null
    private var lastActionEnabled: Boolean? = null
    private var lastTerminalSignature: String? = null
    private var lastBadgeSignature: String? = null
    private var lastHeaderDescription: String? = null
    private var lastCpuProgress: Int? = null
    private var lastLimitsSummary: String? = null

    init {
        val c = activity
        page = StageScroll(c).apply {
            isFillViewport = true
            clipToPadding = false
            overScrollMode = View.OVER_SCROLL_NEVER // a stretched page is a layer of its own, and the emblem needs the night behind it
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT
            )
        }
        scrollView = page
        body = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(c.dpInt(20), c.dpInt(8), c.dpInt(20), c.dpInt(24))
        }

        stageView = AegisShieldStageView(c)
        headlineText = TextView(c).apply {
            words(25f, Palette.HEADLINE, 700)
            letterSpacing = -0.02f
            gravity = Gravity.CENTER
        }
        sentenceText = TextView(c).apply {
            words(15f, Palette.SUB)
            setLineSpacing(0f, 1.2f)
            gravity = Gravity.CENTER
            maxWidth = c.dpInt(280)
            breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
            setPadding(0, c.dpInt(6), 0, 0)
        }
        headlineGroup = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            minimumHeight = c.dpInt(94) // two lines of words do not move the button
            isFocusable = true
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        headlineText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        sentenceText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        headlineGroup.addView(headlineText)
        headlineGroup.addView(sentenceText, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))

        fun fact(name: Int): Pair<LinearLayout, TextView> {
            val value = TextView(c).apply {
                words(20f, Palette.TEXT, 600)
                fontFeatureSettings = "tnum"
                gravity = Gravity.CENTER
            }
            val cell = LinearLayout(c).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(c.dpInt(4), c.dpInt(12), c.dpInt(4), c.dpInt(12))
                addView(value)
                addView(TextView(c).apply {
                    text = c.getString(name)
                    words(12.5f, Palette.NOTE)
                    gravity = Gravity.CENTER
                })
            }
            return cell to value
        }
        val facts = LinearLayout(c).apply { orientation = LinearLayout.HORIZONTAL }
        val (missionsCell, missions) = fact(R.string.fact_missions)
        val (cpuCell, cpu) = fact(R.string.fact_cpu)
        val (batteryCell, battery) = fact(R.string.fact_battery)
        missionsFact = missions
        cpuFact = cpu
        batteryFact = battery
        listOf(missionsCell, cpuCell, batteryCell).forEachIndexed { i, cell ->
            if (i > 0) facts.addView(hairline(c), LinearLayout.LayoutParams(c.dpInt(1).coerceAtLeast(1), LinearLayout.LayoutParams.MATCH_PARENT))
            facts.addView(cell, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f))
        }

        happened = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            minimumHeight = c.dpInt(112) // three lines: what stands below does not move while they arrive
        }
        lastJobLink = TextView(c).apply {
            text = c.getString(R.string.link_last_job)
            words(14f, Palette.LINK)
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            minimumHeight = c.dpInt(48)
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            visibility = View.GONE
            setOnClickListener { currentLastJobUrl?.let(onOpenLastJob) }
        }
        missionLink = TextView(c).apply {
            words(14f, Palette.LINK)
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            minimumHeight = c.dpInt(48)
            gravity = Gravity.CENTER
            maxWidth = c.dpInt(300)
            breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
            isClickable = true
            isFocusable = true
            visibility = View.GONE
            setOnClickListener { missionUrl?.let(onOpenLastJob) }
        }
        scheduleText = TextView(c).apply {
            words(13.5f, Palette.NOTE)
            setPadding(0, c.dpInt(4), 0, c.dpInt(4))
        }

        terminalText = TextView(c).apply {
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setTextColor(color(Palette.TERMINAL_TEXT))
            background = roundedDrawable(Palette.TERMINAL, 4, Palette.HAIRLINE, context = c)
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            setLineSpacing(0f, 1.15f)
            contentDescription = c.getString(R.string.terminal_content_desc)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = c.dpInt(12); bottomMargin = c.dpInt(12) }
        }

        actionButton = Button(c).apply {
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            setOnClickListener {
                when (lastAction) {
                    HomeAction.STOP -> onStop()
                    HomeAction.START -> onStart()
                    HomeAction.CONNECT -> onOpenConnection()
                    null -> Unit
                }
            }
        }
        newWordsButton = Button(c).apply {
            text = c.getString(R.string.action_start)
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            styleMainButton(this, c, quiet = false)
            visibility = View.GONE
            setOnClickListener { onStart() }
        }
        feedback = TextView(c).apply {
            words(13.5f, Palette.NOTE)
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(0, c.dpInt(8), 0, 0)
        }
        val secondaryRow = LinearLayout(c).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = c.dpInt(8)
                bottomMargin = c.dpInt(14)
            }
        }
        val settingsBtn = Button(c).apply {
            text = c.getString(R.string.action_settings)
            textSize = 14f
            minimumHeight = c.dpInt(44)
            setPadding(c.dpInt(8), c.dpInt(8), c.dpInt(8), c.dpInt(8))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = c.dpInt(8)
            }
            styleSecondaryButton(this, c)
            setOnClickListener { onOpenSettings() }
        }
        val connectionBtn = Button(c).apply {
            text = c.getString(R.string.title_connection)
            textSize = 14f
            minimumHeight = c.dpInt(44)
            setPadding(c.dpInt(8), c.dpInt(8), c.dpInt(8), c.dpInt(8))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            styleSecondaryButton(this, c)
            setOnClickListener { onOpenConnection() }
        }
        secondaryRow.addView(settingsBtn)
        secondaryRow.addView(connectionBtn)

        detailsFold = makeFold(c, c.getString(R.string.title_details), startOpen = false)
        if (BuildConfig.SCOPE_NOTICE.isNotEmpty()) detailsFold.content.addView(TextView(c).apply {
            text = BuildConfig.SCOPE_NOTICE
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.TEXT))
            setPadding(0, 0, 0, c.dpInt(8))
        })
        stateBadge = TextView(c).apply {
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setPadding(c.dpInt(12), c.dpInt(6), c.dpInt(12), c.dpInt(6))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = c.dpInt(8) }
        }
        wakeSummary = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.SUB))
        }
        countersText = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.LABEL))
            setPadding(0, c.dpInt(6), 0, c.dpInt(4))
        }
        cpuProgressBar = ProgressBar(c, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 1000
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                c.dpInt(8)
            ).apply { bottomMargin = c.dpInt(8) }
        }
        activeMissionText = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.ACCENT))
            visibility = View.GONE
            setPadding(0, 0, 0, c.dpInt(6))
        }
        limitsSummaryText = TextView(c).apply {
            textSize = 12f
            setTextColor(color(Palette.NOTE))
            setPadding(0, 0, 0, c.dpInt(4))
        }
        deviceStatusText = TextView(c).apply {
            textSize = 12f
            setTextColor(color(Palette.NOTE))
        }
        refreshBtn = Button(c).apply {
            text = c.getString(R.string.details_refresh)
            minimumHeight = c.dpInt(44)
            styleSecondaryButton(this, c)
            setOnClickListener { onRefreshStatus() }
        }
        updateBtn = Button(c).apply {
            text = c.getString(R.string.updater_look)
            minimumHeight = c.dpInt(44)
            styleSecondaryButton(this, c)
            setOnClickListener { onLookForVersion() }
        }
        repairBtn = Button(c).apply {
            text = c.getString(R.string.details_repair)
            minimumHeight = c.dpInt(44)
            styleSecondaryButton(this, c)
            visibility = if (BuildConfig.FLAVOR == "trial") View.VISIBLE else View.GONE
            setOnClickListener { onRepairLedger() }
        }
        detailsFold.content.addView(stateBadge)
        detailsFold.content.addView(wakeSummary)
        detailsFold.content.addView(countersText)
        detailsFold.content.addView(cpuProgressBar)
        detailsFold.content.addView(activeMissionText)
        detailsFold.content.addView(limitsSummaryText)
        detailsFold.content.addView(deviceStatusText)
        detailsFold.content.addView(terminalText)
        detailsFold.content.addView(updateBtn)
        detailsFold.content.addView(refreshBtn)
        detailsFold.content.addView(repairBtn)

        fun wide(top: Int) = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = c.dpInt(top) }
        body.addView(stageView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { gravity = Gravity.CENTER_HORIZONTAL })
        body.addView(headlineGroup, wide(16))
        body.addView(missionLink, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { gravity = Gravity.CENTER_HORIZONTAL })
        body.addView(hairline(c).apply { layoutParams = wide(16).apply { height = c.dpInt(1).coerceAtLeast(1) } })
        body.addView(facts, wide(0))
        body.addView(hairline(c))
        body.addView(newWordsButton, wide(16))
        body.addView(actionButton, wide(16))
        body.addView(feedback, wide(0))
        body.addView(happened, wide(8))
        body.addView(lastJobLink)
        body.addView(scheduleText)
        body.addView(secondaryRow)
        body.addView(detailsFold.card)
        scrollView.addView(body)
        page.stage = stageView
        page.button = actionButton
        // The page runs on under the system's bar and fades out there; no line of words is cut.
        fade = View(c).apply {
            background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(color(Palette.NIGHT) and 0xFFFFFF, color(Palette.NIGHT)))
        }
        root = FrameLayout(c)
        root.addView(scrollView)
        root.addView(fade, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, c.dpInt(40), Gravity.BOTTOM))
    }

    fun setBottomBar(px: Int) {
        page.barPx = px
        body.setPadding(body.paddingLeft, body.paddingTop, body.paddingRight, activity.dpInt(40) + px)
        fade.layoutParams = fade.layoutParams.apply { height = activity.dpInt(40) + px }
    }

    fun renderHeader(headline: String, sentence: String, schedule: String, spoken: String = sentence) {
        if (headlineText.text.toString() != headline) page.fitAnew()
        headlineText.setTextIfChanged(headline)
        sentenceText.setTextIfChanged(sentence)
        sentenceText.setVisibilityIfChanged(if (sentence.isEmpty()) View.GONE else View.VISIBLE)
        scheduleText.setTextIfChanged(schedule)
        val description = listOf(headline, spoken).filter { it.isNotEmpty() }.joinToString(". ")
        if (lastHeaderDescription != description) {
            headlineGroup.contentDescription = description
            lastHeaderDescription = description
        }
    }

    /** What the phone works for; a press opens its page on the Hub. */
    fun renderMission(words: String?, url: String?) {
        missionUrl = url
        if (words != null) missionLink.setTextIfChanged(words)
        missionLink.setVisibilityIfChanged(if (words == null || url == null) View.GONE else View.VISIBLE)
    }

    /** Start under new words, for a Node that is on already; Stop stays below it. */
    fun renderNewWords(asks: Boolean) = newWordsButton.setVisibilityIfChanged(if (asks) View.VISIBLE else View.GONE)

    fun renderStage(mode: StageMode) = stageView.setMode(mode)

    fun renderFacts(missions: Long, cpu: String, battery: String, lastJobUrl: String?) {
        missionsFact.setTextIfChanged(missions.toString())
        cpuFact.setTextIfChanged(cpu)
        batteryFact.setTextIfChanged(battery)
        currentLastJobUrl = lastJobUrl
        lastJobLink.setVisibilityIfChanged(if (lastJobUrl == null) View.GONE else View.VISIBLE)
    }

    /** The last three things that happened, newest first and brightest. */
    fun renderHappened() {
        val lines = Happened.latest(AndroidBackground.terminal.recent(20))
        if (lines == lastHappened) return
        lastHappened = lines
        happened.removeAllViews()
        val clock = SimpleDateFormat("HH:mm", Locale.US)
        if (lines.isEmpty()) happened.addView(TextView(activity).apply {
            text = activity.getString(R.string.terminal_empty)
            words(14f, Palette.NOTE)
            setPadding(0, activity.dpInt(8), 0, activity.dpInt(8))
        })
        lines.forEachIndexed { i, line ->
            if (i > 0) happened.addView(hairline(activity))
            happened.addView(LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, activity.dpInt(8), 0, activity.dpInt(8))
                addView(TextView(activity).apply {
                    text = clock.format(Date(line.timestampMs))
                    words(12.5f, Palette.NOTE)
                    fontFeatureSettings = "tnum"
                    setPadding(0, activity.dpInt(1), activity.dpInt(12), 0)
                })
                addView(TextView(activity).apply {
                    text = activity.getString(Happened.res(line.key))
                    words(14f, if (i == 0) Palette.TEXT else Palette.SUB)
                }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            })
        }
        finishWords(happened)
    }

    fun renderAction(action: HomeAction, actionText: String, enabled: Boolean) {
        actionButton.setTextIfChanged(actionText)
        if (lastAction != action) {
            lastAction = action
            styleMainButton(actionButton, activity, quiet = action == HomeAction.STOP)
        }
        if (lastActionEnabled != enabled) {
            actionButton.setPressable(enabled)
            lastActionEnabled = enabled
        }
    }

    fun renderTerminal() {
        val events = AndroidBackground.terminal.recent(5)
        val signature = events.joinToString("\n") { "${it.timestampMs}|${it.tag}|${it.level}|${it.message}" }
        if (signature == lastTerminalSignature) return
        lastTerminalSignature = signature
        if (events.isEmpty()) {
            terminalText.text = activity.getString(R.string.terminal_empty)
            terminalText.setTextColor(color(Palette.TERMINAL_DIM))
            return
        }
        val builder = SpannableStringBuilder()
        val format = SimpleDateFormat("HH:mm:ss", Locale.US)
        events.forEachIndexed { index, event ->
            if (index > 0) builder.append('\n')
            val timestamp = format.format(Date(event.timestampMs))
            appendColor(builder, "$timestamp  ", color(Palette.TERMINAL_DIM))
            appendColor(builder, event.tag.padEnd(8, ' ') + " ", event.level.colorHex)
            appendColor(builder, event.message, color(Palette.TERMINAL_TEXT))
        }
        terminalText.setTextColor(color(Palette.TERMINAL_TEXT))
        terminalText.text = builder
    }

    private fun appendColor(builder: SpannableStringBuilder, text: String, colorInt: Int) {
        val start = builder.length
        builder.append(text)
        builder.setSpan(
            ForegroundColorSpan(colorInt),
            start,
            builder.length,
            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
        )
    }

    fun renderDetails(
        state: NodeUiState,
        stateWords: String,
        wakeLine: String,
        countersLine: String,
        cpuProgress: Int?,
        activeMissionLine: String?,
        limitsSummary: String,
        deviceStatus: String,
        refreshEnabled: Boolean,
        repairEnabled: Boolean
    ) {
        val badgeSignature = "$state|$stateWords"
        if (lastBadgeSignature != badgeSignature) {
            lastBadgeSignature = badgeSignature
            stateBadge.setTextIfChanged(stateWords)
            val (bg, fg) = Palette.chipOf(state)
            stateBadge.setTextColor(color(fg))
            stateBadge.background = roundedDrawable(bg, 99, context = activity)
        }
        wakeSummary.setTextIfChanged(wakeLine)
        countersText.setTextIfChanged(countersLine)
        if (cpuProgress == null) {
            cpuProgressBar.setVisibilityIfChanged(View.GONE)
        } else {
            cpuProgressBar.setVisibilityIfChanged(View.VISIBLE)
            if (lastCpuProgress != cpuProgress) {
                cpuProgressBar.progress = cpuProgress
                lastCpuProgress = cpuProgress
            }
        }
        if (activeMissionLine == null) {
            activeMissionText.setVisibilityIfChanged(View.GONE)
        } else {
            activeMissionText.setVisibilityIfChanged(View.VISIBLE)
            activeMissionText.setTextIfChanged(activeMissionLine)
        }
        if (lastLimitsSummary != limitsSummary) {
            lastLimitsSummary = limitsSummary
            limitsSummaryText.setTextIfChanged(limitsSummary)
        }
        deviceStatusText.setTextIfChanged(deviceStatus)
        if (refreshBtn.isEnabled != refreshEnabled) refreshBtn.isEnabled = refreshEnabled
        if (repairBtn.isEnabled != repairEnabled) repairBtn.isEnabled = repairEnabled
    }

    fun showMessage(message: String) {
        showResult(activity, feedback, message)
        feedback.visibility = View.VISIBLE
    }

    /** Takes one of these words away when they are what stands there. */
    fun dropMessage(vararg words: String) {
        if (feedback.text?.toString() in words) {
            feedback.setTextIfChanged("")
            feedback.visibility = View.GONE
        }
    }

    fun setRepairEnabled(enabled: Boolean) {
        if (repairBtn.isEnabled != enabled) repairBtn.isEnabled = enabled
    }

    fun setActionEnabled(enabled: Boolean) {
        if (lastActionEnabled != enabled) {
            actionButton.setPressable(enabled)
            lastActionEnabled = enabled
        }
    }
}
