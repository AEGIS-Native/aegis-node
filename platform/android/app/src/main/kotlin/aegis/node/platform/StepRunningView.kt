package aegis.node.platform

import android.app.Activity
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.widget.Button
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
    private val onOpenLastJob: (String) -> Unit
) {
    val scrollView: ScrollView
    val body: LinearLayout
    val detailsFold: FoldSection

    private val headlineGroup: LinearLayout
    private val headlineText: TextView
    private val sentenceText: TextView
    private val scheduleText: TextView
    private val stageView: AegisShieldStageView
    private val stagePill: TextView
    private val monthText: TextView
    private val lastJobLink: TextView
    private val terminalText: TextView
    private val actionButton: Button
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

    private var currentLastJobUrl: String? = null
    private var lastStageState: NodeUiState? = null
    private var lastAction: HomeAction? = null
    private var lastActionEnabled: Boolean? = null
    private var lastTerminalSignature: String? = null
    private var lastBadgeSignature: String? = null
    private var lastHeaderDescription: String? = null
    private var lastCpuProgress: Int? = null
    private var lastLimitsSummary: String? = null

    init {
        val c = activity
        scrollView = ScrollView(c).apply {
            isFillViewport = true
            clipToPadding = false
            overScrollMode = View.OVER_SCROLL_NEVER // a stretched page is a layer of its own, and the emblem needs the night behind it
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT
            )
        }
        body = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(c.dpInt(16), c.dpInt(14), c.dpInt(16), c.dpInt(24))
        }

        headlineText = TextView(c).apply {
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            setTextColor(color(Palette.HEADLINE))
        }
        sentenceText = TextView(c).apply {
            textSize = 14f
            setTextColor(color(Palette.SUB))
            setPadding(0, c.dpInt(4), 0, 0)
        }
        scheduleText = TextView(c).apply {
            textSize = 13f
            setTextColor(color(Palette.SUB))
            setPadding(0, c.dpInt(4), 0, 0)
        }
        headlineGroup = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            isFocusable = true
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            setPadding(0, 0, 0, c.dpInt(12))
        }
        headlineText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        sentenceText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        scheduleText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        headlineGroup.addView(headlineText)
        headlineGroup.addView(sentenceText)
        headlineGroup.addView(scheduleText)

        val stageCard = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            minimumHeight = c.dpInt(172)
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(
                color(Palette.STAGE_TOP), color(Palette.STAGE_BOTTOM)
            )).apply { cornerRadius = c.dpInt(18).toFloat() }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = c.dpInt(14) }
        }
        stageView = AegisShieldStageView(c).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                gravity = Gravity.CENTER_HORIZONTAL
            }
        }
        stagePill = TextView(c).apply {
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setPadding(c.dpInt(12), c.dpInt(4), c.dpInt(12), c.dpInt(4))
            background = roundedDrawable(Palette.CHIP, 99, context = c)
            setTextColor(color(Palette.SUB))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = c.dpInt(4) }
        }
        stageCard.addView(stageView)
        stageCard.addView(stagePill)

        val contributionCard = makeCardBase(c)
        monthText = TextView(c).apply {
            textSize = 14f
            setTextColor(color(Palette.ACCENT))
            setPadding(0, 0, 0, c.dpInt(2))
        }
        lastJobLink = TextView(c).apply {
            text = c.getString(R.string.link_last_job)
            textSize = 14f
            setTextColor(color(Palette.LINK))
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            minimumHeight = c.dpInt(48)
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            visibility = View.GONE
            setOnClickListener { currentLastJobUrl?.let(onOpenLastJob) }
        }
        contributionCard.addView(monthText)
        contributionCard.addView(lastJobLink)

        terminalText = TextView(c).apply {
            minLines = 5 // the Stop button below does not move while lines arrive
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setTextColor(color(Palette.TERMINAL_TEXT))
            background = roundedDrawable(Palette.TERMINAL, 12, context = c)
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            setLineSpacing(0f, 1.15f)
            contentDescription = c.getString(R.string.terminal_content_desc)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = c.dpInt(14) }
        }

        actionButton = Button(c).apply {
            textSize = 18f
            minimumHeight = c.dpInt(50)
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
        feedback = TextView(c).apply {
            textSize = 12f
            setTextColor(color(Palette.SUB))
            setPadding(0, c.dpInt(4), 0, 0)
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
        detailsFold.content.addView(refreshBtn)
        detailsFold.content.addView(repairBtn)

        body.addView(headlineGroup)
        body.addView(stageCard)
        body.addView(contributionCard)
        body.addView(terminalText)
        body.addView(actionButton)
        body.addView(feedback)
        body.addView(secondaryRow)
        body.addView(detailsFold.card)
        scrollView.addView(body)
    }

    fun renderHeader(headline: String, sentence: String, schedule: String) {
        headlineText.setTextIfChanged(headline)
        sentenceText.setTextIfChanged(sentence)
        sentenceText.setVisibilityIfChanged(if (sentence.isEmpty()) View.GONE else View.VISIBLE)
        scheduleText.setTextIfChanged(schedule)
        scheduleText.setVisibilityIfChanged(if (schedule.isEmpty()) View.GONE else View.VISIBLE)
        val description = listOf(headline, sentence, schedule).filter { it.isNotEmpty() }.joinToString(" ")
        if (lastHeaderDescription != description) {
            headlineGroup.contentDescription = description
            lastHeaderDescription = description
        }
    }

    fun renderStage(mode: StageMode, state: NodeUiState, pillText: String) {
        stageView.setMode(mode)
        stagePill.setTextIfChanged(pillText)
        if (lastStageState != state) {
            lastStageState = state
            val (bg, fg) = Palette.chipOf(state)
            stagePill.setTextColor(color(fg))
            stagePill.background = roundedDrawable(bg, 99, context = activity)
        }
    }

    fun renderContribution(monthLine: String, lastJobUrl: String?) {
        monthText.setTextIfChanged(monthLine)
        currentLastJobUrl = lastJobUrl
        lastJobLink.setVisibilityIfChanged(if (lastJobUrl == null) View.GONE else View.VISIBLE)
    }

    fun renderAction(action: HomeAction, actionText: String, enabled: Boolean) {
        actionButton.setTextIfChanged(actionText)
        if (lastAction != action) {
            lastAction = action
            val stop = action == HomeAction.STOP
            stylePrimaryButton(
                actionButton,
                if (stop) Palette.STOP else Palette.PRIMARY,
                if (stop) Palette.STOP_TEXT else Palette.ON_PRIMARY,
                activity,
                if (stop) Palette.STOP_TEXT else null
            )
        }
        if (lastActionEnabled != enabled) {
            actionButton.isEnabled = enabled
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
        blockedReason: String?,
        wakeLine: String,
        countersLine: String,
        cpuProgress: Int?,
        activeMissionLine: String?,
        limitsSummary: String,
        deviceStatus: String,
        refreshEnabled: Boolean,
        repairEnabled: Boolean
    ) {
        val badgeText = NodeLiveStatus.badgeText(state, blockedReason)
        val badgeSignature = "$state|$badgeText"
        if (lastBadgeSignature != badgeSignature) {
            lastBadgeSignature = badgeSignature
            stateBadge.setTextIfChanged(badgeText)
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
    }

    /** Takes one of these words away when they are what stands there. */
    fun dropMessage(vararg words: String) {
        if (feedback.text?.toString() in words) feedback.setTextIfChanged("")
    }

    fun setRepairEnabled(enabled: Boolean) {
        if (repairBtn.isEnabled != enabled) repairBtn.isEnabled = enabled
    }

    fun setActionEnabled(enabled: Boolean) {
        if (lastActionEnabled != enabled) {
            actionButton.isEnabled = enabled
            lastActionEnabled = enabled
        }
    }
}
