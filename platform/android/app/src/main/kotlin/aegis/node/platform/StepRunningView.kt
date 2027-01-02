package aegis.node.platform

import android.app.Activity
import android.app.Dialog
import android.graphics.Paint
import android.graphics.drawable.GradientDrawable
import android.graphics.text.LineBreaker
import android.graphics.Typeface
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.Window
import android.view.WindowManager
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
    val eventBox: ScrollView
    private val links: LinearLayout
    private var runningLog = false
    var reclaimedPx = 0
        private set
    private var lastHappened: List<Happened.Line>? = null
    private var arrange: (Boolean) -> Unit = {}
    private var cardStands = false
    private val sentenceText: TextView
    private val dailyText: TextView
    private val scheduleText: TextView
    private val nextCheck: TextView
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
    private val card: LinearLayout
    private val cardLines: List<TextView>
    private val readAll: TextView
    private val consent: LinearLayout
    private val terminalScroll: ScrollView
    private val hud: List<TextView>
    private var startText = ""
    private var followTerminal = true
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
            // Keep the column at its natural height, even when it fits with room left.
            isFillViewport = false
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
            setPadding(c.dpInt(12), 0, c.dpInt(12), c.dpInt(12))
        }

        stageView = AegisShieldStageView(c)
        headlineText = TextView(c).apply {
            breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
            words(21f, Palette.HEADLINE, 700)
            letterSpacing = -0.02f
            gravity = Gravity.CENTER
        }
        sentenceText = TextView(c).apply {
            words(14f, Palette.SUB)
            gravity = Gravity.CENTER
            maxWidth = c.dpInt(420)
            breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
            setPadding(0, c.dpInt(6), 0, 0)
        }
        headlineGroup = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            isFocusable = true
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        headlineText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        sentenceText.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        headlineGroup.addView(headlineText)
        headlineGroup.addView(sentenceText, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))

        cardLines = List(2) {
            TextView(c).apply {
                words(12.5f, Palette.SUB)
                setLineSpacing(0f, 1.1f)
                setPadding(0, c.dpInt(3), 0, c.dpInt(3))
            }
        }
        card = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedDrawable(Palette.CARD, 4, Palette.CARD_LINE, context = c)
            setPadding(c.dpInt(12), c.dpInt(6), c.dpInt(12), c.dpInt(6))
            visibility = View.GONE
            cardLines.forEach { addView(it) }
        }
        readAll = TextView(c).apply {
            text = c.getString(R.string.card_read_all)
            words(13f, Palette.LINK)
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            minimumHeight = c.dpInt(44)
            gravity = Gravity.CENTER
            setPadding(c.dpInt(14), 0, c.dpInt(14), 0) // the pressed box does not touch the letters
            isClickable = true
            isFocusable = true
            setOnClickListener { showStartText() }
        }
        consent = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            addView(card, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        }

        fun fact(name: Int): Pair<LinearLayout, TextView> {
            val value = TextView(c).apply {
                words(16f, Palette.TEXT, 600)
                maxLines = 1
                setAutoSizeTextTypeUniformWithConfiguration(11, 16, 1, android.util.TypedValue.COMPLEX_UNIT_SP)
                fontFeatureSettings = "tnum"
                gravity = Gravity.CENTER
            }
            val cell = LinearLayout(c).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(c.dpInt(2), c.dpInt(4), c.dpInt(2), c.dpInt(4))
                addView(value)
                addView(TextView(c).apply {
                    text = c.getString(name)
                    words(12f, Palette.NOTE)
                    breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
                    gravity = Gravity.CENTER
                })
            }
            return cell to value
        }
        val facts = LinearLayout(c).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            // A MATCH_PARENT child can consume the viewport on the second measure.
            dividerDrawable = GradientDrawable().apply {
                setColor(color(Palette.HAIRLINE))
                setSize(c.dpInt(1).coerceAtLeast(1), 1)
            }
            showDividers = LinearLayout.SHOW_DIVIDER_MIDDLE
        }
        val (missionsCell, missions) = fact(R.string.fact_missions)
        val (cpuCell, cpu) = fact(R.string.fact_cpu)
        val (batteryCell, battery) = fact(R.string.fact_battery)
        missionsFact = missions
        cpuFact = cpu
        batteryFact = battery
        listOf(missionsCell, cpuCell, batteryCell).forEachIndexed { i, cell ->
            facts.addView(cell, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, if (i == 1) 1.45f else 1f))
        }

        happened = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
        }
        eventBox = object : ScrollView(c) {
            override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
                super.onLayout(changed, l, t, r, b)
                isVerticalScrollBarEnabled = happened.height > height
            }
        }.apply {
            // ScrollView passes unconsumed distance to the outer StageScroll.
            background = roundedDrawable(Palette.TERMINAL, 4, Palette.HAIRLINE, context = c)
            clipToOutline = true
            isNestedScrollingEnabled = true
            overScrollMode = View.OVER_SCROLL_NEVER
            isVerticalScrollBarEnabled = true
            isScrollbarFadingEnabled = false
            verticalScrollbarPosition = View.SCROLLBAR_POSITION_RIGHT
            verticalScrollbarThumbDrawable = roundedDrawable(Palette.TERMINAL_DIM, 2, context = c)
                .apply { setSize(c.dpInt(4), c.dpInt(12)) }
            setOnScrollChangeListener { _, _, y, _, old ->
                if (runningLog && y == 0 && old > 0) {
                    // Finish the return in the scroll callback. Only a layout-
                    // driven clamp must defer changing children until layout ends.
                    if (isInLayout) post { if (runningLog) renderHappened() }
                    else renderHappened()
                }
            }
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
        dailyText = TextView(c).apply {
            words(13f, Palette.NOTE)
            breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
            gravity = Gravity.CENTER
            visibility = View.GONE
        }
        missionLink = TextView(c).apply {
            words(14f, Palette.LINK)
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            minimumHeight = c.dpInt(48)
            gravity = Gravity.CENTER
            breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
            isClickable = true
            isFocusable = true
            visibility = View.GONE
            setOnClickListener { missionUrl?.let(onOpenLastJob) }
        }
        nextCheck = TextView(c).apply {
            words(13f, Palette.NOTE)
            gravity = Gravity.CENTER
            breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
        }
        scheduleText = TextView(c).apply {
            words(13.5f, Palette.NOTE)
            setPadding(0, c.dpInt(4), 0, c.dpInt(4))
        }

        terminalText = TextView(c).apply {
            typeface = Typeface.MONOSPACE
            textSize = 11.5f
            setTextColor(color(Palette.TERMINAL_TEXT))
            setPadding(c.dpInt(12), c.dpInt(12), c.dpInt(12), c.dpInt(12))
            setLineSpacing(0f, 1.35f)
            contentDescription = c.getString(R.string.terminal_content_desc)
        }
        terminalScroll = ScrollView(c).apply {
            background = roundedDrawable(Palette.TERMINAL, 4, Palette.HAIRLINE, context = c)
            addView(terminalText)
            clipToOutline = true // the scrolled lines stay inside the box, whatever the page around it clips
            // A finger on the terminal moves the terminal while it has somewhere to go, not the page under it.
            setOnTouchListener { view, _ ->
                view.parent.requestDisallowInterceptTouchEvent(canScrollVertically(1) || canScrollVertically(-1))
                view.post { followTerminal = !view.canScrollVertically(1) }
                false
            }
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, c.dpInt(240))
                .apply { topMargin = c.dpInt(12); bottomMargin = c.dpInt(12) }
        }
        val values = ArrayList<TextView>()
        fun cell(name: Int): LinearLayout = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedDrawable(Palette.TERMINAL, 4, Palette.HAIRLINE, context = c)
            setPadding(c.dpInt(10), c.dpInt(8), c.dpInt(10), c.dpInt(8))
            addView(TextView(c).apply { text = c.getString(name); words(11f, Palette.NOTE) })
            addView(TextView(c).apply {
                typeface = Typeface.MONOSPACE
                textSize = 15f
                setTextColor(color(Palette.TEXT))
                values.add(this)
            })
        }
        val hudRows = listOf(listOf(R.string.fact_missions, R.string.fact_cpu), listOf(R.string.hud_cases, R.string.hud_heat)).map { names ->
            LinearLayout(c).apply {
                orientation = LinearLayout.HORIZONTAL
                names.forEachIndexed { i, name ->
                    addView(cell(name), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f).apply { if (i > 0) marginStart = c.dpInt(6) })
                }
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { bottomMargin = c.dpInt(6) }
            }
        }
        hud = values

        actionButton = Button(c).apply {
            setPadding(c.dpInt(12), c.dpInt(8), c.dpInt(12), c.dpInt(8))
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
                topMargin = c.dpInt(5)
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
            words(13f, Palette.TEXT, 600)
            setPadding(c.dpInt(3), 0, c.dpInt(3), 0)
            setOnClickListener { onOpenSettings() }
        }
        val connectionBtn = Button(c).apply {
            text = c.getString(R.string.title_connection)
            textSize = 14f
            minimumHeight = c.dpInt(44)
            setPadding(c.dpInt(8), c.dpInt(8), c.dpInt(8), c.dpInt(8))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            styleSecondaryButton(this, c)
            words(13f, Palette.TEXT, 600)
            setPadding(c.dpInt(3), 0, c.dpInt(3), 0)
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
        fun prompt(words: String) = TextView(c).apply {
            text = words
            typeface = Typeface.MONOSPACE
            textSize = 12f
            setTextColor(color(Palette.TERM_MATCH))
            setPadding(0, c.dpInt(4), 0, c.dpInt(6))
        }
        val console = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedDrawable(Palette.TERMINAL, 4, Palette.HAIRLINE, context = c)
            setPadding(c.dpInt(12), c.dpInt(8), c.dpInt(12), c.dpInt(8))
        }
        console.addView(prompt("aegis-node $ status"))
        listOf(wakeSummary, countersText, activeMissionText, limitsSummaryText, deviceStatusText).forEach {
            it.typeface = Typeface.MONOSPACE
            it.textSize = 11.5f
            it.setLineSpacing(0f, 1.35f)
        }
        // Keep the fold control beside Settings and Connection, with the original toggle and accessibility state.
        detailsFold.card.removeView(detailsFold.header)
        detailsFold.card.removeView(detailsFold.content)
        detailsFold.header.apply {
            background = roundedDrawable(Palette.CARD, 4, Palette.CARD_LINE, context = c)
            setPadding(c.dpInt(6), 0, c.dpInt(6), 0)
            (getChildAt(0) as TextView).words(13f, Palette.TEXT, 600)
        }
        secondaryRow.addView(detailsFold.header, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = c.dpInt(8) })
        detailsFold.content.addView(scheduleText)
        detailsFold.content.addView(stateBadge)
        hudRows.forEach { detailsFold.content.addView(it) }
        detailsFold.content.addView(prompt("aegis-node $ log"))
        detailsFold.content.addView(terminalScroll)
        detailsFold.content.addView(console)
        console.addView(wakeSummary)
        console.addView(countersText)
        console.addView(cpuProgressBar)
        console.addView(activeMissionText)
        console.addView(limitsSummaryText)
        console.addView(deviceStatusText)
        detailsFold.content.addView(updateBtn)
        detailsFold.content.addView(refreshBtn)
        detailsFold.content.addView(repairBtn)

        fun wide(top: Int) = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = c.dpInt(top) }
        body.addView(stageView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { gravity = Gravity.CENTER_HORIZONTAL })
        body.addView(headlineGroup, wide(4))
        body.addView(dailyText, wide(0))
        body.addView(missionLink, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { gravity = Gravity.CENTER_HORIZONTAL })
        body.addView(nextCheck, wide(0))
        val divider = hairline(c)
        body.addView(divider, wide(4).apply { height = c.dpInt(1) })
        body.addView(facts, wide(0))
        body.addView(hairline(c))
        body.addView(consent, wide(0))
        links = LinearLayout(c).apply {
            gravity = Gravity.CENTER
            addView(readAll)
            lastJobLink.gravity = Gravity.CENTER
            lastJobLink.breakStrategy = LineBreaker.BREAK_STRATEGY_BALANCED
            addView(lastJobLink)
        }
        consent.addView(links, wide(0))
        // On short screens the activity log stays available in Details.
        fun compact(tight: Boolean) {
            if (tight == (reclaimedPx > 0)) return
            fun gap(dp: Int) = if (tight) 0 else c.dpInt(dp)
            for (v in listOf(headlineGroup, divider)) {
                (v.layoutParams as LinearLayout.LayoutParams).topMargin = gap(4)
            }
            sentenceText.setPadding(0, gap(6), 0, 0)
            for (i in 0 until facts.childCount) {
                val cell = facts.getChildAt(i)
                cell.setPadding(cell.paddingLeft, gap(4), cell.paddingRight, gap(4))
            }
            body.setPadding(body.paddingLeft, 0, body.paddingRight, page.barPx + gap(12))
            reclaimedPx = if (tight) 4 * c.dpInt(4) + c.dpInt(6) + c.dpInt(12) else 0
        }
        var foldLog = true
        arrange = { showsCard ->
            if (runningLog) {
                if (eventBox.parent == null) {
                    (happened.parent as LinearLayout).removeView(happened)
                    eventBox.addView(happened, FrameLayout.LayoutParams(-1, -2))
                    body.addView(eventBox, body.indexOfChild(consent), wide(4))
                    page.events = eventBox
                    links.removeView(readAll)
                    readAll.setText(R.string.start_guide)
                    detailsFold.content.addView(readAll, 0, wide(0))
                }
            } else {
                compact(false)
                if (eventBox.parent != null) {
                    page.events = null
                    eventBox.scrollTo(0, 0)
                    (eventBox.parent as LinearLayout).removeView(eventBox)
                    eventBox.removeView(happened)
                    detailsFold.content.removeView(readAll)
                    readAll.setText(R.string.card_read_all)
                    links.addView(readAll, 0, LinearLayout.LayoutParams(-2, -2))
                }
                (happened.parent as? LinearLayout)?.removeView(happened)
                if (foldLog || showsCard) detailsFold.content.addView(happened, 0, wide(4))
                else body.addView(happened, body.indexOfChild(consent), wide(4))
            }
        }
        arrange(false)
        body.addView(newWordsButton, wide(4))
        body.addView(actionButton, wide(4))
        body.addView(feedback, wide(0))
        body.addView(secondaryRow)
        body.addView(detailsFold.content, wide(0))
        scrollView.addView(body)
        page.stage = stageView
        page.button = secondaryRow
        page.floorDp = 48
        page.onRoom = ::fitFade
        // Start with the log in Details. Move it only after the actual viewport
        // has been laid out, never in response to an intermediate measure pass.
        page.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            if (runningLog && page.height > 0 && body.width > 0) {
                // With a long title and large type even ONE row can push the
                // controls off screen. Keep the existing Details fallback only
                // for that case. Use the same threshold in both directions.
                val inline = eventBox.parent === body
                if (!inline) {
                    val width = body.width - body.paddingLeft - body.paddingRight
                    happened.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
                        View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
                }
                val first = happened.paddingTop + happened.paddingBottom + happened.getChildAt(0).measuredHeight
                val free = page.height - body.paddingBottom - secondaryRow.bottom + stageView.height - c.dpInt(page.floorDp)
                val placement = Happened.placement(free, if (inline) eventBox.height + c.dpInt(4) else 0,
                    reclaimedPx, first + c.dpInt(4))
                val wantInline = placement == Happened.Placement.INLINE
                val tight = placement == Happened.Placement.COMPACT_DETAILS
                if (inline != wantInline || tight != (reclaimedPx > 0)) page.post {
                    if (runningLog && inline == (eventBox.parent === body)) {
                        compact(tight)
                        (eventBox.parent as LinearLayout).removeView(eventBox)
                        if (!wantInline) {
                            page.events = null
                            detailsFold.content.addView(eventBox, 1, wide(4).apply { height = first * 4 })
                        } else {
                            page.events = eventBox
                            body.addView(eventBox, body.indexOfChild(consent), wide(4))
                        }
                        page.fitAnew()
                    }
                }
            } else if (!runningLog && !cardStands && page.height > 0 && body.width > 0) {
                val width = body.width - body.paddingLeft - body.paddingRight
                val inFront = happened.parent === body
                if (!inFront) happened.measure(
                    View.MeasureSpec.makeMeasureSpec(width.coerceAtLeast(0), View.MeasureSpec.EXACTLY),
                    View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
                val extra = if (inFront) 0 else happened.measuredHeight + c.dpInt(4)
                val space = page.height - body.paddingBottom - secondaryRow.bottom + stageView.height
                val fold = space < minOf(c.dpInt(330), width) + extra
                if (foldLog != fold) {
                    foldLog = fold
                    page.post { arrange(cardStands); page.fitAnew() }
                }
            }
        }
        // The page runs on under the system's bar and fades out there; no line of words is cut.
        fade = View(c).apply {
            background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(color(Palette.NIGHT) and 0xFFFFFF, color(Palette.NIGHT)))
        }
        root = FrameLayout(c)
        root.addView(scrollView)
        root.addView(fade, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, c.dpInt(40), Gravity.BOTTOM))
    }

    /** The two sentences above Start (the Founder's words, CLO MAIL-CAD14AA3) and the way to the whole text, which stands for every connected phone. */
    fun renderCard(connected: Boolean, show: Boolean, batteryPercent: Int, chargingOnly: Boolean, running: Boolean) {
        startText = if (chargingOnly) activity.getString(R.string.sentence_ready_charging) else activity.getString(R.string.sentence_ready, batteryPercent)
        listOf(activity.getString(R.string.card_start_1), activity.getString(R.string.card_start_2)).forEachIndexed { i, words -> cardLines[i].setTextIfChanged(words) }
        val cardNow = if (connected && show) View.VISIBLE else View.GONE
        val linkNow = if (connected) View.VISIBLE else View.GONE
        if (card.visibility != cardNow || readAll.visibility != linkNow) page.fitAnew()
        card.setVisibilityIfChanged(cardNow)
        val useBox = connected && running && !show
        if (cardStands != (cardNow == View.VISIBLE) || runningLog != useBox) {
            runningLog = useBox
            cardStands = cardNow == View.VISIBLE
            arrange(cardStands)
            lastHappened = null
            renderHappened()
            page.fitAnew()
        }
        readAll.setVisibilityIfChanged(linkNow)
    }

    /** The Start text as it is, in a sheet from below. */
    private fun showStartText() {
        val c = activity
        val sheet = Dialog(c)
        sheet.requestWindowFeature(Window.FEATURE_NO_TITLE)
        val page = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(color(Palette.NIGHT))
            setPadding(c.dpInt(20), c.dpInt(16), c.dpInt(20), c.dpInt(12))
        }
        page.addView(ScrollView(c).apply {
            addView(TextView(c).apply {
                text = startText
                words(15f, Palette.TEXT)
                setLineSpacing(0f, 1f)
            })
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        page.addView(Button(c).apply {
            text = c.getString(R.string.card_close)
            styleSecondaryButton(this, c)
            setOnClickListener { sheet.dismiss() }
            markPresses(this)
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = c.dpInt(10) })
        sheet.setContentView(page)
        sheet.show()
        sheet.window?.apply {
            setGravity(Gravity.BOTTOM)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, (c.resources.displayMetrics.heightPixels * 0.85).toInt())
        }
    }

    fun renderHud(missions: String, cpu: String, cases: String, heat: String) =
        listOf(missions, cpu, cases, heat).forEachIndexed { i, words -> hud[i].setTextIfChanged(words) }

    /** The fade at the bottom never lies over the button where it stands at rest; under the system's bar it stays. */
    private fun fitFade(room: Int) {
        val full = activity.dpInt(40) + page.barPx
        val want = if (room < 0) full else room.coerceIn(page.barPx, full)
        if (fade.layoutParams.height != want) fade.post { fade.layoutParams = fade.layoutParams.apply { height = want } }
    }

    fun setBottomBar(px: Int) {
        page.barPx = px
        body.setPadding(body.paddingLeft, body.paddingTop, body.paddingRight,
            px + if (reclaimedPx > 0) 0 else activity.dpInt(12))
        fade.layoutParams = fade.layoutParams.apply { height = activity.dpInt(40) + px }
    }

    fun renderHeader(headline: String, sentence: String, schedule: String, spoken: String = sentence, daily: String = "") {
        if (headlineText.text.toString() != headline || (dailyText.visibility == View.VISIBLE) != daily.isNotBlank()) page.fitAnew()
        headlineText.setTextIfChanged(headline)
        sentenceText.setTextIfChanged(sentence)
        sentenceText.setVisibilityIfChanged(if (sentence.isEmpty()) View.GONE else View.VISIBLE)
        dailyText.setTextIfChanged(daily)
        dailyText.setVisibilityIfChanged(if (daily.isBlank()) View.GONE else View.VISIBLE)
        scheduleText.setTextIfChanged(schedule.substringBefore('\n'))
        val next = schedule.substringAfter('\n', "")
        nextCheck.setTextIfChanged(next)
        nextCheck.setVisibilityIfChanged(if (next.isBlank()) View.GONE else View.VISIBLE)
        val description = listOf(headline, spoken).filter { it.isNotEmpty() }.joinToString(". ")
        if (lastHeaderDescription != description) {
            headlineGroup.contentDescription = description
            lastHeaderDescription = description
        }
    }

    /** What the phone works for; a press opens its page on the Hub. */
    fun renderMission(words: String?, url: String?) {
        if (missionUrl != url || (words != null && words != missionLink.text.toString())) page.fitAnew()
        missionUrl = url
        if (words != null) missionLink.setTextIfChanged(words)
        hasMission = words != null && url != null
        standNewWords()
    }

    /** Start under new words, for a Node that is on already; Stop stays below it. */
    fun renderNewWords(asks: Boolean) {
        asksNewWords = asks
        standNewWords()
    }

    private var asksNewWords = false
    private var hasMission = false

    /** The last control row remains the fit target even with both Start and Stop. */
    private fun standNewWords() {
        newWordsButton.setVisibilityIfChanged(if (asksNewWords) View.VISIBLE else View.GONE)
        missionLink.setVisibilityIfChanged(if (!hasMission || asksNewWords) View.GONE else View.VISIBLE)
    }

    fun renderStage(mode: StageMode) = stageView.setMode(mode)

    fun renderFacts(missions: Long, cpu: String, battery: String, lastJobUrl: String?) {
        missionsFact.setTextIfChanged(missions.toString())
        cpuFact.setTextIfChanged(cpu)
        batteryFact.setTextIfChanged(battery)
        currentLastJobUrl = lastJobUrl
        lastJobLink.setVisibilityIfChanged(if (lastJobUrl == null) View.GONE else View.VISIBLE)
    }

    /** Newest first. Keep the existing shorter summaries outside a running session. */
    fun renderHappened() {
        val events = AndroidBackground.terminal.recent(20)
        val lines = if (runningLog) Happened.running(events, lastHappened, eventBox.scrollY)
            else Happened.latest(events, if (cardStands) 3 else 2)
        happened.minimumHeight = if (cardStands) activity.dpInt(112) else 0
        if (lines == lastHappened) return
        lastHappened = lines
        happened.removeAllViews()
        val clock = SimpleDateFormat("HH:mm", Locale.US)
        if (lines.isEmpty()) happened.addView(TextView(activity).apply {
            text = activity.getString(R.string.terminal_empty)
            words(14f, Palette.NOTE)
            setPadding(0, activity.dpInt(8), 0, activity.dpInt(8))
        })
        happened.background = if (runningLog) null else roundedDrawable(Palette.TERMINAL, 4, Palette.HAIRLINE, context = activity)
        happened.setPadding(activity.dpInt(8), activity.dpInt(3), activity.dpInt(8), activity.dpInt(3))
        lines.forEachIndexed { i, line ->
            val kind = TerminalView.kindOfKey(line.key)
            fun column(words: String, ink: Int) = TextView(activity).apply {
                text = words
                typeface = Typeface.MONOSPACE
                textSize = 12f
                setTextColor(ink)
                setLineSpacing(0f, 1.25f)
            }
            happened.addView(LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, activity.dpInt(1), 0, activity.dpInt(1))
                addView(column(clock.format(Date(line.timestampMs)), color(Palette.TERMINAL_DIM)))
                addView(column(labelOf(kind), color(kind.color)).apply { minWidth = TermKind.values().maxOf { paint.measureText(labelOf(it)).toInt() } + 1 }, // one column for every kind
                    LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { marginStart = activity.dpInt(8) })
                addView(column(activity.getString(Happened.res(line.key)), color(if (i == 0) Palette.TEXT else Palette.SUB)),
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = activity.dpInt(8) })
            })
        }
        finishWords(happened)
    }

    fun renderAction(action: HomeAction, actionText: String, enabled: Boolean) {
        actionButton.setTextIfChanged(actionText)
        if (lastAction != action) {
            lastAction = action
            styleMainButton(actionButton, activity, quiet = action == HomeAction.STOP)
            actionButton.minimumHeight = activity.dpInt(48)
        }
        if (lastActionEnabled != enabled) {
            actionButton.setPressable(enabled)
            lastActionEnabled = enabled
        }
    }

    private fun labelOf(kind: TermKind) = "[" + activity.getString(when (kind) {
        TermKind.WORK -> R.string.log_work
        TermKind.MATCH -> R.string.log_match
        TermKind.HUB -> R.string.log_hub
        TermKind.THERM -> R.string.log_heat
        TermKind.DEV -> R.string.log_dev
        TermKind.NODE -> R.string.log_node
    }) + "]"

    fun renderTerminal() {
        val events = TerminalView.lines(AndroidBackground.terminal.recent(20), AndroidBackground.workLog.recent(100))
        // The newest line comes into view, unless the person has scrolled up to read an older one.
        if (followTerminal && terminalScroll.canScrollVertically(1)) terminalScroll.scrollTo(0, terminalText.height)
        val signature = events.joinToString("\n") { "${it.timestampMs}|${it.tag}|${it.message}" }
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
            val kind = TerminalView.kindOf(event)
            val from = builder.length
            appendColor(builder, format.format(Date(event.timestampMs)) + " ", color(Palette.TERMINAL_DIM))
            appendColor(builder, labelOf(kind) + " ", color(kind.color))
            val prefix = terminalText.paint.measureText("00:00:00 " + labelOf(kind) + " ").toInt()
            appendColor(builder, terminalWords(event), if (event.level == NodeTerminalLevel.WARN) event.level.colorHex else color(Palette.TERMINAL_TEXT))
            builder.setSpan(android.text.style.LeadingMarginSpan.Standard(0, prefix), from, builder.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        terminalText.setTextColor(color(Palette.TERMINAL_TEXT))
        terminalText.text = builder
        if (followTerminal) terminalScroll.post { terminalScroll.scrollTo(0, terminalText.height) }
    }

    /** A line in the person's language: the work writes its own, the engine's are said as the home screen says them. */
    private fun terminalWords(event: NodeTerminalEvent): String {
        if (event.tag in setOf("work", "match", "hub", "compare", "dev")) return event.message
        val number = Regex("\\d+").find(event.message)?.value?.toIntOrNull()
        if (event.tag == "slept" && number != null) return activity.getString(R.string.line_slept, number)
        if (event.tag == "resting" && number != null)
            return activity.getString(if (TerminalView.kindOf(event) == TermKind.THERM) R.string.line_temp else R.string.line_next, number)
        return Happened.keyOf(event)?.let { activity.getString(Happened.res(it)) } ?: event.message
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
