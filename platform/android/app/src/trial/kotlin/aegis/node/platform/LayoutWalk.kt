package aegis.node.platform

import android.app.Activity
import android.graphics.Rect
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewTreeObserver
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/** Android 14 disposable trial. No enrollment, storage, network, work or functional controls. */
class LayoutWalk : Activity() {
    override fun attachBaseContext(base: android.content.Context) = super.attachBaseContext(base.phoneWords())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val state = requireNotNull(intent.getStringExtra("state"))
        val sample = state in listOf("sample", "older", "arrival", "return", "guide", "fits")
        require(sample || state in listOf("start", "running", "stopped", "renew"))
        val running = state == "running" || sample
        val renew = state == "renew"
        val start = state == "start"
        window.setDecorFitsSystemWindows(false)
        val bar = TopBar(this).apply { show(Lamp.ON) }
        val screen = StepRunningView(this, {}, {}, {}, {}, {}, {}, {}, {})
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = NightGround(resources.displayMetrics.density)
            addView(bar)
            addView(hairline(context))
            addView(screen.root, LinearLayout.LayoutParams(-1, 0, 1f))
        }
        val pad = bar.paddingTop
        column.setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars())
            bar.minimumHeight = dpInt(68) + bars.top
            bar.setPadding(bar.paddingLeft, pad + bars.top, bar.paddingRight, bar.paddingBottom)
            screen.setBottomBar(bars.bottom)
            insets
        }
        finishWords(column)
        setContentView(column)
        // A locale change can recreate the Activity without replacing this
        // trial-only process. Start each fixture from the same empty ring.
        AndroidBackground.terminal.clear()
        val now = if (sample) 1_767_301_500_000L else System.currentTimeMillis()
        if (running && state != "fits") for (i in 11 downTo 2) {
            AndroidBackground.terminal.append(now - i * 60000L, if (i % 2 == 0) "check" else "checked", NodeTerminalLevel.INFO, "ok")
        }
        AndroidBackground.terminal.append(now - 60000, "checked", NodeTerminalLevel.DONE, "ok")
        AndroidBackground.terminal.append(now, "check", NodeTerminalLevel.INFO, "ok")
        val headline = when {
            running -> R.string.job_codes
            renew -> R.string.headline_new_words
            start -> R.string.headline_ready
            else -> R.string.headline_stopped
        }
        val sentence = when {
            running -> getString(R.string.job_use)
            start || renew -> ""
            else -> getString(R.string.sentence_stopped)
        }
        val schedule = getString(R.string.when_any_charger, 50) +
            if (running) "\n" + getString(R.string.jobs_next, 30) else ""
        screen.renderHeader(getString(headline), sentence, schedule,
            daily = getString(R.string.job_counts, 1249640, 6183, 21))
        screen.renderNewWords(renew)
        screen.renderCard(true, start || renew, 50, false, running)
        val title = if (sample) "Find larger codes that keep signals apart"
            else "Find larger codes that keep signals apart and check the submitted examples for any supported length and minimum distance"
        if (!sample) check(title.length == 120)
        screen.renderMission(if (running) getString(R.string.link_mission, "MSN-000073", title) else null, "/missions/sample")
        screen.renderStage(if (running) StageMode.WORK else StageMode.STOPPED)
        screen.renderFacts(123, getString(R.string.fact_hours, 123, 59), "100%", if (start || sample) null else "/missions/sample")
        screen.renderHappened()
        if (running || renew) screen.renderAction(HomeAction.STOP, getString(R.string.action_stop), true)
        else screen.renderAction(HomeAction.START, getString(R.string.action_start), true)
        if (intent.getBooleanExtra("clip", false)) screen.root.translationY = dpInt(700).toFloat()
        val errors = mutableListOf<String>()
        val box = screen.eventBox
        val rows = box.getChildAt(0) as? LinearLayout
        var anchor: View? = null
        var offset = 0
        fun drag(forward: Boolean) {
            // One finger, no fling. Use the actual view path through the outer page.
            val origin = IntArray(2)
            box.getLocationInWindow(origin)
            val down = SystemClock.uptimeMillis()
            fun touch(action: Int, fraction: Float) {
                val e = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action,
                    origin[0] + box.width / 2f, origin[1] + box.height * fraction, 0)
                window.decorView.dispatchTouchEvent(e)
                e.recycle()
            }
            touch(MotionEvent.ACTION_DOWN, if (forward) .9f else .1f)
            touch(MotionEvent.ACTION_MOVE, if (forward) .6f else .4f)
            touch(MotionEvent.ACTION_MOVE, if (forward) .1f else .9f)
            touch(MotionEvent.ACTION_CANCEL, if (forward) .1f else .9f)
        }
        // Order the gesture, the resulting layout and the assertion by frames.
        // Two independent timers can both expire during the first draw.
        fun afterDraw(block: () -> Unit) {
            column.post {
                column.postOnAnimation {
                    column.postOnAnimation {
                        if (!isFinishing && !isDestroyed && column.isAttachedToWindow) block()
                    }
                }
            }
        }
        fun prepareSample() {
            val log = requireNotNull(rows)
            if (state in listOf("older", "arrival", "return")) {
                drag(true)
                offset = box.scrollY
                if (offset <= 0) errors.add("drag")
                anchor = log.getChildAt(3)
                if (state != "older") {
                    AndroidBackground.terminal.append(now + 60000, "working", NodeTerminalLevel.INFO, "ok")
                    screen.renderHappened()
                    if (state == "return") box.scrollTo(0, 0)
                }
            }
        }
        fun geometry(): String {
            val page = screen.scrollView
            val body = screen.body
            return "outerY=${page.scrollY} down=${page.canScrollVertically(1)} " +
                "body=${body.width}x${body.height} viewport=${page.width}x${page.height} " +
                "inline=${box.parent === body} compact=${screen.reclaimedPx} foot=${(screen.detailsFold.header.parent as View).bottom}"
        }
        fun inspectPage() {
            val frame = geometry()
            val buttons = StringBuilder()
            val bounds = Rect()
            val bars = column.rootWindowInsets.getInsets(WindowInsets.Type.systemBars())
            val safe = Rect(bars.left, bars.top, column.width - bars.right, column.height - bars.bottom)
            var controls = 0
            val required = mutableSetOf(getString(R.string.action_settings), getString(R.string.title_connection),
                getString(R.string.title_details))
            if (!running) required.add(getString(R.string.card_read_all))
            if (!running) required.add(getString(R.string.action_start))
            if (running || renew) required.add(getString(R.string.action_stop))
            if (running) required.add(getString(R.string.link_mission, "MSN-000073", title))
            if (!start && !sample) required.add(getString(R.string.link_last_job))
            val cpu = getString(R.string.fact_hours, 123, 59)
            var oneLineCpu = false
            fun inspect(v: View, path: String) {
                if (v.visibility != View.VISIBLE) return
                if (v is Button || v.isClickable) {
                    controls++
                    if (v.isClickable && v.isEnabled && v.isShown) {
                        if (v === screen.detailsFold.header) required.remove(getString(R.string.title_details))
                        if (v is TextView) required.remove(v.text.toString())
                    }
                    bounds.setEmpty()
                    val visible = v.getGlobalVisibleRect(bounds)
                    buttons.append(" #$controls@$path=${bounds.toShortString()}/${v.width}x${v.height}")
                    if (!visible || !safe.contains(bounds) ||
                        bounds.width() < v.width || bounds.height() < v.height || v.width <= 0 || v.height <= 0)
                        errors.add("control$controls")
                }
                if (v is TextView && v.text.isNotEmpty()) {
                    if (running && v.text.toString() in listOf(getString(R.string.card_read_all), getString(R.string.start_guide)))
                        errors.add("inline-guide")
                    val l = v.layout
                    if (v.text.toString() == cpu) oneLineCpu = l?.lineCount == 1
                    val reason = when {
                        l == null -> "no-layout"
                        l.lineCount == 0 -> "no-lines"
                        l.getLineEnd(l.lineCount - 1) < v.text.length -> "incomplete-line=${l.lineCount - 1}"
                        else -> (0 until l.lineCount).firstOrNull {
                            l.getEllipsisCount(it) > 0 || l.getLineMax(it) > l.width + 1
                        }?.let { "line=$it ellipsis=${l.getEllipsisCount(it)} width=${l.getLineMax(it)}/${l.width}" }
                    }
                    if (reason != null) errors.add("text$controls@$path:$reason")
                }
                if (v is ViewGroup) for (i in 0 until v.childCount) inspect(v.getChildAt(i), "$path.$i")
            }
            inspect(column, "root")
            if (running) {
                val log = requireNotNull(rows)
                val more = state != "fits"
                if (!box.isShown) {
                    // A hidden box is allowed only with proof that one row
                    // would clip the controls even with the smallest shield.
                    val body = screen.body
                    val shield = body.getChildAt(0)
                    val controlsEnd = (screen.detailsFold.header.parent as View).bottom
                    val room = screen.scrollView.height - body.paddingBottom - controlsEnd + shield.height -
                        dpInt(48) - dpInt(4) - screen.reclaimedPx
                    val first = log.paddingTop + log.paddingBottom + log.getChildAt(0).measuredHeight
                    if (sample || box.parent !== screen.detailsFold.content || room >= first)
                        errors.add("hidden-log")
                } else if (box.height <= 0 || box.isVerticalScrollBarEnabled != more ||
                    box.canScrollVertically(1) != more || box.isScrollbarFadingEnabled ||
                    box.verticalScrollbarPosition != View.SCROLLBAR_POSITION_RIGHT) errors.add("scrollbar")
                if (log.childCount != when (state) { "fits" -> 2; "return" -> 13; else -> 12 }) errors.add("history=${log.childCount}")
                if (state in listOf("older", "arrival") && (offset <= 0 || box.scrollY != offset))
                    errors.add("lost-scroll")
                if (sample && more && log.getChildAt(3).bottom > box.height) errors.add("four")
                if (state == "arrival" && (box.scrollY != offset || log.getChildAt(3) !== anchor ||
                    AndroidBackground.terminal.recent(20).last().tag != "working")) errors.add("jump")
                if (state == "return" && (box.scrollY != 0 ||
                    ((log.getChildAt(0) as LinearLayout).getChildAt(2) as TextView).text != getString(R.string.happened_got)))
                    errors.add("catch-up")
                val guide = screen.detailsFold.content.getChildAt(0) as? TextView
                if (guide == null || guide.text != getString(R.string.start_guide) || !guide.hasOnClickListeners())
                    errors.add("guide")
            }
            if (required.isNotEmpty()) errors.add("missing=$required")
            if (!oneLineCpu) errors.add("cpu")
            if (screen.scrollView.scrollY != 0 || screen.scrollView.canScrollVertically(1)) errors.add("page")
            val cfg = resources.configuration
            fun report() {
                val status = if (errors.isEmpty()) "PASS" else "FAIL"
                val detail = if (errors.isEmpty()) "" else " $frame$buttons"
                afterDraw {
                    val inputs = AndroidBackground.terminal.recent(20).size
                    Log.i("NodeFit", "$status $state ${cfg.locales[0]?.language} ${cfg.fontScale} ${column.width}x${column.height} buttons=$controls revision=${BuildConfig.LAYOUT_SOURCE} safe=$safe inputs=$inputs rows=${rows?.childCount} drag=$offset y=${box.scrollY} $errors$detail")
                }
            }
            if (state == "guide") {
                screen.detailsFold.header.performClick()
                afterDraw {
                    val guide = screen.detailsFold.content.getChildAt(0)
                    box.scrollTo(0, box.getChildAt(0).height)
                    drag(true)
                    if (screen.scrollView.scrollY <= 0) errors.add("bottom-edge")
                    box.scrollTo(0, 0)
                    screen.scrollView.scrollTo(0, dpInt(100))
                    val pageY = screen.scrollView.scrollY
                    drag(false)
                    if (screen.scrollView.scrollY >= pageY) errors.add("top-edge")
                    screen.scrollView.scrollTo(0, dpInt(180))
                    if (!guide.getGlobalVisibleRect(bounds) || !safe.contains(bounds) || bounds.height() != guide.height)
                        errors.add("guide-not-visible")
                    report()
                }
            } else report()
        }
        // A layout listener posts the log move and gap change. Let posted work
        // drain between two matching pre-draws, then assert once, even on failure.
        fun awaitPlacement() {
            val observer = column.viewTreeObserver
            var previous: String? = null
            var done = false
            lateinit var listener: ViewTreeObserver.OnPreDrawListener
            fun finish() {
                done = true
                if (observer.isAlive) observer.removeOnPreDrawListener(listener)
            }
            val timeout = Runnable {
                if (!done) {
                    finish()
                    val cfg = resources.configuration
                    Log.i("NodeFit", "FAIL $state ${cfg.locales[0]?.language} ${cfg.fontScale} " +
                        "${column.width}x${column.height} buttons=0 revision=${BuildConfig.LAYOUT_SOURCE} " +
                        "safe=unknown [placement-timeout] ${geometry()}")
                }
            }
            fun ready() = column.isLaidOut && !column.rootView.isLayoutRequested &&
                !screen.scrollView.isLayoutRequested && !screen.body.isLayoutRequested
            listener = ViewTreeObserver.OnPreDrawListener {
                val current = if (ready()) geometry() else null
                val matched = current != null && current == previous
                previous = null
                column.post {
                    if (!done) {
                        val unchanged = ready() && current == geometry()
                        if (matched && unchanged) {
                            finish()
                            column.removeCallbacks(timeout)
                            inspectPage()
                        } else {
                            if (unchanged) previous = current
                            column.postInvalidateOnAnimation()
                        }
                    }
                }
                true
            }
            observer.addOnPreDrawListener(listener)
            column.postDelayed(timeout, 5000)
            column.postInvalidateOnAnimation()
        }
        column.post {
            if (sample) afterDraw {
                prepareSample()
                afterDraw { awaitPlacement() }
            } else awaitPlacement()
        }
    }
}
