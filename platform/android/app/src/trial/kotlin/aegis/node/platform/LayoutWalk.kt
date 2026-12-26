package aegis.node.platform

import android.app.Activity
import android.graphics.Rect
import android.os.Bundle
import android.util.Log
import android.view.View
import android.view.ViewGroup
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
        require(state in listOf("start", "running", "stopped", "renew"))
        val running = state == "running"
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
        val now = System.currentTimeMillis()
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
        screen.renderCard(true, start || renew, 50, false)
        val title = "Find larger codes that keep signals apart and check the submitted examples for any supported length and minimum distance"
        check(title.length == 120)
        screen.renderMission(if (running) getString(R.string.link_mission, "MSN-000073", title) else null, "/missions/sample")
        screen.renderStage(if (running) StageMode.WORK else StageMode.STOPPED)
        screen.renderFacts(123, getString(R.string.fact_hours, 123, 59), "100%", if (start) null else "/missions/sample")
        screen.renderHappened()
        if (running || renew) screen.renderAction(HomeAction.STOP, getString(R.string.action_stop), true)
        else screen.renderAction(HomeAction.START, getString(R.string.action_start), true)
        if (intent.getBooleanExtra("clip", false)) screen.root.translationY = dpInt(700).toFloat()
        column.postDelayed({
            val bounds = Rect()
            val bars = column.rootWindowInsets.getInsets(WindowInsets.Type.systemBars())
            val safe = Rect(bars.left, bars.top, column.width - bars.right, column.height - bars.bottom)
            var controls = 0
            val errors = mutableListOf<String>()
            val required = mutableSetOf(getString(R.string.action_settings), getString(R.string.title_connection),
                getString(R.string.card_read_all), getString(R.string.title_details))
            if (!running) required.add(getString(R.string.action_start))
            if (running || renew) required.add(getString(R.string.action_stop))
            if (running) required.add(getString(R.string.link_mission, "MSN-000073", title))
            if (!start) required.add(getString(R.string.link_last_job))
            val cpu = getString(R.string.fact_hours, 123, 59)
            var oneLineCpu = false
            fun inspect(v: View) {
                if (v.visibility != View.VISIBLE) return
                if (v is Button || v.isClickable) {
                    controls++
                    if (v.isClickable && v.isEnabled && v.isShown) {
                        if (v === screen.detailsFold.header) required.remove(getString(R.string.title_details))
                        if (v is TextView) required.remove(v.text.toString())
                    }
                    if (!v.getGlobalVisibleRect(bounds) || !safe.contains(bounds) ||
                        bounds.width() < v.width || bounds.height() < v.height || v.width <= 0 || v.height <= 0)
                        errors.add("control$controls")
                }
                if (v is TextView && v.text.isNotEmpty()) {
                    val l = v.layout
                    if (v.text.toString() == cpu) oneLineCpu = l?.lineCount == 1
                    if (l == null || l.lineCount == 0 || l.getLineEnd(l.lineCount - 1) < v.text.length ||
                        (0 until l.lineCount).any { l.getEllipsisCount(it) > 0 || l.getLineMax(it) > l.width + 1 })
                        errors.add("text$controls")
                }
                if (v is ViewGroup) for (i in 0 until v.childCount) inspect(v.getChildAt(i))
            }
            inspect(column)
            if (required.isNotEmpty()) errors.add("missing=$required")
            if (!oneLineCpu) errors.add("cpu")
            if (screen.scrollView.scrollY != 0 || screen.scrollView.canScrollVertically(1)) errors.add("page")
            val cfg = resources.configuration
            val status = if (errors.isEmpty()) "PASS" else "FAIL"
            Log.i("NodeFit", "$status $state ${cfg.locales[0]?.language} ${cfg.fontScale} ${column.width}x${column.height} buttons=$controls revision=${BuildConfig.LAYOUT_SOURCE} safe=$safe $errors")
        }, 800)
    }
}
