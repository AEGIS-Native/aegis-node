package aegis.node.platform

import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.widget.LinearLayout

/** The real screens with a state that is only told to them, for pictures. Nothing is started and nothing is saved.
 * adb shell am start -n aegis.node.platform.trial/aegis.node.platform.ScreenPreviewActivity --es state RUNNING
 * state: SETTINGS or a NodeUiState; --es reason heat for BLOCKED; --ez again true after a runner that ended; --ez first true before the first check. */
class ScreenPreviewActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val asked = intent.getStringExtra("state") ?: "OFF"
        val reason = intent.getStringExtra("reason")
        val bar = TopBar(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = NightGround(resources.displayMetrics.density)
            addView(bar)
            addView(hairline(this@ScreenPreviewActivity))
        }
        var bottomBar: (Int) -> Unit = {}
        val fill = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
        if (asked == "SETTINGS") {
            bar.show(Lamp.ON)
            val view = StepSettingsView(this, 4096L, SettingsDraft.recommended(4096L)) {}
            bottomBar = { view.setBottomBar(it) }
            root.addView(view.root, fill)
        } else {
            val state = NodeUiState.valueOf(asked)
            val active = state != NodeUiState.OFF && state != NodeUiState.PAUSED && !intent.getBooleanExtra("again", false)
            val now = System.currentTimeMillis()
            AndroidBackground.terminal.clear()
            listOf("started" to "x", "check" to "x", "working" to "x", "done" to "x").forEachIndexed { i, (tag, words) ->
                AndroidBackground.terminal.append(now - (4 - i) * 60_000L, tag, NodeTerminalLevel.INFO, words)
            }
            if (state == NodeUiState.BLOCKED) AndroidBackground.terminal.append(now, "blocked", NodeTerminalLevel.WARN, reason ?: "x")
            val view = StepRunningView(this, {}, {}, {}, {}, {}, {}, {}, {})
            val copy = HomeScreen.decide(HomeScreenInput(true, state, active, reason, 12, 12, false, "Shield network test", "iss_1", "Shield network test", 30, false, ConnectCodeParser.HUB_ORIGIN, !intent.getBooleanExtra("first", false), wordsRead = !intent.getBooleanExtra("words", false)))
            bar.show(HomeScreen.lampOf(true, state, reason, active))
            view.renderHeader(getString(homeStringRes(copy.headlineKey)), copy.sentenceKey?.let { getString(homeStringRes(it)).replace("%1\$d", "42") } ?: copy.sentenceText.orEmpty(),
                getString(homeStringRes(copy.whenKey), copy.whenBatteryPercent))
            view.renderStage(HomeScreen.stageOf(true, state, reason))
            view.renderFacts(12, getString(R.string.fact_minutes, 4), "96%", copy.lastJobUrl)
            view.renderNewWords(copy.asksStart)
            view.renderHappened()
            view.renderAction(copy.action, getString(homeStringRes(copy.actionKey)), true)
            bottomBar = { view.setBottomBar(it) }
            root.addView(view.root, fill)
        }
        finishWords(root)
        setContentView(root)
        if (Build.VERSION.SDK_INT >= 30) root.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(android.view.WindowInsets.Type.systemBars())
            v.setPadding(0, bars.top, 0, 0)
            bottomBar(bars.bottom)
            insets
        }
        if (Build.VERSION.SDK_INT >= 30) window.setDecorFitsSystemWindows(false)
        @Suppress("DEPRECATION")
        run { window.statusBarColor = android.graphics.Color.TRANSPARENT; window.navigationBarColor = android.graphics.Color.TRANSPARENT }
    }
}
