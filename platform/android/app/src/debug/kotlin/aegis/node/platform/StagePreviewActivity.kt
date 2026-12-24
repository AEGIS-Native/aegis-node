package aegis.node.platform

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout
import android.widget.TextView

/** adb shell am start -n aegis.node.platform.trial/aegis.node.platform.StagePreviewActivity --es state WORK
 * TOUR goes through every state by itself, six seconds each. */
class StagePreviewActivity : Activity() {
    private val hands = Handler(Looper.getMainLooper())
    private lateinit var stage: AegisShieldStageView
    private lateinit var name: TextView
    private val tour = listOf(StageMode.REST, StageMode.SEARCH, StageMode.WORK, StageMode.DONE, StageMode.LISTEN, StageMode.STOPPED)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (android.os.Build.VERSION.SDK_INT >= 30) window.setDecorFitsSystemWindows(false)
        stage = AegisShieldStageView(this)
        name = TextView(this).apply {
            textSize = 25f
            gravity = Gravity.CENTER
            setTextColor(color(Palette.BAR_TEXT))
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            background = NightGround(resources.displayMetrics.density)
            setPadding(dpInt(20), dpInt(110), dpInt(20), 0)
            addView(stage, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
            addView(name)
        })
        begin(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        begin(intent)
    }

    override fun onDestroy() {
        hands.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    private fun begin(intent: Intent) {
        hands.removeCallbacksAndMessages(null)
        val asked = intent.getStringExtra("state") ?: "TOUR"
        val one = StageMode.values().firstOrNull { it.name == asked }
        if (one != null) show(one) else walk(0)
    }

    private fun walk(at: Int) {
        show(tour[at % tour.size])
        hands.postDelayed({ walk(at + 1) }, 6000L)
    }

    private fun show(mode: StageMode) {
        stage.setMode(mode)
        name.text = mode.name
    }
}
