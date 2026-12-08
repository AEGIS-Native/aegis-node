package aegis.node.platform

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Explicitly inactive first app host. No Connect calls, credential creation,
 * task claim, scheduling, background service or persistent permission. */
class TrialActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val density = resources.displayMetrics.density
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * density).toInt()
            setPadding(pad, pad, pad, pad)
        }
        body.addView(TextView(this).apply { text = "AEGIS Node"; textSize = 24f })
        val status = TextView(this).apply { textSize = 16f }
        body.addView(status)
        fun refresh() {
            val loaded = try {
                AndroidProofBridge.libraryLoaded()
            } catch (_: LinkageError) { false }
              catch (_: SecurityException) { false }
            val sample = AndroidResources.read(this)
            status.text = trialStatus(loaded, sample)
        }
        body.addView(Button(this).apply {
            text = "Refresh local status"
            setOnClickListener { refresh() }
        })
        setContentView(ScrollView(this).apply { addView(body) })
        refresh()
    }
}
