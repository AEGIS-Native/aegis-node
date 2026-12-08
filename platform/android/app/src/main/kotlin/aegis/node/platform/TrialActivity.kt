package aegis.node.platform

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.CheckBox
import android.text.InputType
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Explicitly inactive first app host. No Connect calls, credential creation,
 * task claim or Worker activation. Explicit opt-in local background observation only. */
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
            status.text = trialStatus(loaded, sample) + "\n" + AndroidBackground.status(this)
        }
        body.addView(Button(this).apply {
            text = "Refresh local status"
            setOnClickListener { refresh() }
        })
        body.addView(TextView(this).apply { text = "Background resource observation (trial only; no missions)" })
        val battery = EditText(this).apply { hint = "Minimum battery % (0–100)"; inputType = InputType.TYPE_CLASS_NUMBER }
        val memory = EditText(this).apply { hint = "Minimum free memory MiB"; inputType = InputType.TYPE_CLASS_NUMBER }
        val charging = CheckBox(this).apply { text = "Require charging" }
        val saver = CheckBox(this).apply { text = "Allow observation in power saver" }
        body.addView(battery); body.addView(memory); body.addView(charging); body.addView(saver)
        val feedback = TextView(this)
        body.addView(Button(this).apply {
            text = "Enable background observation"
            setOnClickListener {
                val b = battery.text.toString().toIntOrNull()
                val m = memory.text.toString().toLongOrNull()
                val bytes = m?.takeIf { it in 1..Long.MAX_VALUE/1048576 }?.times(1048576)
                val ok = b != null && bytes != null && AndroidBackground.enable(this@TrialActivity,b,charging.isChecked,saver.isChecked,bytes)
                feedback.text = if (ok) "Observation scheduled; actual wake times depend on Android." else "Invalid limits or scheduling failed."
                refresh()
            }
        })
        body.addView(Button(this).apply {
            text = "Pause background observation"
            setOnClickListener {
                feedback.text = if (AndroidBackground.pause(this@TrialActivity)) "Paused" else "Pause persistence failed; check settings."
                refresh()
            }
        })
        body.addView(feedback)
        setContentView(ScrollView(this).apply { addView(body) })
        refresh()
    }
}
