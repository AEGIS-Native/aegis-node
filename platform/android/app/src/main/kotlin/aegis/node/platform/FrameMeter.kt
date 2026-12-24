package aegis.node.platform

import android.app.Activity
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.view.FrameMetrics
import android.view.Window

/** What the picture costs on this very phone, measured by the phone while the screen is open; it stands under Details. */
internal class FrameMeter(private val activity: Activity) : Window.OnFrameMetricsAvailableListener {
    private var frames = 0
    private var workNs = 0L
    private var sinceMs = 0L
    private var cpuMs = 0L
    private var line = ""

    fun begin() {
        reset()
        activity.window.addOnFrameMetricsAvailableListener(this, Handler(Looper.getMainLooper()))
    }

    fun end() {
        runCatching { activity.window.removeOnFrameMetricsAvailableListener(this) }
    }

    override fun onFrameMetricsAvailable(window: Window, metrics: FrameMetrics, dropped: Int) {
        frames += 1 + dropped
        // The work on a frame, without the time it only waited for its turn.
        workNs += PARTS.sumOf { metrics.getMetric(it).coerceAtLeast(0L) } * (1 + dropped)
    }

    /** A new line every ten seconds. */
    fun words(): String {
        val wall = SystemClock.elapsedRealtime() - sinceMs
        if (wall >= 10_000L) {
            line = frameWords(frames, workNs, wall, Process.getElapsedCpuTime() - cpuMs)
            reset()
        }
        return line
    }

    private fun reset() {
        frames = 0
        workNs = 0L
        sinceMs = SystemClock.elapsedRealtime()
        cpuMs = Process.getElapsedCpuTime()
    }

    private companion object {
        val PARTS = intArrayOf(
            FrameMetrics.INPUT_HANDLING_DURATION, FrameMetrics.ANIMATION_DURATION, FrameMetrics.LAYOUT_MEASURE_DURATION,
            FrameMetrics.DRAW_DURATION, FrameMetrics.SYNC_DURATION, FrameMetrics.COMMAND_ISSUE_DURATION
        )
    }
}

internal fun frameWords(frames: Int, workNs: Long, wallMs: Long, cpuMs: Long): String {
    if (wallMs <= 0L) return ""
    val each = if (frames == 0) 0.0 else workNs / 1e6 / frames
    return String.format(
        java.util.Locale.US, "Drawing: %.1f ms a frame, %.0f frames a second \u00B7 this app: %.1f %% of one core",
        each, frames * 1000.0 / wallMs, cpuMs * 100.0 / wallMs
    )
}
