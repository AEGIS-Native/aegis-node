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
    private var quietAt = 0L
    private var cost: FrameCost? = null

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

    /** A finger on the glass makes the phone draw the whole page anew, as often as its screen can: that is not the price of the picture.
     * These numbers stand at the end of the page, so until version 6 whoever read them had just measured the way there. */
    fun touched() { quietAt = SystemClock.elapsedRealtime() + 3_000L }

    /** New numbers after ten seconds without a finger; null until there are some. */
    fun last(): FrameCost? {
        val now = SystemClock.elapsedRealtime()
        if (now < quietAt) { reset(); return cost }
        val wall = now - sinceMs
        if (wall >= 10_000L) {
            cost = frameCost(frames, workNs, wall, Process.getElapsedCpuTime() - cpuMs)
            reset()
        }
        return cost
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

internal data class FrameCost(val msEach: Double, val aSecond: Double, val percentOfACore: Double)
internal fun frameCost(frames: Int, workNs: Long, wallMs: Long, cpuMs: Long): FrameCost? =
    if (wallMs <= 0L) null else FrameCost(if (frames == 0) 0.0 else workNs / 1e6 / frames, frames * 1000.0 / wallMs, cpuMs * 100.0 / wallMs)
