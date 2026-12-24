package aegis.node.platform

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock

/**
 * A phone with its screen off lets the processor sleep, and every wait of a program sleeps with it (Founder 3573). So a wait ends by the
 * phone's own alarm, which also rings in deep sleep; then the processor is held awake for one turn, and let go. It is never held all night.
 */
internal object NodeWake {
    /** Longest that one wake holds the processor: a turn, or the minute that is watched after heat. Work holds it by itself. */
    const val HOLD_MS = 90_000L
    /** While the limits say no, so often somebody looks whether they say yes again. */
    const val BLOCKED_MS = 600_000L
    const val LATE_MS = 120_000L
    const val VERY_LATE_MS = 900_000L

    private var lock: PowerManager.WakeLock? = null
    private var alarmAt = 0L

    /** One alarm at a time. `endMs`: when the wait ends, by the clock that runs on in sleep. */
    @Synchronized fun ringAt(c: Context, endMs: Long) {
        if (alarmAt == endMs) return
        val m = c.getSystemService(AlarmManager::class.java)
        runCatching {
            // To the minute where Android allows it without asking; else Android chooses the moment, and in deep sleep not more than one in nine minutes.
            if (Build.VERSION.SDK_INT < 31 || m.canScheduleExactAlarms()) m.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, endMs, ring(c))
            else m.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, endMs, ring(c))
            alarmAt = endMs
        }
    }
    /** For a phone that waits for its limits: an alarm is set only when none is. */
    @Synchronized fun ringWhileBlocked(c: Context) { val now = SystemClock.elapsedRealtime(); if (alarmAt <= now) ringAt(c, now + BLOCKED_MS) }
    @Synchronized fun rang(c: Context) { alarmAt = 0; hold(c) }
    @Synchronized fun hold(c: Context) {
        val l = lock ?: c.applicationContext.getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "aegis.node:turn")
            .apply { setReferenceCounted(false) }.also { lock = it }
        l.acquire(HOLD_MS)
    }
    @Synchronized fun letGo() { runCatching { lock?.let { if (it.isHeld) it.release() } } }
    /** The Node stops: no alarm is left behind. */
    @Synchronized fun quiet(c: Context) { runCatching { c.getSystemService(AlarmManager::class.java).cancel(ring(c)) }; alarmAt = 0; letGo() }
    private fun ring(c: Context) = PendingIntent.getBroadcast(c.applicationContext, 0x41454B, Intent(c.applicationContext, NodeWakeReceiver::class.java),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    /** The line in the engine's box after a wait that the phone slept through; null when it came about on time. */
    fun sleptWords(endMs: Long, nowMs: Long): String? = (nowMs - endMs).takeIf { it >= LATE_MS }?.let { "the phone slept, ${it / 60_000L} min longer than asked" }
}

class NodeWakeReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent?) {
        NodeWake.rang(c)
        // The app was ended in between, and only its alarm is left: the same start as after a restart, with the limits as they were.
        if (!AndroidBackground.serviceActive) { StartAgain.after(c, StartCause.BY_ALARM); if (!AndroidBackground.serviceActive) NodeWake.letGo() }
    }
}
