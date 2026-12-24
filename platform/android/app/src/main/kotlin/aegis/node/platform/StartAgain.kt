package aegis.node.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** "Start again after a restart": on from the first Start, until the owner switches it off (Founder 3544).
 * It concerns only a node that was working. One the owner stopped stays off; one that stopped with an error too, until an update. */
internal object StartAgain {
    enum class Answer { NOT_CHOSEN, WAS_NOT_WORKING, WORKS_ALREADY, START }
    fun decide(chosen: Boolean, wasWorking: Boolean, active: Boolean): Answer = when {
        !chosen -> Answer.NOT_CHOSEN
        !wasWorking -> Answer.WAS_NOT_WORKING
        active -> Answer.WORKS_ALREADY
        else -> Answer.START
    }
    fun after(c: Context, cause: StartCause) {
        val freed = cause == StartCause.AFTER_UPDATE && SettingsStore(c).dropOldCpuAdvice()
        // Started before there were these words: one phone in the world, and its owner said yes himself (Founder 3581, 3582).
        if (cause == StartCause.AFTER_UPDATE && AndroidBackground.current(c) != null) SettingsStore(c).run { if (startTextRead() == 0) noteStartTextRead() }
        // A repair must not arrive and lie still: after an update, and only then, one that its own error ended begins again.
        val policy = AndroidBackground.current(c) ?: if (cause == StartCause.AFTER_UPDATE) AndroidBackground.endedByError(c) else null
        if (decide(SettingsStore(c).startAfterRestart(), policy != null, AndroidBackground.serviceActive) != Answer.START || policy == null) return
        // The same limits as before; Android may refuse a start nobody touched, then one tap is needed.
        if (!AndroidBackground.enable(c, policy.minimumBattery, policy.requireCharging, policy.allowPowerSaver,
                policy.minimumFreeMemory, if (freed) ContinuousAllocation.NO_OWNER_CAP else AndroidBackground.currentCpuMinutes(c), cause)) {
            oneTap(c, cause)
        }
    }
    /** The notice names the event that happened: an update is not a restart. */
    fun oneTapTextKey(cause: StartCause): Int = when (cause) {
        StartCause.AFTER_UPDATE -> R.string.start_again_one_tap_updated
        StartCause.BY_ALARM -> R.string.start_again_one_tap_ended
        else -> R.string.start_again_one_tap_restarted
    }
    private fun oneTap(c: Context, cause: StartCause) {
        runCatching {
            val m = c.getSystemService(NotificationManager::class.java)
            m.createNotificationChannel(NotificationChannel(CHANNEL, c.getString(R.string.start_again_title), NotificationManager.IMPORTANCE_DEFAULT))
            m.notify(NOTICE, Notification.Builder(c, CHANNEL).setSmallIcon(R.drawable.ic_shield)
                .setContentTitle(c.getString(R.string.app_words_name)).setContentText(c.getString(oneTapTextKey(cause))).setAutoCancel(true)
                .setContentIntent(PendingIntent.getActivity(c, NOTICE, Intent(c, TrialActivity::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)).build())
        }
    }
    private const val CHANNEL = "aegis-node-start-again"
    private const val NOTICE = 0x414549
}

class StartAgainReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_BOOT_COMPLETED -> StartAgain.after(context, StartCause.AFTER_RESTART)
            Intent.ACTION_MY_PACKAGE_REPLACED -> { UpdateHand.arrived(context); StartAgain.after(context, StartCause.AFTER_UPDATE) }
            else -> return
        }
        UpdateJob.ensure(context)
    }
}
