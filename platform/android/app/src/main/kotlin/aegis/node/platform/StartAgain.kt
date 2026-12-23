package aegis.node.platform

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** "Start again after a restart" (CLO POST-9F79E0B5): the owner's own choice, off until they make it.
 * It concerns only a node that was working. One the owner stopped, or that stopped with an error, stays off. */
internal object StartAgain {
    enum class Answer { NOT_CHOSEN, WAS_NOT_WORKING, WORKS_ALREADY, START }
    fun decide(chosen: Boolean, wasWorking: Boolean, active: Boolean): Answer = when {
        !chosen -> Answer.NOT_CHOSEN
        !wasWorking -> Answer.WAS_NOT_WORKING
        active -> Answer.WORKS_ALREADY
        else -> Answer.START
    }
    fun after(c: Context, cause: StartCause) {
        val policy = AndroidBackground.current(c)
        if (decide(SettingsStore(c).startAfterRestart(), policy != null, AndroidBackground.serviceActive) != Answer.START || policy == null) return
        // The same limits as before; Android may refuse a start nobody touched, then one tap is needed.
        if (!AndroidBackground.enable(c, policy.minimumBattery, policy.requireCharging, policy.allowPowerSaver,
                policy.minimumFreeMemory, AndroidBackground.currentCpuMinutes(c), cause)) {
            oneTap(c, appUpdated = cause == StartCause.AFTER_UPDATE)
        }
    }
    /** The notice names the event that happened: an update is not a restart. */
    fun oneTapTextKey(appUpdated: Boolean): Int =
        if (appUpdated) R.string.start_again_one_tap_updated else R.string.start_again_one_tap_restarted
    private fun oneTap(c: Context, appUpdated: Boolean) {
        runCatching {
            val m = c.getSystemService(NotificationManager::class.java)
            m.createNotificationChannel(NotificationChannel(CHANNEL, c.getString(R.string.start_again_title), NotificationManager.IMPORTANCE_DEFAULT))
            m.notify(NOTICE, Notification.Builder(c, CHANNEL).setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentTitle(c.getString(R.string.app_words_name)).setContentText(c.getString(oneTapTextKey(appUpdated))).setAutoCancel(true)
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
            Intent.ACTION_MY_PACKAGE_REPLACED -> StartAgain.after(context, StartCause.AFTER_UPDATE)
        }
    }
}
