package aegis.node.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** For the walks on an emulator: a visit to any page of the list, and to a page of ours. What a person does goes over the card. The app is in front.
 * adb shell am broadcast -n aegis.node.platform.trial/aegis.node.platform.SeeTrialReceiver --es do begin --es ask_id a --es address https://hub.aegishome.org/missions
 * --es do stop */
class SeeTrialReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        val app = c.applicationContext
        if (i.getStringExtra("do") == "stop") See.stop(app)
        else Thread { See.visit(app, false, i.getStringExtra("ask_id") ?: "", i.getStringExtra("address") ?: "none", i.getBooleanExtra("walk", false)) }.start()
    }
}
