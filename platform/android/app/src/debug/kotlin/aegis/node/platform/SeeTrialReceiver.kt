package aegis.node.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** For the walks on an emulator: begins and stops a visit the way the app does, for there is no button for it yet. The app is in front.
 * adb shell am broadcast -n aegis.node.platform.trial/aegis.node.platform.SeeTrialReceiver --es do begin --es ask_id a --es address https://hub.aegishome.org/missions
 * --es do stop */
class SeeTrialReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (i.getStringExtra("do") == "stop") See.stop(c) else See.begin(c, i.getStringExtra("ask_id") ?: "", i.getStringExtra("address") ?: "none", i.getBooleanExtra("walk", false))
    }
}
