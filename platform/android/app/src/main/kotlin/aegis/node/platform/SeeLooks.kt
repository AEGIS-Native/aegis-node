package aegis.node.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.time.LocalDate

/** The person's own looks at our Hub (phone-see-v1, PS-WHEN): one at a press, and one a day while the Node is on, until its owner turns that off. Nothing is sent. */
internal object SeeLooks {
    const val HUB = "https://hub.aegishome.org/missions"
    /** A press that waits for the Node's service: that one holds the visit, between two jobs. */
    @Volatile var wanted = false; private set
    @Volatile var running = false; private set
    /** The last no to a press, until the next press. */
    @Volatile var no: SeeNo? = null; private set

    private fun prefs(c: Context) = c.getSharedPreferences("see", Context.MODE_PRIVATE)
    fun byItself(c: Context) = prefs(c).getBoolean("by_itself", true)
    fun setByItself(c: Context, on: Boolean) = prefs(c).edit().putBoolean("by_itself", on).apply()
    fun wifiOnly(c: Context) = prefs(c).getBoolean("wifi_only", false)
    fun setWifiOnly(c: Context, on: Boolean) = prefs(c).edit().putBoolean("wifi_only", on).apply()
    fun day(c: Context): SeeDay = prefs(c).let { SeeDay(it.getLong("day", -1), it.getBoolean("done", false), it.getInt("tries", 0), it.getLong("last_try", 0), it.getInt("mobile", 0)) }
    private fun save(c: Context, d: SeeDay) {
        prefs(c).edit().putLong("day", d.day).putBoolean("done", d.done).putInt("tries", d.tries).putLong("last_try", d.lastTryMs).putInt("mobile", d.onMobile).commit()
    }
    fun today(): Long = LocalDate.now().toEpochDay()

    /** The button. The app is in front. */
    fun press(c: Context) {
        if (running || wanted) return
        no = null
        val app = c.applicationContext
        if (AndroidBackground.serviceActive) wanted = true
        else Thread({ look(app, held = false, byItself = false) { null } }, "see-look").start()
    }
    /** From the loop of the Node's service, whenever no job runs. */
    fun ifPressed(service: Context, endNow: () -> SeeEnd?) {
        if (!wanted) return
        wanted = false
        look(service, held = true, byItself = false, endNow)
    }
    fun ifDue(service: Context, endNow: () -> SeeEnd?) { if (byItself(service)) look(service, held = true, byItself = true, endNow) }
    /** The service ends: nobody is left to do what was asked for. */
    fun forget() { wanted = false }

    private fun look(by: Context, held: Boolean, byItself: Boolean, endNow: () -> SeeEnd?) {
        val net = net(by); val now = System.currentTimeMillis()
        day(by).no(today(), now, byItself, net, wifiOnly(by))?.let { if (!byItself) no = it; return }
        running = true
        try {
            val begun = day(by).begun(today(), now, byItself, net)
            save(by, begun)
            AndroidResources.work()
            if (See.visit(by, held, if (byItself) "day" else "press", HUB, endNow = endNow)) save(by, begun.ended(SeeFiles.lastOutcome(by)))
        } catch (e: Exception) { android.util.Log.w("AegisNode", "a look failed: ${e.javaClass.simpleName}") // it never ends the Node's own loop
        } finally { running = false }
    }
    fun net(c: Context): SeeNet {
        val m = c.getSystemService(ConnectivityManager::class.java)
        val n = runCatching { m.getNetworkCapabilities(m.activeNetwork) }.getOrNull() ?: return SeeNet.NONE
        return if (n.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) SeeNet.WIFI else if (n.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) SeeNet.MOBILE else SeeNet.OTHER
    }
}
