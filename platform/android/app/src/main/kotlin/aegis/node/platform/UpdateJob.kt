package aegis.node.platform

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PersistableBundle
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.HttpsURLConnection

/**
 * NR-A-WHO: a small job in a process of its own looks for a new version, also when the Node is off or has ended with an error. So a version
 * whose Node does not start is still repaired by the next one.
 */
class UpdateJob : JobService() {
    override fun attachBaseContext(base: android.content.Context) = super.attachBaseContext(base.phoneWords())

    /** One flag for each job that runs: Android may keep this service, and a job that it ended must not end the one after it. */
    private val stops = ConcurrentHashMap<Int, AtomicBoolean>()
    override fun onStartJob(p: JobParameters): Boolean {
        val stop = AtomicBoolean().also { stops[p.jobId] = it }
        Thread({
            // One look at a time: the one of every five hours gives way to a load that runs, and a press waits for the look that it took the place of.
            // Never the hand-over: it may wait for the person for minutes, and a look that takes the version back must not wait for it.
            val look = p.jobId != HAND
            if (look && !(if (p.jobId == EVERY) one.tryLock() else one.tryLock(60, TimeUnit.SECONDS))) { jobFinished(p, p.jobId != EVERY); return@Thread }
            val again = try {
                if (p.jobId == HAND) UpdateHand.over(this, pressed(p)) { stop.get() } else UpdateLook.look(this, pressed(p), p.extras.getString("mobile").orEmpty(), p.extras.getLong("mobile_at")) { stop.get() }
            } catch (e: Exception) { android.util.Log.w("AegisNode", "update: ${e.javaClass.simpleName} ${e.message}"); true } finally { if (look) one.unlock() }
            jobFinished(p, again)
        }, "aegis-update").start()
        return true
    }
    private fun pressed(p: JobParameters) = p.extras.getInt("pressed") == 1
    override fun onStopJob(p: JobParameters): Boolean { stops[p.jobId]?.set(true); return true }

    companion object {
        private const val EVERY = 0x555001
        private const val NOW = 0x555002
        private const val HAND = 0x555003
        private val one = ReentrantLock()
        private fun plan(c: Context, id: Int) = JobInfo.Builder(id, ComponentName(c, UpdateJob::class.java))
        private fun scheduler(c: Context) = c.getSystemService(JobScheduler::class.java)
        /** The look of every five hours stands, and one that is due begins. From the screen, from the Node's turn, after a restart and an update. */
        fun ensure(c: Context) { runCatching {
            if (!AndroidBackground.everStarted(c)) return // it is part of the one yes, Start
            if (scheduler(c).getPendingJob(EVERY) == null) scheduler(c).schedule(plan(c, EVERY).setPeriodic(UpdatePlan.EVERY_MS, 3_600_000L)
                .setPersisted(true).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build())
            if (UpdatePlan.due(UpdateStore.read(c), OwnBuild.of(c), System.currentTimeMillis()) && scheduler(c).getPendingJob(NOW) == null) now(c, false)
        } }
        /** `mobile`: the one build that a person wants over mobile data, after they read its size; another build is not meant by that press. */
        fun now(c: Context, pressed: Boolean, mobile: String = "") { scheduler(c).schedule(plan(c, NOW).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setBackoffCriteria(600_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL).setExtras(extras(pressed).apply { putString("mobile", mobile); putLong("mobile_at", System.currentTimeMillis()) }).build()) }
        private fun extras(pressed: Boolean) = PersistableBundle().apply { putInt("pressed", if (pressed) 1 else 0) }
        fun hand(c: Context, pressed: Boolean) { scheduler(c).schedule(plan(c, HAND).setMinimumLatency(0).setOverrideDeadline(60_000L)
            .setBackoffCriteria(180_000L, JobInfo.BACKOFF_POLICY_LINEAR).setExtras(extras(pressed)).build()) }
    }
}

/** Ask, check, load. */
internal object UpdateLook {
    private class Got(val status: Int, val bytes: ByteArray)

    /** True: a reason that passes; look again soon. */
    fun look(c: Context, pressed: Boolean, mobile: String, mobileAt: Long, ended: () -> Boolean): Boolean {
        val own = OwnBuild.of(c)
        // Noted before the Hub is asked, so that a look without an answer counts too.
        // A press on the line with the size is answered in the same breath: the button does not come back while the Hub is asked.
        var s = UpdateStore.change(c) { it.copy(askedAt = System.currentTimeMillis(), askedBy = own, word = if (mobile.isNotEmpty()) "loading" else it.word) }
        fun say(word: String): UpdateState = UpdateStore.change(c) { it.copy(word = word) }
        if (!s.auto && !pressed) { say("turned_off"); return false }
        val from = source(c, UpdateRules.ask(s.rules, own, "read").getBoolean("walk")) ?: run { say("not_connected"); return false }
        val file = from.small("release.json", 65_536) ?: run { say("no_answer"); return true }
        val sig = from.small("release.sig", 256) ?: run { say("no_answer"); return true }
        if (file.status != 200 || sig.status != 200) { say("nothing_offered"); return false }
        val (text, seal) = (exactText(file.bytes) to exactText(sig.bytes)).let { (a, b) -> if (a == null || b == null) { say("refused"); return false } else a to b }
        var a = JSONObject()
        s = UpdateStore.change(c) { old ->
            a = UpdateRules.ask(old.rules, own, JSONObject().put("check", JSONObject().put("origin", BuildConfig.HUB_ORIGIN).put("now_ms", System.currentTimeMillis())
                .put("slot", from.node).put("owner", pressed).put("file", text).put("signature", seal)))
            // The number of this file is the lower limit from now on, whatever comes of it.
            old.copy(rules = a.optString("state").ifEmpty { old.rules }, word = a.getString("word"), version = a.getString("version"), build = a.getString("build"), bytes = a.optLong("bytes"),
                stopped = if (a.getBoolean("in_use_stopped")) own else "", noes = if (a.getString("build") == old.build) old.noes else 0, waits = if (a.getString("build") == old.build) old.waits else 0)
        }
        // Before anything else: the job that hands over may be waiting for the lock or for the person right now, and it looks at `ready` alone.
        if (!UpdatePlan.keeps(s.word, s.ready, s.build)) { drop(c); s = UpdateStore.read(c) }
        if (s.word != "update") return false
        if (s.ready == s.build && UpdateStore.app(c).isFile) { say("ready"); UpdateJob.hand(c, pressed); return false }
        if (!c.packageManager.canRequestPackageInstalls()) { say("needs_yes"); return false }
        val (battery, charging) = power(c)
        // The network that is judged here is the one that loads, to the last byte: when it goes, the load is cut and never goes on over another one.
        val nets = c.getSystemService(ConnectivityManager::class.java); val on = nets.activeNetwork
        if (on == null && !from.walk) { say("no_answer"); return true }
        val metered = !from.walk && nets.getNetworkCapabilities(on)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
        val now = System.currentTimeMillis()
        val press = UpdatePlan.press(pressed, mobile, s.build, mobileAt, s.mobileUsed)
        UpdatePlan.mayLoad(press, metered, if (s.waits in 1..now) now - s.waits else 0, battery, charging, UpdateStore.dir(c).usableSpace, a.getLong("bytes"))?.let { why ->
            UpdateStore.change(c) { it.copy(word = why, waits = if (why == "waits_wifi" && it.waits !in 1..now) now else it.waits) }; return false }
        // Used up before the first byte: Android begins a job that it stopped again, with the same press in it.
        if (press == UpdatePress.MOBILE) UpdateStore.change(c) { it.copy(mobileUsed = mobileAt) }
        say("loading")
        val part = File(UpdateStore.dir(c), "node.apk.part")
        val got = try { from.load(on, a.getString("url"), a.getLong("bytes"), part) { ended() || (on != null && !metered && !from.walk && costs(c, on)) } } catch (e: java.io.IOException) {
            part.delete(); say(if (UpdateStore.dir(c).usableSpace < a.getLong("bytes")) "no_room" else "cut"); return true
        }
        if (got != s.build || part.length() != a.getLong("bytes")) { part.delete(); say(if (got == null) "cut" else "refused_file"); return got == null }
        UpdatePlan.judge(ours(c), theirs(c, part))?.let { no -> part.delete(); refuse(c, s.build, no); return false }
        check(part.renameTo(UpdateStore.app(c)))
        UpdateStore.change(c) { it.copy(ready = it.build, word = "ready", waits = 0) }
        UpdateJob.hand(c, pressed); return false
    }
    fun drop(c: Context) { UpdateStore.app(c).delete(); UpdateStore.change(c) { it.copy(ready = "") } }
    /** This build is not tried here again. */
    fun refuse(c: Context, build: String, why: String) { UpdateStore.app(c).delete(); UpdateStore.change(c) {
        val a = UpdateRules.ask(it.rules, OwnBuild.of(c), JSONObject().put("failed", build)); it.copy(rules = a.optString("state").ifEmpty { it.rules }, ready = "", word = why) } }

    fun power(c: Context): Pair<Int, Boolean> {
        val b = c.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return -1 to false
        val scale = b.getIntExtra("scale", 0)
        return (if (scale > 0) b.getIntExtra("level", -1) * 100 / scale else -1) to (b.getIntExtra("plugged", 0) != 0)
    }
    private fun file(p: PackageInfo?): AppFile? = p?.let { AppFile(it.packageName, it.longVersionCode,
        it.signingInfo?.apkContentsSigners?.map { s -> OwnBuild.hex(MessageDigest.getInstance("SHA-256").digest(s.toByteArray())) }?.toSet() ?: emptySet()) }
    private fun ours(c: Context) = checkNotNull(file(c.packageManager.getPackageInfo(c.packageName, PackageManager.GET_SIGNING_CERTIFICATES)))
    private fun theirs(c: Context, f: File): AppFile? = runCatching { file(c.packageManager.getPackageArchiveInfo(f.path, PackageManager.GET_SIGNING_CERTIFICATES)) }.getOrNull()

    private abstract class Source(val node: String, val walk: Boolean) {
        abstract fun small(name: String, max: Int): Got?
        /** The SHA-256 of what lies in `to`, or null when it was cut. */
        abstract fun load(on: Network?, url: String, bytes: Long, to: File, ended: () -> Boolean): String?
    }
    private fun node(c: Context): String? = File(c.noBackupFilesDir, "aegis-enrollment-v1/node_id").takeIf { it.isFile && it.length() in 1..64 }?.readText()?.trim()?.takeIf { it.matches(Regex("nod_[0-9a-f]{16}")) }
    /** The key of this Node, or null when the phone belongs to nobody. It goes to the Hub alone. */
    fun key(c: Context): String? {
        val vault = AndroidEnrollmentVault(c, node(c) ?: return null)
        if (!vault.hasExistingNode()) return null
        val record = vault.readExisting()
        return try { JSONObject(record.toString(Charsets.UTF_8)).getString("credential") } finally { record.fill(0) }.also { require(it.matches(Regex("aaw_nod_[0-9a-f]{12}_[0-9a-f]{48}"))) }
    }
    /** `walk` is the native library's own word: only one that was built with the test keys says it, and none that is handed out is. */
    private fun source(c: Context, walk: Boolean): Source? {
        val node = node(c) ?: return null
        if (walk) return object : Source(node, true) {
            val dir = File(c.filesDir, "update-walk")
            override fun small(name: String, max: Int) = File(dir, name).let { if (it.isFile) Got(200, it.readBytes().copyOf(minOf(it.length().toInt(), max))) else Got(404, ByteArray(0)) }
            override fun load(on: Network?, url: String, bytes: Long, to: File, ended: () -> Boolean) = File(dir, "node.apk").inputStream().use { copy(it, bytes, to, ended) }
        }
        val key = key(c) ?: return null
        return object : Source(node, false) {
            override fun small(name: String, max: Int): Got? = try {
                val h = open("${BuildConfig.HUB_ORIGIN}/node/release/android/$name", key)
                try {
                    val status = h.responseCode
                    if (status >= 500 || status == 429) null else if (status != 200) Got(status, ByteArray(0)) else h.inputStream.use { i ->
                        val b = ByteArray(max + 1); var n = 0; while (n < b.size) { val r = i.read(b, n, b.size - n); if (r < 0) break; n += r }
                        if (n > max) null else Got(200, b.copyOf(n))
                    }
                } finally { h.disconnect() }
            } catch (_: java.io.IOException) { null }
            override fun load(on: Network?, url: String, bytes: Long, to: File, ended: () -> Boolean): String? {
                check(url.startsWith(BuildConfig.HUB_ORIGIN + "/"))
                var h = open(url, key, on)
                try {
                    if (h.responseCode == 302) {
                        val next = h.getHeaderField("Location"); h.disconnect()
                        if (!UpdatePlan.mayFollow(next)) return null
                        h = open(next, null, on) // the key stays with the Hub
                    }
                    return if (h.responseCode != 200) null else h.inputStream.use { copy(it, bytes, to, ended) }
                } finally { h.disconnect() }
            }
        }
    }
    /** CLO (MAIL-7BDBA6A7): what the app says of itself to the Hub in every request of its own: its name and version, no phone model and no Android version. */
    fun nodeUserAgent(): String = "AEGIS-Node/" + BuildConfig.VERSION_NAME
    /** `on`: this network and no other; null: whatever the phone uses. */
    fun open(address: String, key: String?, on: Network? = null): HttpsURLConnection = ((on?.openConnection(URL(address)) ?: URL(address).openConnection()) as HttpsURLConnection).apply {
        instanceFollowRedirects = false; useCaches = false; connectTimeout = 15_000; readTimeout = 20_000
        setRequestProperty("Accept-Encoding", "identity"); setRequestProperty("Cache-Control", "no-store")
        setRequestProperty("User-Agent", nodeUserAgent())
        if (key != null) setRequestProperty("Authorization", "Bearer $key")
    }
    /** The SHA-256 of what came, or null when it was cut. */
    /** Whether this network costs by the byte, or is gone. A VPN stays the same network while what carries it goes from Wi-Fi to mobile data; so it is asked again at every piece. */
    fun costs(c: Context, on: Network): Boolean = c.getSystemService(ConnectivityManager::class.java).getNetworkCapabilities(on)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
    fun copy(from: java.io.InputStream, bytes: Long, to: File, ended: () -> Boolean): String? {
        val sum = MessageDigest.getInstance("SHA-256"); var n = 0L; val last = System.nanoTime() + 480_000_000_000L // Android ends a job after ten minutes
        FileOutputStream(to).use { o ->
            val b = ByteArray(65_536)
            while (true) {
                if (ended() || System.nanoTime() > last) return null
                val r = from.read(b); if (r < 0) break
                n += r; if (n > bytes) break
                sum.update(b, 0, r); o.write(b, 0, r)
            }
            o.fd.sync()
        }
        return if (n < bytes) null else OwnBuild.hex(sum.digest())
    }
}

/** Hand the checked file to Android (NR-A-WHEN). When Android does it, this process ends here. */
internal object UpdateHand {
    /** True: a reason that passes. `pressed`: a person asked for it now. `ask`: that person looks at the screen; Android's own question is opened by it. */
    fun over(c: Context, pressed: Boolean, ask: ((Intent) -> Unit)? = null, ended: () -> Boolean): Boolean {
        val s = UpdateStore.read(c); val app = UpdateStore.app(c)
        if (s.ready.isEmpty()) return false
        if (!app.isFile || OwnBuild.sha256(app) != s.ready) { UpdateLook.drop(c); return false }
        if (s.ready == OwnBuild.of(c)) { UpdateLook.drop(c); return false }
        if (!s.auto && !pressed) return false
        val (battery, charging) = UpdateLook.power(c)
        if (UpdatePlan.lowBattery(battery, charging)) { UpdateStore.change(c) { it.copy(word = "battery") }; return ask == null }
        if (!pressed && inFront(c)) return true // it would close under the person's hand
        val lock = TurnLock.take(c, 20_000) ?: run { UpdateStore.change(c) { it.copy(word = "waits_job") }; return ask == null }
        lock.use {
            if (UpdateStore.read(c).ready != s.ready) return false // the Hub took it back while we waited
            val said = LinkedBlockingQueue<Intent>()
            // A name nobody else can know: another app must not be able to answer in Android's place.
            val name = "${c.packageName}.UPDATE_ANSWER.${java.util.UUID.randomUUID()}"
            val hear = object : BroadcastReceiver() { override fun onReceive(x: Context, i: Intent) { said.add(i) } }
            if (Build.VERSION.SDK_INT >= 33) c.registerReceiver(hear, IntentFilter(name), Context.RECEIVER_NOT_EXPORTED) else c.registerReceiver(hear, IntentFilter(name))
            val installer = c.packageManager.packageInstaller
            var id = -1
            try {
                for (old in installer.mySessions) runCatching { installer.abandonSession(old.sessionId) }
                id = installer.createSession(PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
                    setAppPackageName(c.packageName); setSize(app.length()); setInstallReason(PackageManager.INSTALL_REASON_USER)
                    if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
                })
                installer.openSession(id).use { session ->
                    // Summed once more on its way: what Android gets is what was checked.
                    val sum = MessageDigest.getInstance("SHA-256")
                    session.openWrite("node.apk", 0, app.length()).use { o ->
                        app.inputStream().use { i -> val b = ByteArray(65_536); while (true) { val n = i.read(b); if (n < 0) break; sum.update(b, 0, n); o.write(b, 0, n) } }
                        session.fsync(o)
                    }
                    check(OwnBuild.hex(sum.digest()) == s.ready)
                    session.commit(PendingIntent.getBroadcast(c, id, Intent(name).setPackage(c.packageName),
                        PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)).intentSender)
                }
                var asked = false
                val last = System.nanoTime() + 60_000_000_000L
                while (true) {
                    val i = said.poll(((last - System.nanoTime()) / 1_000_000).coerceAtLeast(0), TimeUnit.MILLISECONDS)
                    val status = i?.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                    if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                        asked = true
                        @Suppress("DEPRECATION") val question = i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                        if (ask != null && question != null) { ask(question); continue }
                        // Nobody is here. The question waits in our own notice and holds up nothing.
                        runCatching { installer.abandonSession(id) }
                        tell(c, s, pressed); return false
                    }
                    if (status == PackageInstaller.STATUS_SUCCESS) return false
                    if (asked || status == null || status == PackageInstaller.STATUS_FAILURE_ABORTED) { if (ask != null) UpdateStore.change(c) { it.copy(word = "asks") }; return ask == null }
                    android.util.Log.w("AegisNode", "update: Android says $status ${i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)?.take(120)}")
                    if (status == PackageInstaller.STATUS_FAILURE_STORAGE) { UpdateStore.change(c) { it.copy(word = "no_room") }; return ask == null }
                    if (UpdateStore.change(c) { it.copy(noes = it.noes + 1, word = "android_no") }.noes >= 3) { UpdateLook.refuse(c, s.ready, "android_refused"); return false }
                    return ask == null
                }
            } finally { runCatching { c.unregisterReceiver(hear) } }
        }
    }
    private fun inFront(c: Context): Boolean = c.getSystemService(ActivityManager::class.java).runningAppProcesses.orEmpty().any {
        it.processName == c.packageName && (it.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND || it.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE) }

    /** One notice for one version. */
    private fun tell(c: Context, s: UpdateState, again: Boolean) {
        UpdateStore.change(c) { it.copy(word = "asks", told = s.ready) }
        if (s.told == s.ready && !again) return
        runCatching {
            val m = c.getSystemService(NotificationManager::class.java)
            m.createNotificationChannel(NotificationChannel(CHANNEL, c.getString(R.string.updater_switch_title), NotificationManager.IMPORTANCE_DEFAULT))
            m.notify(NOTICE, Notification.Builder(c, CHANNEL).setSmallIcon(R.drawable.ic_shield).setContentTitle(c.getString(R.string.updater_ready_title, s.version))
                .setContentText(c.getString(R.string.updater_ready_install)).setAutoCancel(true)
                .setContentIntent(PendingIntent.getActivity(c, NOTICE, Intent(c, TrialActivity::class.java).putExtra(OPEN, true), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)).build())
        }
    }
    /** The new version runs: what the old one left goes. */
    fun arrived(c: Context) { runCatching { c.getSystemService(NotificationManager::class.java).cancel(NOTICE); UpdateLook.drop(c) } }
    const val OPEN = "new_version"
    private const val CHANNEL = "aegis-node-update"
    private const val NOTICE = 0x41454E
}
