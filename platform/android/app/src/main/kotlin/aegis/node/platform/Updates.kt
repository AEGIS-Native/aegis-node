package aegis.node.platform

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/** The rules of a signed release (node-release-v1): one question to the shared crate, one answer. Nothing secret passes here. */
internal object UpdateRules {
    init { System.loadLibrary("aegis_node_platform_jni") }
    private external fun call(question: ByteArray): ByteArray?
    fun ask(kept: String?, inUse: String, ask: Any): JSONObject {
        val q = JSONObject().put("in_use", inUse).put("ask", ask)
        if (kept != null) q.put("state", kept)
        return JSONObject(String(call(q.toString().toByteArray(Charsets.UTF_8)) ?: error("no answer of the rules"), Charsets.UTF_8))
    }
}

/** What the screen, the Node and the job of its own process all know about versions (NR-A-WHO). */
internal data class UpdateState(
    /** The crate's own memory: the lower limit of numbers, the switch, what failed here. Kept as it came. */
    val rules: String? = null,
    val auto: Boolean = true,
    /** Since when a new version waits for Wi-Fi; 0 when none waits. */
    val waits: Long = 0,
    val askedAt: Long = 0,
    val askedBy: String = "",
    /** The last word, and the version it is about. */
    val word: String = "",
    val version: String = "",
    val build: String = "",
    /** The build whose file lies here whole and checked. */
    val ready: String = "",
    val noes: Int = 0,
    val told: String = "",
    /** This build was stopped by the Hub. */
    val stopped: String = "",
    /** The size of the version that the last word is about. */
    val bytes: Long = 0,
    /** The last press for mobile data that was used; one press is one load. */
    val mobileUsed: Long = 0
)

internal data class AppFile(val name: String?, val code: Long, val signers: Set<String>)

/** What a person asked for: nothing, a look, or this one large file over mobile data. */
internal enum class UpdatePress { NONE, LOOK, MOBILE }

/** Decisions without a phone, so that a test can read every case. */
internal object UpdatePlan {
    const val EVERY_MS = 5 * 3_600_000L
    const val LOWEST_BATTERY = 20
    /** After three days without Wi-Fi a small one comes on mobile data, and nobody is asked (ATLAS C4C9D531). */
    const val WIFI_WAIT_MS = 3 * 86_400_000L
    /** A larger one never does by itself, and not at "Look for a new version" either: only at a press on the line that names its size (NR-A-LOAD). */
    const val LARGE = 10_000_000L
    /** A version that has not looked yet looks at once; a clock that went back is no reason to wait. */
    fun due(s: UpdateState, inUse: String, now: Long): Boolean = s.askedBy != inUse || now - s.askedAt !in 0 until EVERY_MS
    /** The press on the line with the size counts for the build that was offered when it was shown, and once. */
    fun press(pressed: Boolean, mobile: String, build: String, at: Long, used: Long) = if (mobile.isNotEmpty() && mobile == build && at != used) UpdatePress.MOBILE else if (pressed) UpdatePress.LOOK else UpdatePress.NONE
    /** Never less than it is. */
    fun megabytes(bytes: Long): String = ((bytes + 999_999) / 1_000_000).toString()
    /** Why it does not load now; null when it does. */
    fun mayLoad(press: UpdatePress, metered: Boolean, waitedMs: Long, battery: Int, charging: Boolean, free: Long, bytes: Long): String? = when {
        lowBattery(battery, charging) -> "battery"
        free < bytes * 3 -> "no_room"
        metered && press != UpdatePress.MOBILE && bytes > LARGE -> "only_wifi"
        metered && press == UpdatePress.NONE && waitedMs < WIFI_WAIT_MS -> "waits_wifi"
        else -> null
    }
    /** A load that runs is not begun anew by a look: Android would end it, and what came over mobile data was paid for nothing. Android itself ends a job after ten minutes. */
    fun loads(word: String, askedAt: Long, now: Long): Boolean = word == "loading" && now - askedAt in 0 until 600_000L
    /** Whether the file that lies here ready stays: only while the newest word offers exactly this build. One that was stopped, or that a newer one follows, goes at once. */
    fun keeps(word: String, ready: String, build: String): Boolean = ready.isEmpty() || (word == "update" && ready == build)
    fun lowBattery(battery: Int, charging: Boolean) = battery in 0 until LOWEST_BATTERY && !charging
    /** Only what was really read can be a no; the rest is Android's, which checks all three by itself. */
    fun judge(ours: AppFile, its: AppFile?): String? = when {
        its == null -> null
        its.name != null && its.name != ours.name -> "other_app"
        its.code in 1..ours.code -> "older"
        its.signers.isNotEmpty() && ours.signers.isNotEmpty() && its.signers != ours.signers -> "other_signer"
        else -> null
    }
    /** The file store, and nothing else, may be where the Hub sends us on (NR-A-FILE). */
    fun mayFollow(address: String?): Boolean = runCatching {
        val u = java.net.URI(address ?: return false)
        u.scheme == "https" && u.rawAuthority == "storage.googleapis.com" && u.rawFragment == null
    }.getOrDefault(false)
}

/** One file, whole or not there, under a lock that two processes see alike. */
internal object UpdateStore {
    fun dir(c: Context) = File(c.noBackupFilesDir, "update").apply { mkdirs() }
    fun app(c: Context) = File(dir(c), "node.apk")
    private fun file(c: Context) = File(dir(c), "update.json")
    fun read(c: Context): UpdateState = runCatching {
        val o = JSONObject(file(c).readText())
        UpdateState(if (o.isNull("rules")) null else o.getString("rules"), o.optBoolean("auto", true), o.optLong("waits"), o.optLong("asked_at"),
            o.optString("asked_by"), o.optString("word"), o.optString("version"), o.optString("build"), o.optString("ready"), o.optInt("noes"), o.optString("told"), o.optString("stopped"), o.optLong("bytes"), o.optLong("mobile_used"))
    }.getOrDefault(UpdateState())
    @Synchronized fun change(c: Context, next: (UpdateState) -> UpdateState): UpdateState =
        RandomAccessFile(File(dir(c), "update.lock"), "rw").use { l -> l.channel.lock().use {
            // What is there and can not be read is no first start: it holds the lower limit for numbers.
            check(!file(c).exists() || runCatching { JSONObject(file(c).readText()) }.isSuccess) { "update.json can not be read" }
            val s = next(read(c)); val new = File(dir(c), "update.json.new")
            val o = JSONObject().put("rules", s.rules ?: JSONObject.NULL).put("auto", s.auto).put("waits", s.waits).put("asked_at", s.askedAt)
                .put("asked_by", s.askedBy).put("word", s.word).put("version", s.version).put("build", s.build).put("ready", s.ready).put("noes", s.noes).put("told", s.told).put("stopped", s.stopped).put("bytes", s.bytes).put("mobile_used", s.mobileUsed)
            FileOutputStream(new).use { it.write(o.toString().toByteArray(Charsets.UTF_8)); it.fd.sync() }
            Files.move(new.toPath(), file(c).toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            s
        } }
    fun stopsThis(c: Context): Boolean = read(c).stopped.let { it.isNotEmpty() && it == OwnBuild.of(c) }
    /** The crate keeps the switch too; both are changed in one step. */
    fun setAuto(c: Context, on: Boolean) = change(c) { s ->
        val a = UpdateRules.ask(s.rules, OwnBuild.of(c), JSONObject().put("auto", on))
        // Off: a version that lies ready would never be asked about again, so it does not stay.
        s.copy(rules = a.optString("state").ifEmpty { s.rules }, auto = on, ready = if (on) s.ready else "")
    }
}

/** The build that runs: the SHA-256 of the app's own file (NR-A-FILE). */
internal object OwnBuild {
    @Volatile private var known: String? = null
    fun of(c: Context): String = known ?: sha256(File(c.applicationInfo.sourceDir)).also { known = it }
    fun sha256(f: File): String {
        val sum = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { i -> val b = ByteArray(65_536); while (true) { val n = i.read(b); if (n < 0) break; sum.update(b, 0, n) } }
        return hex(sum.digest())
    }
    fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
}

/** Held for as long as a turn lasts, and by whoever hands a new version to Android: never both (NR-A-WHEN). It ends with its process. */
internal object TurnLock {
    /** Null: somebody else holds it. */
    fun take(c: Context, waitMs: Long): AutoCloseable? {
        val end = System.nanoTime() + waitMs * 1_000_000
        while (true) {
            val f = RandomAccessFile(File(UpdateStore.dir(c), "turn.lock"), "rw")
            val held: FileLock? = try { f.channel.tryLock() } catch (_: OverlappingFileLockException) { null } catch (e: Exception) { f.close(); throw e }
            if (held != null) return AutoCloseable { runCatching { held.release() }; runCatching { f.close() } }
            f.close()
            if (System.nanoTime() >= end) return null
            Thread.sleep(200)
        }
    }
}

/** The bytes as they came, or null when they are no text: then the signature could never fit. */
internal fun exactText(raw: ByteArray): String? = runCatching { Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString() }.getOrNull()
