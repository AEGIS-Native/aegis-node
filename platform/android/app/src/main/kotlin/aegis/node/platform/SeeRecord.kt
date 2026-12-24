package aegis.node.platform

import java.net.URI

/**
 * SEE, the part without a phone (phone-see-v1): which address may be opened, what the pictures say about time,
 * and the record of one run. Nothing here opens, draws or stores anything.
 */
internal object SeeAsk {
    /** PS-ASK: the list is inside the app, so a Hub that somebody took over can send phones nowhere else. */
    val HOSTS: Set<String> = setOf(BuildConfig.HUB_ORIGIN.removePrefix("https://"), "hub.aegishome.org")
    const val MAX_LETTERS = 500
    const val MAX_MOVES = 3

    fun mayOpen(address: String?, hosts: Set<String> = HOSTS): Boolean {
        if (address == null || address.length > MAX_LETTERS || address.any { it !in '!'..'~' || it == '\\' }) return false
        val u = runCatching { URI(address) }.getOrNull() ?: return false
        // The whole authority is the name of the host: no port, no password, no other sign.
        return u.scheme == "https" && u.rawAuthority?.lowercase() in hosts
    }
}

internal enum class SeeOutcome { SEEN, NOT_REACHED, NOT_SEEN, LEFT_THE_LIST, STOPPED_BY_OWNER, STOPPED_AT_LIMIT }

/** PS-TIME: one look at the picture, in 64 by 64 points. All times count from the moment the address is given. */
internal class SeeTimes {
    class Change(val atMs: Long, val percent: Int)
    var firstMs: Long? = null; private set
    val changes = ArrayList<Change>()
    var pictures = 0; private set
    private var last: IntArray? = null   // the picture of the last change that counted: slow changes add up
    private var movedAt = 0L

    /** What stood there before the address was given: nothing of the page. */
    fun before(points: IntArray) { last = points }
    fun picture(atMs: Long, points: IntArray) {
        pictures++
        val was = last
        val moved = if (was == null || was.size != points.size) points.size else points.indices.count { points[it] != was[it] }
        val shows = firstMs == null && points.any { it != points[0] }
        if (moved * 100 <= points.size && !shows) return
        if (shows) firstMs = atMs
        last = points; movedAt = atMs
        if (changes.size < MAX_CHANGES) changes.add(Change(atMs, moved * 100 / points.size)) else changes[MAX_CHANGES - 1] = Change(atMs, moved * 100 / points.size)
    }
    fun done(nowMs: Long, loaded: Boolean): Boolean = nowMs >= LOOK_MS || (loaded && firstMs != null && nowMs - movedAt >= QUIET_MS)
    /** The last change, when the picture was still for a while after it. Null: nothing came, or it still moves. */
    fun stoodMs(endMs: Long): Long? = if (firstMs != null && endMs - movedAt >= STILL_MS) movedAt else null
    fun stillMoving(endMs: Long): Boolean = firstMs != null && stoodMs(endMs) == null

    companion object {
        const val LOOK_MS = 30_000L
        const val QUIET_MS = 8_000L
        const val STILL_MS = 2_000L
        const val MAX_CHANGES = 40
    }
}

/** PS-GIVES-WAY: the reason why nothing is looked at now, or null. `thermal` is Android's own scale, 2 = the phone slows itself down. */
internal fun seeBlocked(batteryPercent: Int, charging: Boolean, powerSave: Boolean, thermal: Int): String? = when {
    batteryPercent !in 0..100 -> "battery unknown"
    !charging && batteryPercent < 30 -> "battery"
    powerSave && !charging -> "power saver"
    thermal >= 2 -> "heat"
    else -> null
}

/** The visit that runs: who asked and what for, so that a record can be written when its process was ended from outside. */
internal object SeeNote {
    fun write(askId: String, address: String): String = askId.replace('\n', ' ') + "\n" + address.replace('\n', ' ')
    fun read(text: String): Pair<String, String>? = text.split('\n').takeIf { it.size == 2 && it[1].isNotEmpty() }?.let { it[0] to it[1] }
}

/** PS-RECORD. Not in it: a name, an account, a place, the carrier, the phone's address on the net, any identifier of the phone. */
internal data class SeeRecord(
    val askId: String, val address: String, val endedAt: String, val outcome: SeeOutcome, val why: String?, val seenAtMs: Long,
    val httpError: Int?, val firstMs: Long?, val stoodMs: Long?, val stillMoving: Boolean, val changes: List<SeeTimes.Change>,
    val notLoaded: List<Pair<String, String>>, val refused: Set<String>, val bytes: Long,
    val maker: String, val model: String, val android: String, val browser: String, val width: Int, val height: Int,
    val network: String, val inUse: Boolean, val pictureSha256: String?
) {
    fun json(): String {
        // Only what was drawn has a time.
        val timed = outcome == SeeOutcome.SEEN || outcome == SeeOutcome.STOPPED_AT_LIMIT
        return listOf(
            "v" to q("aegis-see-record/1"), "ask_id" to q(askId), "address" to q(cut(address)), "ended_at" to q(cut(endedAt)),
            "outcome" to q(outcome.name), "why" to q(why), "seen_at_ms" to seenAtMs, "http_error" to httpError,
            "first_ms" to firstMs.takeIf { timed }, "stood_ms" to stoodMs.takeIf { timed }, "still_moving" to (timed && stillMoving),
            "changes" to (if (timed) changes else emptyList()).joinToString(",", "[", "]") { "[${it.atMs},${it.percent}]" },
            "refused" to refused.sorted().joinToString(",", "[", "]") { q(it) },
            "not_loaded" to notLoaded.take(MAX_NOT_LOADED).joinToString(",", "[", "]") { (a, w) -> "{\"address\":${q(cut(a))},\"why\":${q(w)}}" },
            "bytes" to bytes, "maker" to q(maker), "model" to q(model), "android" to q(android), "browser" to q(browser),
            "width" to width, "height" to height, "network" to q(network), "in_use" to inUse, "picture_sha256" to q(pictureSha256)
        ).joinToString(",", "{", "}") { (k, v) -> "\"$k\":$v" }
    }
    companion object {
        const val MAX_NOT_LOADED = 20
        /** An address without what stands behind its question mark: that part can hold what a page knows of its visitor. */
        fun cut(address: String): String = address.substringBefore('?').substringBefore('#').take(300)
        fun q(s: String?): String = if (s == null) "null" else buildString {
            append('"')
            for (c in s.take(500)) when {
                c == '"' || c == '\\' -> append('\\').append(c)
                c < ' ' || c > '~' -> append(String.format(java.util.Locale.US, "\\u%04x", c.code))
                else -> append(c)
            }
            append('"')
        }
    }
}
