package aegis.node.platform

/** The engine's log in a person's words. The engine's own lines stay under Details. */
internal object Happened {
    data class Line(val timestampMs: Long, val key: String)

    fun keyOf(event: NodeTerminalEvent): String? = when (event.tag) {
        "started", "restart" -> "happened_started"
        "stopped" -> "happened_stopped"
        "check" -> "happened_looked"
        "working" -> "happened_got"
        "done" -> "happened_done"
        "checked" -> "happened_checked"
        "ended" -> "happened_ended" // the runner is gone until Start
        "blocked" -> {
            val kind = HomeScreen.blockedKind(event.message)
            when {
                !goesOnByItself(kind, serviceActive = true) -> "happened_ended"
                kind == BlockedKind.HEAT -> "happened_hot"
                kind == BlockedKind.NETWORK -> "happened_offline"
                else -> "happened_rested"
            }
        }
        else -> null // "resting" only says when the next look is
    }

    /** Whether the last look at the Hub ended without an answer. A look that has only begun changes nothing, nor does the
     * line that says when the next one is, which the engine also writes after a failed look; "no job" is an answer. */
    fun lastLookFailed(events: List<NodeTerminalEvent>): Boolean =
        events.lastOrNull { it.tag != "check" && !(it.tag == "resting" && !it.message.startsWith("no job")) }
            ?.let { keyOf(it) == "happened_offline" } ?: false

    /** Newest first. The same sentence twice in a row stands once, with its newest time. */
    fun latest(events: List<NodeTerminalEvent>, limit: Int = 3): List<Line> {
        val out = ArrayList<Line>()
        for (event in events.asReversed()) {
            val key = keyOf(event) ?: continue
            if (out.lastOrNull()?.key == key) continue
            out += Line(event.timestampMs, key)
            if (out.size == limit) break
        }
        return out
    }

    // Pin the whole visible history, including a row that rolls out of the ring.
    // No second queue: at the top we sample the ring again.
    fun running(events: List<NodeTerminalEvent>, displayed: List<Line>?, scrollY: Int): List<Line> =
        if (scrollY > 0 && displayed != null) displayed else latest(events, events.size)

    enum class Placement { INLINE, DETAILS, COMPACT_DETAILS }

    // Measure against the uncompressed page even after folding, so that
    // reclaiming a gap cannot make the page alternate between layouts.
    fun placement(free: Int, occupied: Int, reclaimed: Int, oneRow: Int): Placement {
        val spare = free + occupied - reclaimed
        return when {
            spare >= oneRow -> Placement.INLINE
            spare >= 0 -> Placement.DETAILS
            else -> Placement.COMPACT_DETAILS
        }
    }

    fun res(key: String): Int = when (key) {
        "happened_started" -> R.string.happened_started
        "happened_stopped" -> R.string.happened_stopped
        "happened_looked" -> R.string.happened_looked
        "happened_got" -> R.string.happened_got
        "happened_done" -> R.string.happened_done
        "happened_checked" -> R.string.happened_checked
        "happened_hot" -> R.string.happened_hot
        "happened_offline" -> R.string.happened_offline
        "happened_rested" -> R.string.happened_rested
        "happened_ended" -> R.string.happened_ended
        else -> throw IllegalArgumentException(key)
    }
}
