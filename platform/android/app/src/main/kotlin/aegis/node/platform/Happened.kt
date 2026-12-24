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
        "blocked", "ended" -> when (HomeScreen.blockedKind(event.message)) {
            BlockedKind.HEAT -> "happened_hot"
            BlockedKind.NETWORK -> "happened_offline"
            else -> "happened_rested"
        }
        else -> null // "resting" only says when the next look is
    }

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

    fun res(key: String): Int = when (key) {
        "happened_started" -> R.string.happened_started
        "happened_stopped" -> R.string.happened_stopped
        "happened_looked" -> R.string.happened_looked
        "happened_got" -> R.string.happened_got
        "happened_done" -> R.string.happened_done
        "happened_hot" -> R.string.happened_hot
        "happened_offline" -> R.string.happened_offline
        "happened_rested" -> R.string.happened_rested
        else -> throw IllegalArgumentException(key)
    }
}
