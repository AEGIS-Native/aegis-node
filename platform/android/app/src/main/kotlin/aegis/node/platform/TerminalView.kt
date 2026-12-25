package aegis.node.platform

/** What the terminal of Details shows: the engine's lines and the lines of the work, by time (design s5). */
internal enum class TermKind(val label: String, val color: String) {
    WORK("[WORK]", Palette.TERM_WORK),
    MATCH("[MATCH]", Palette.TERM_MATCH),
    HUB("[HUB]", Palette.TERM_HUB),
    THERM("[THERM]", Palette.TERM_THERM),
    DEV("[DEV]", Palette.TERM_DEV),
    NODE("[NODE]", Palette.TERM_NODE)
}

internal object TerminalView {
    private fun filler(e: NodeTerminalEvent) = e.tag == "check" || (e.tag == "resting" && kindOf(e) != TermKind.THERM)

    /** The kind of a line of the home screen, which carries only its sentence. */
    fun kindOfKey(key: String): TermKind = when (key) {
        "happened_looked", "happened_got", "happened_done", "happened_offline" -> TermKind.HUB
        "happened_checked" -> TermKind.WORK
        "happened_hot" -> TermKind.THERM
        else -> TermKind.NODE
    }

    fun kindOf(event: NodeTerminalEvent): TermKind = when (event.tag) {
        "work", "compare", "checked" -> TermKind.WORK
        "match" -> TermKind.MATCH
        "dev" -> TermKind.DEV
        "hub", "check", "done", "working" -> TermKind.HUB
        "blocked" -> if (HomeScreen.blockedKind(event.message) == BlockedKind.HEAT) TermKind.THERM else TermKind.NODE
        "resting" -> if (event.message.startsWith("watching temperature")) TermKind.THERM else TermKind.NODE
        else -> TermKind.NODE
    }

    /** Oldest first. The same words twice in a row stand once, with their newest time: a question to the Hub every
     * few minutes does not push the work out of sight. */
    fun lines(engine: List<NodeTerminalEvent>, work: List<NodeTerminalEvent>): List<NodeTerminalEvent> {
        val out = ArrayList<NodeTerminalEvent>()
        val all = (engine + work).sortedBy { it.timestampMs }
        // "Asked the Hub" and "next look in" say nothing the second time: only the newest of each stands.
        val newest = all.filter(::filler).associateBy { it.tag }
        for (event in all) {
            if (filler(event) && newest[event.tag] !== event) continue
            val last = out.lastOrNull()
            if (last != null && last.tag == event.tag && last.message == event.message) out[out.size - 1] = event else out += event
        }
        return out
    }
}
