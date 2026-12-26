package aegis.node.platform

/** One line under Details: the name of its words and the numbers in them. Without a phone, so that a test can read every case. */
internal data class DetailLine(val key: String, val numbers: List<Any> = emptyList())

/** Only what this phone reads of itself at this moment. That a library is loaded or a key is there gives no right to work. */
internal fun detailLines(loaded: Boolean, sample: AndroidResourceSample?, connected: Boolean): List<DetailLine> = buildList {
    if (!loaded) add(DetailLine("details_library_missing"))
    add(DetailLine(if (connected) "details_connected" else "details_not_connected"))
    if (sample == null) { add(DetailLine("details_phone_unread")); return@buildList }
    add(DetailLine(if (sample.charging) "details_battery" else "details_battery_free", listOf(sample.batteryPercent)))
    add(when {
        sample.thermalSafe -> DetailLine("details_heat_ok")
        sample.thermalWaitMs > 0 -> DetailLine("details_heat_watch", listOf(secondsOf(sample.thermalWaitMs)))
        else -> DetailLine("details_heat_stop")
    })
    if (sample.powerSaveMode) add(DetailLine("details_saver"))
    add(DetailLine(if (sample.lowMemory) "details_memory_low" else "details_memory", listOf(sample.availableMemoryBytes / 1048576)))
}
/** Why a phone that is on has no mission now, from the engine's own short reasons. None for "nothing is asked": the sentence above says that. */
internal fun waitLines(reason: String?): List<DetailLine> = reason.orEmpty().split("; ").mapNotNull {
    when {
        it.startsWith("Discovery") || it == "Pinned mission not in page" -> "details_wait_list"
        it == "Parallel mission unsupported" -> "details_wait_fit"
        it == "Owner CPU limit too low" || it == "Remaining CPU allowance too low" -> "details_wait_limit"
        it == "Original lease not yet reconciled" -> "details_wait_last"
        it.startsWith("CPU availability report") -> "details_wait_report"
        it.isEmpty() || it == SETTLING || it == "No matching CPU opportunity" || it == NOTHING_ASKED -> null
        else -> "details_wait_check"
    }
}.distinct().map { DetailLine(it) }
/** The line about new versions: what the last look found, in a person's words. */
internal fun updateLine(word: String, version: String): DetailLine = when (word) {
    "newest", "nothing_offered" -> DetailLine("update_newest")
    "ready", "asks" -> DetailLine("update_ready", listOf(version))
    "update", "later", "waits_job", "android_no" -> DetailLine("update_soon", listOf(version))
    "loading" -> DetailLine("update_loading", listOf(version))
    "waits_wifi" -> DetailLine("update_wifi", listOf(version))
    "only_wifi" -> DetailLine("update_only_wifi", listOf(version))
    "battery" -> DetailLine("update_battery", listOf(version))
    "no_room" -> DetailLine("update_room", listOf(version))
    "no_answer", "cut" -> DetailLine("update_again")
    "turned_off" -> DetailLine("update_off")
    "needs_yes" -> DetailLine("updater_perm_still_off")
    "", "not_connected" -> DetailLine("update_never")
    else -> DetailLine("update_refused")
}
internal const val NOTHING_ASKED = "Nothing is asked of a phone right now"
internal fun detailRes(key: String): Int = when (key) {
    "details_library_missing" -> R.string.details_library_missing
    "details_connected" -> R.string.details_connected
    "details_not_connected" -> R.string.details_not_connected
    "details_phone_unread" -> R.string.details_phone_unread
    "details_battery" -> R.string.details_battery
    "details_battery_free" -> R.string.details_battery_free
    "details_heat_ok" -> R.string.details_heat_ok
    "details_heat_watch" -> R.string.details_heat_watch
    "details_heat_stop" -> R.string.details_heat_stop
    "details_saver" -> R.string.details_saver
    "details_memory" -> R.string.details_memory
    "details_memory_low" -> R.string.details_memory_low
    "details_wait_list" -> R.string.details_wait_list
    "details_wait_fit" -> R.string.details_wait_fit
    "details_wait_limit" -> R.string.details_wait_limit
    "details_wait_last" -> R.string.details_wait_last
    "details_wait_report" -> R.string.details_wait_report
    "details_wait_check" -> R.string.details_wait_check
    "update_never" -> R.string.update_never
    "update_newest" -> R.string.update_newest
    "update_ready" -> R.string.update_ready
    "update_soon" -> R.string.update_soon
    "update_wifi" -> R.string.update_wifi
    "update_loading" -> R.string.update_loading
    "update_only_wifi" -> R.string.update_only_wifi
    "update_battery" -> R.string.update_battery
    "update_room" -> R.string.update_room
    "update_again" -> R.string.update_again
    "update_off" -> R.string.update_off
    "update_refused" -> R.string.update_refused
    "updater_perm_still_off" -> R.string.updater_perm_still_off
    else -> throw IllegalArgumentException(key)
}
