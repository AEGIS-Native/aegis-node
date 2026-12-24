package aegis.node.platform

import java.util.Locale

/** Plain-word home screen decisions: which words and action follow from local state.
 * Pure Kotlin so every state and blocked reason is unit tested without Android. */
internal enum class HomeAction { CONNECT, START, STOP }

internal enum class BlockedKind { BATTERY, CHARGER, HEAT, POWER_SAVER, MEMORY, NETWORK, PERMISSION, AGAIN, CALLED_BACK, UNKNOWN }

/** One place says what goes on by itself: the words, the lamp and the headline all ask here. */
internal fun goesOnByItself(kind: BlockedKind, serviceActive: Boolean): Boolean =
    serviceActive && kind != BlockedKind.PERMISSION && kind != BlockedKind.UNKNOWN

internal data class HomeScreenInput(
    val connected: Boolean,
    val state: NodeUiState,
    val serviceActive: Boolean,
    val blockedReason: String?,
    val totalJobs: Long,
    val monthJobs: Long,
    val legacyJobDone: Boolean,
    val activeJobTitle: String?,
    val lastJobId: String?,
    val lastJobTitle: String?,
    val ownerBatteryPercent: Int,
    val requireCharging: Boolean,
    val hubOrigin: String,
    /** This installed version has computed the real program rightly on this phone. */
    val checked: Boolean,
    /** The work between two questions to the Hub. */
    val work: CompareLook = CompareLook(),
    /** The owner pressed Start under the words of this version. */
    val wordsRead: Boolean,
    /** The Hub gave this phone a project's test files. */
    val tests: TestsLook = TestsLook(),
    /** One of them runs at this moment. */
    val testRuns: Boolean = false
)

internal data class HomeScreenCopy(
    val headlineKey: String,
    val sentenceKey: String?,
    val sentenceText: String?,
    val monthCount: Long,
    val lastJobUrl: String?,
    val action: HomeAction,
    val actionKey: String,
    val whenKey: String,
    val whenBatteryPercent: Int,
    val blockedKind: BlockedKind?,
    /** What stands in the sentence of the work: cases and odd ones. The hour of the next day is the screen's to add. */
    val sentenceNumbers: List<Any> = emptyList(),
    /** What this phone works for, with its page on the Hub. */
    val mission: CompareMission? = null,
    val missionUrl: String? = null,
    /** On since before the words of this version: they stand on the screen, with a Start of their own beside Stop. */
    val asksStart: Boolean = false,
    /** The three short lines of what Start means stand on the screen. */
    val card: Boolean = false
)

/** What is left of a wait, for a person: never 0 while it lasts. */
internal fun secondsOf(ms: Long): Int = ((ms + 999) / 1000).coerceIn(1, 600).toInt()

internal object HomeScreen {
    const val DEFAULT_BATTERY_PERCENT = 30
    /** The Hub stopped this version. */
    const val CALLED_BACK = "This version was called back"

    fun effectiveBatteryPercent(ownerBatteryPercent: Int): Int =
        if (ownerBatteryPercent == NO_OWNER_BATTERY_LIMIT) DEFAULT_BATTERY_PERCENT
        else ownerBatteryPercent.coerceIn(0, 100)

    fun whenKey(requireCharging: Boolean): String =
        if (requireCharging) "when_charger_only" else "when_any_charger"

    /** The work between two questions is what a person sees, also while the net is away; heat, the battery and every other no come first. */
    fun atWork(connected: Boolean, state: NodeUiState, reason: String?, serviceActive: Boolean, work: CompareLook): Boolean =
        connected && serviceActive && work.working && when (state) {
            NodeUiState.WAITING, NodeUiState.CHECKING, NodeUiState.SUBMITTED -> reason != SETTLING
            NodeUiState.BLOCKED -> blockedKind(reason).let { it == BlockedKind.NETWORK || it == BlockedKind.AGAIN }
            else -> false
        }
    /** What the counts of the day allow to be said, and nothing more. */
    fun workSentence(work: CompareLook): Pair<String, List<Any>> = when {
        work.find -> "sentence_compare_find" to listOf(work.casesToday)
        work.oddToday > 0 -> "sentence_compare_odd" to listOf(work.casesToday, work.oddToday)
        work.casesToday > 0 -> "sentence_compare" to listOf(work.casesToday)
        else -> "sentence_compare_first" to emptyList()
    }
    /** Why a Node that is on and allowed to work rests; null when the usual words say it. */
    fun restSentence(rest: CompareRest?): String? = when (rest) {
        CompareRest.DAY_LIMIT -> "sentence_rest_limit"
        CompareRest.MISCOUNTS -> "sentence_rest_miscounts"
        CompareRest.REACHED -> "sentence_rest_reached"
        CompareRest.HUB_STOPPED -> "sentence_rest_stopped"
        CompareRest.TROUBLE -> "sentence_rest_trouble"
        CompareRest.OLD_WORDS, CompareRest.NOT_CHECKED, null -> null
    }
    /** The sentences that name the hour at which the next day begins. */
    val withHour = setOf("sentence_rest_limit", "sentence_rest_miscounts")
    /** The shield turns as at work only while units come. */
    fun stageOfWork(sinceUnitMs: Long): StageMode = if (sinceUnitMs in 0 until 20_000) StageMode.WORK else StageMode.SEARCH

    /** The shield's motion for what the engine does (dec:50789). A person who has not connected yet sees it alive, as in the drawing. */
    fun stageOf(connected: Boolean, state: NodeUiState, reason: String?): StageMode = if (!connected) StageMode.SEARCH else when (state) {
        NodeUiState.OFF, NodeUiState.PAUSED -> StageMode.REST
        NodeUiState.WAITING -> if (reason == SETTLING) StageMode.SEARCH else StageMode.LISTEN
        NodeUiState.CHECKING -> StageMode.SEARCH
        NodeUiState.RUNNING -> StageMode.WORK
        NodeUiState.SUBMITTED -> StageMode.DONE
        NodeUiState.BLOCKED -> StageMode.STOPPED
    }

    /** Green: the phone belongs to a Hub account and nothing is asked of its owner, also while it rests. */
    fun lampOf(connected: Boolean, state: NodeUiState, reason: String?, serviceActive: Boolean, lastLookFailed: Boolean = false): Lamp {
        if (!connected) return Lamp.BEFORE
        // While it looks again nothing is known yet: the lamp keeps what the last look found.
        if (state != NodeUiState.BLOCKED) return if (lastLookFailed && serviceActive && state != NodeUiState.RUNNING && state != NodeUiState.SUBMITTED) Lamp.LOST else Lamp.ON
        val kind = blockedKind(reason)
        return when {
            !goesOnByItself(kind, serviceActive) -> Lamp.CHECK
            kind == BlockedKind.NETWORK -> Lamp.LOST
            else -> Lamp.ON
        }
    }

    /** The CPU of today in the largest unit that still says something: key and its numbers. */
    fun cpuWords(usedUs: Long): Pair<String, List<Int>> {
        val seconds = (usedUs.coerceAtLeast(0L) / 1_000_000L).toInt()
        return when {
            seconds == 0 && usedUs > 0 -> "fact_under_second" to emptyList()
            seconds < 60 -> "fact_seconds" to listOf(seconds)
            seconds < 3600 -> "fact_minutes" to listOf(seconds / 60)
            seconds % 3600 < 60 -> "fact_hours_even" to listOf(seconds / 3600)
            else -> "fact_hours" to listOf(seconds / 3600, seconds % 3600 / 60)
        }
    }

    fun actionKey(action: HomeAction): String = when (action) {
        HomeAction.CONNECT -> "action_connect"
        HomeAction.START -> "action_start"
        HomeAction.STOP -> "action_stop"
    }

    /** Closed classification of the blocked reasons stored by the service. */
    fun blockedKind(reason: String?): BlockedKind {
        val r = reason?.lowercase(Locale.ROOT)?.trim().orEmpty()
        if (r.isEmpty()) return BlockedKind.UNKNOWN
        if (r == CALLED_BACK.lowercase(Locale.ROOT)) return BlockedKind.CALLED_BACK
        // The phone's own check: its "timeout" is no missing network and its "memory" is not the owner's limit.
        if (r.startsWith("worker qualification")) return BlockedKind.UNKNOWN
        // The end of a turn is known by its code, not by the words of its stage.
        TurnDiagnostics.code(r)?.let { rc ->
            if (!TurnDiagnostics.looksAgain(rc)) return BlockedKind.UNKNOWN
            return if (r.contains("transport")) BlockedKind.NETWORK else BlockedKind.AGAIN
        }
        return when {
            r.contains("battery") -> BlockedKind.BATTERY
            r.contains("charger") || r.contains("charging") -> BlockedKind.CHARGER
            r.contains("heat") || r.contains("thermal") || r.contains("hot") -> BlockedKind.HEAT
            r.contains("power saver") || r.contains("power_saver") ||
                r.contains("powersave") || r.contains("saver") -> BlockedKind.POWER_SAVER
            r.contains("memory") -> BlockedKind.MEMORY
            r.contains("permission") || r.contains("notification") ||
                r.contains("foreground") || r.contains("not allowed") ||
                r.contains("authority") || r.contains("revoked") ||
                r.contains("consent") -> BlockedKind.PERMISSION
            r.contains("network") || r.contains("transport") ||
                r.contains("connect") || r.contains("offline") ||
                r.contains("timeout") || r.contains("internet") ||
                r.contains("hub") -> BlockedKind.NETWORK
            else -> BlockedKind.UNKNOWN
        }
    }

    fun blockedSentenceKey(kind: BlockedKind): String = when (kind) {
        BlockedKind.BATTERY -> "blocked_battery"
        BlockedKind.CHARGER -> "blocked_charger"
        BlockedKind.HEAT -> "blocked_heat"
        BlockedKind.POWER_SAVER -> "blocked_power_saver"
        BlockedKind.MEMORY -> "blocked_memory"
        BlockedKind.NETWORK -> "blocked_network"
        BlockedKind.PERMISSION -> "blocked_permission"
        BlockedKind.AGAIN -> "blocked_again"
        BlockedKind.CALLED_BACK -> "blocked_called_back"
        BlockedKind.UNKNOWN -> "blocked_unknown"
    }

    /** What a person reads and can do. A runner that has ended does nothing by itself, whatever stopped it: Start goes on. */
    fun blockedSentenceKey(kind: BlockedKind, serviceActive: Boolean): String =
        if (serviceActive || kind == BlockedKind.PERMISSION) blockedSentenceKey(kind) else "blocked_start_again"

    /** "Started." is no word to leave standing under a phone that does not work. */
    fun startMessageHolds(state: NodeUiState): Boolean = state != NodeUiState.BLOCKED

    /** The line in Details: the sentence of the screen, and the code small beside it. */
    fun blockedLine(sentence: String, reason: String?): String =
        TurnDiagnostics.code(reason)?.let { "$sentence ($it)" } ?: sentence

    fun decide(input: HomeScreenInput): HomeScreenCopy {
        val action = when {
            !input.connected -> HomeAction.CONNECT
            input.serviceActive -> HomeAction.STOP
            else -> HomeAction.START
        }
        val lastId = input.lastJobId?.trim()?.takeIf { it.isNotEmpty() }
        val lastUrl = lastId?.let { input.hubOrigin.trimEnd('/') + "/missions/" + it }
        // The mission that this phone works for without rest is one of the month, from the moment the Hub took its first cases.
        val month = input.monthJobs.coerceAtLeast(0L) + if (input.work.workedThisMonth) 1 else 0
        val mission = input.work.mission?.takeIf { input.connected && input.serviceActive && input.state != NodeUiState.RUNNING }
        val kind = if (input.state == NodeUiState.BLOCKED && input.connected) {
            blockedKind(input.blockedReason)
        } else null
        val atWork = atWork(input.connected, input.state, input.blockedReason, input.serviceActive, input.work)
        val workWords = if (atWork) workSentence(input.work) else null
        // PT-PRESS: only where the Hub gives such work, and never both words at once.
        val asksCage = input.wordsRead && input.tests.given && input.tests.on && !input.tests.wordsRead && !input.tests.closed
        val asksStart = input.connected && input.serviceActive && (!input.wordsRead || asksCage) && input.state != NodeUiState.RUNNING
        val testRuns = input.connected && input.serviceActive && input.testRuns
        val decision: Triple<String, String?, String?> = when {
            asksStart -> Triple("headline_new_words", if (asksCage) "sentence_cage" else "sentence_ready", null)
            testRuns -> Triple("headline_working", "sentence_tests", null)
            workWords != null ->
                Triple("headline_testing", workWords.first, null)
            !input.connected ->
                Triple("headline_not_connected", "sentence_not_connected", null)
            input.state == NodeUiState.PAUSED ->
                Triple("headline_stopped", "sentence_stopped", null)
            input.state == NodeUiState.BLOCKED ->
                Triple(if (goesOnByItself(kind ?: BlockedKind.UNKNOWN, input.serviceActive)) "headline_blocked" else "headline_look", blockedSentenceKey(kind ?: BlockedKind.UNKNOWN, input.serviceActive), null)
            input.state == NodeUiState.RUNNING ->
                Triple("headline_working", null, input.activeJobTitle?.trim()?.takeIf { it.isNotEmpty() })
            input.state == NodeUiState.SUBMITTED ->
                Triple("headline_submitted", "sentence_submitted", null)
            input.state == NodeUiState.OFF ->
                Triple("headline_ready", "sentence_ready", null)
            input.state == NodeUiState.CHECKING ->
                Triple("headline_checking", "sentence_checking", null)
            input.state == NodeUiState.WAITING && input.blockedReason == SETTLING ->
                Triple("headline_settling", "sentence_settling", null)
            input.state == NodeUiState.WAITING && input.serviceActive && restSentence(input.work.rest) != null ->
                Triple("headline_can_help", restSentence(input.work.rest), null)
            // Only what this phone has shown: it computed the real program, and AEGIS answered.
            input.checked -> Triple("headline_can_help", "sentence_can_help", null)
            else -> Triple("headline_waiting", "sentence_not_checked", null)
        }
        return HomeScreenCopy(
            headlineKey = decision.first,
            sentenceKey = decision.second,
            sentenceText = decision.third,
            monthCount = month,
            lastJobUrl = lastUrl,
            action = action,
            actionKey = actionKey(action),
            whenKey = whenKey(input.requireCharging),
            whenBatteryPercent = effectiveBatteryPercent(input.ownerBatteryPercent),
            blockedKind = kind,
            sentenceNumbers = workWords?.second.orEmpty(),
            mission = mission,
            missionUrl = mission?.let { input.hubOrigin.trimEnd('/') + it.path },
            asksStart = asksStart,
            // Start is never offered to somebody who has not read the words without the short form of them on the screen.
            card = decision.second == "sentence_ready" || asksStart || (input.connected && action == HomeAction.START && !input.wordsRead)
        )
    }
}

/** Resource lookup keeps the pure keys and the two language files in lockstep at compile time. */
internal fun homeStringRes(key: String): Int = when (key) {
    "headline_not_connected" -> R.string.headline_not_connected
    "sentence_not_connected" -> R.string.sentence_not_connected
    "headline_ready" -> R.string.headline_ready
    "headline_new_words" -> R.string.headline_new_words
    "sentence_ready" -> R.string.sentence_ready
    "sentence_cage" -> R.string.sentence_cage
    "sentence_tests" -> R.string.sentence_tests
    "headline_can_help" -> R.string.headline_can_help
    "sentence_can_help" -> R.string.sentence_can_help
    "headline_waiting" -> R.string.headline_waiting
    "sentence_not_checked" -> R.string.sentence_not_checked
    "headline_checking" -> R.string.headline_checking
    "headline_settling" -> R.string.headline_settling
    "sentence_settling" -> R.string.sentence_settling
    "sentence_checking" -> R.string.sentence_checking
    "headline_working" -> R.string.headline_working
    "headline_testing" -> R.string.headline_testing
    "sentence_compare" -> R.string.sentence_compare
    "sentence_compare_first" -> R.string.sentence_compare_first
    "sentence_compare_odd" -> R.string.sentence_compare_odd
    "sentence_compare_find" -> R.string.sentence_compare_find
    "sentence_rest_limit" -> R.string.sentence_rest_limit
    "sentence_rest_miscounts" -> R.string.sentence_rest_miscounts
    "sentence_rest_reached" -> R.string.sentence_rest_reached
    "sentence_rest_stopped" -> R.string.sentence_rest_stopped
    "sentence_rest_trouble" -> R.string.sentence_rest_trouble
    "headline_submitted" -> R.string.headline_submitted
    "sentence_submitted" -> R.string.sentence_submitted
    "headline_stopped" -> R.string.headline_stopped
    "sentence_stopped" -> R.string.sentence_stopped
    "headline_blocked" -> R.string.headline_blocked
    "headline_look" -> R.string.headline_look
    "fact_seconds" -> R.string.fact_seconds
    "fact_under_second" -> R.string.fact_under_second
    "fact_minutes" -> R.string.fact_minutes
    "fact_hours" -> R.string.fact_hours
    "fact_hours_even" -> R.string.fact_hours_even
    "blocked_battery" -> R.string.blocked_battery
    "blocked_charger" -> R.string.blocked_charger
    "blocked_heat" -> R.string.blocked_heat
    "blocked_power_saver" -> R.string.blocked_power_saver
    "blocked_memory" -> R.string.blocked_memory
    "blocked_network" -> R.string.blocked_network
    "blocked_permission" -> R.string.blocked_permission
    "blocked_again" -> R.string.blocked_again
    "blocked_called_back" -> R.string.blocked_called_back
    "blocked_start_again" -> R.string.blocked_start_again
    "blocked_unknown" -> R.string.blocked_unknown
    "link_mission" -> R.string.link_mission
    "link_last_job" -> R.string.link_last_job
    "when_any_charger" -> R.string.when_any_charger
    "when_charger_only" -> R.string.when_charger_only
    "title_when" -> R.string.title_when
    "title_limits" -> R.string.title_limits
    "title_connection" -> R.string.title_connection
    "title_details" -> R.string.title_details
    "action_connect" -> R.string.action_connect
    "action_start" -> R.string.action_start
    "action_stop" -> R.string.action_stop
    else -> throw IllegalArgumentException("Unknown home string key: $key")
}
