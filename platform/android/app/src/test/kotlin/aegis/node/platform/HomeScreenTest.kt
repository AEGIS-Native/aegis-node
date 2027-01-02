package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

class HomeScreenTest {
    private fun input(
        connected: Boolean = true,
        state: NodeUiState = NodeUiState.WAITING,
        serviceActive: Boolean = true,
        blockedReason: String? = null,
        totalJobs: Long = 0L,
        monthJobs: Long = 0L,
        legacyJobDone: Boolean = false,
        activeJobTitle: String? = null,
        lastJobId: String? = null,
        lastJobTitle: String? = null,
        ownerBatteryPercent: Int = NO_OWNER_BATTERY_LIMIT,
        requireCharging: Boolean = false,
        hubOrigin: String = "https://hub.example",
        checked: Boolean = true,
        work: CompareLook = CompareLook(),
        wordsRead: Boolean = true,
        tests: TestsLook = TestsLook(),
        testRuns: Boolean = false
    ) = HomeScreenInput(
        connected = connected,
        state = state,
        serviceActive = serviceActive,
        blockedReason = blockedReason,
        totalJobs = totalJobs,
        monthJobs = monthJobs,
        legacyJobDone = legacyJobDone,
        activeJobTitle = activeJobTitle,
        lastJobId = lastJobId,
        lastJobTitle = lastJobTitle,
        ownerBatteryPercent = ownerBatteryPercent,
        requireCharging = requireCharging,
        hubOrigin = hubOrigin,
        checked = checked,
        work = work,
        wordsRead = wordsRead,
        tests = tests,
        testRuns = testRuns
    )

    @Test fun aNodeThatIsOnSinceBeforeTheseWordsShowsThemWithAStart() {
        for ((state, reason) in listOf(NodeUiState.WAITING to null, NodeUiState.CHECKING to null, NodeUiState.BLOCKED to "heat")) {
            val c = HomeScreen.decide(input(state = state, blockedReason = reason, wordsRead = false))
            assertTrue(c.asksStart); assertEquals("headline_new_words", c.headlineKey); assertEquals("sentence_ready", c.sentenceKey); assertEquals("Stop stays", HomeAction.STOP, c.action)
        }
        assertFalse("read", HomeScreen.decide(input(wordsRead = true)).asksStart); assertFalse("its button is Start already", HomeScreen.decide(input(serviceActive = false, wordsRead = false)).asksStart)
        assertFalse("a mission is not spoken over", HomeScreen.decide(input(state = NodeUiState.RUNNING, activeJobTitle = "Fence", wordsRead = false)).asksStart)
        assertFalse(HomeScreen.decide(input(connected = false, wordsRead = false)).asksStart)
    }

    /** PT-ONE-YES: files that the Hub gives ask the owner nothing more; only a run is said. */
    @Test fun testFilesAskTheOwnerNothing() {
        val given = TestsLook(given = true, project = "Org/open", files = 20)
        assertFalse(HomeScreen.decide(input(state = NodeUiState.WAITING, tests = given)).asksStart)
        val runs = HomeScreen.decide(input(state = NodeUiState.WAITING, tests = given, testRuns = true)); assertEquals("headline_working" to "sentence_tests", runs.headlineKey to runs.sentenceKey)
        assertFalse("a Node that is off runs nothing", HomeScreen.decide(input(serviceActive = false, testRuns = true, tests = given)).sentenceKey == "sentence_tests")
    }

    @Test fun theMissionOfTestFilesIsLinkedOnceTheyRun() {
        val m = CompareMission("MSN-000230", "Do the tests pass here?", "/missions/goal-1")
        val given = TestsLook(given = true, mission = m, project = "Org/open", files = 20)
        assertNull("nothing ran yet", HomeScreen.decide(input(state = NodeUiState.WAITING, tests = given)).mission)
        assertEquals(m, HomeScreen.decide(input(state = NodeUiState.WAITING, tests = given.copy(run = 3))).mission)
        assertEquals(m, HomeScreen.decide(input(state = NodeUiState.WAITING, tests = given, testRuns = true)).mission)
        assertNull("a Node that is off names none", HomeScreen.decide(input(serviceActive = false, tests = given.copy(run = 3))).mission)
    }

    @Test fun theMissionIsNamedAndCountsAsOne() {
        val m = CompareMission("MSN-000123", "Same answer?", "/missions/goal-1"); val work = CompareLook(working = true, casesToday = 32, mission = m, workedThisMonth = true)
        val c = HomeScreen.decide(input(work = work, monthJobs = 2)); assertEquals(m, c.mission); assertEquals("https://hub.example/missions/goal-1", c.missionUrl); assertEquals(3L, c.monthCount)
        assertEquals("named while it rests too", m, HomeScreen.decide(input(state = NodeUiState.BLOCKED, blockedReason = "heat", work = work)).mission)
        assertNull("a job of its own names itself", HomeScreen.decide(input(state = NodeUiState.RUNNING, activeJobTitle = "Fence", work = work)).mission)
        assertNull(HomeScreen.decide(input(serviceActive = false, work = work)).mission); assertNull(HomeScreen.decide(input(work = CompareLook(working = true))).missionUrl)
        assertEquals("Stop takes nothing away from the month", 1L, HomeScreen.decide(input(serviceActive = false, work = CompareLook(workedThisMonth = true))).monthCount)
        assertEquals("named, and no case of ours taken yet", 0L, HomeScreen.decide(input(work = work.copy(workedThisMonth = false))).monthCount)
    }

    @Test fun theShortWordsStandWhereStartIsOfferedToSomebodyWhoHasNotReadThem() {
        assertTrue(HomeScreen.decide(input(state = NodeUiState.OFF, serviceActive = false)).card)
        assertTrue(HomeScreen.decide(input(state = NodeUiState.PAUSED, serviceActive = false, wordsRead = false)).card)
        assertTrue(HomeScreen.decide(input(state = NodeUiState.BLOCKED, blockedReason = "heat", serviceActive = false, wordsRead = false)).card)
        assertTrue(HomeScreen.decide(input(state = NodeUiState.WAITING, wordsRead = false)).card)
        assertFalse(HomeScreen.decide(input(state = NodeUiState.PAUSED, serviceActive = false, wordsRead = true)).card)
        assertFalse(HomeScreen.decide(input(state = NodeUiState.WAITING, wordsRead = true)).card)
    }

    @Test fun theWorkIsSeenBeforeEveryRestButNeverBeforeALimit() {
        val work = CompareLook(working = true, casesToday = 48_210)
        for ((state, reason) in listOf(NodeUiState.WAITING to null, NodeUiState.CHECKING to null, NodeUiState.BLOCKED to "Hub transport timeout")) {
            val c = HomeScreen.decide(input(state = state, blockedReason = reason, work = work))
            assertEquals("$state", "headline_testing", c.headlineKey); assertEquals("sentence_compare", c.sentenceKey); assertEquals(listOf<Any>(48_210L), c.sentenceNumbers); assertEquals(HomeAction.STOP, c.action)
        }
        for (reason in listOf("heat", "battery", "charger", "memory", "power saver", HomeScreen.CALLED_BACK))
            assertTrue(reason, HomeScreen.decide(input(state = NodeUiState.BLOCKED, blockedReason = reason, work = work)).sentenceKey!!.startsWith("blocked_"))
        assertEquals("sentence_settling", HomeScreen.decide(input(state = NodeUiState.WAITING, blockedReason = SETTLING, work = work)).sentenceKey)
        assertEquals("sentence_stopped", HomeScreen.decide(input(state = NodeUiState.PAUSED, serviceActive = false, work = work)).sentenceKey)
        assertEquals("a mission of its own comes first", "Fence", HomeScreen.decide(input(state = NodeUiState.RUNNING, activeJobTitle = "Fence", work = work)).sentenceText)
        assertFalse(HomeScreen.atWork(true, NodeUiState.WAITING, null, false, work))
    }
    @Test fun allAgreeIsSaidOnlyWhenItIsTrue() {
        fun key(l: CompareLook) = HomeScreen.workSentence(l.copy(working = true))
        assertEquals("sentence_compare_first" to emptyList<Any>(), key(CompareLook()))
        assertEquals("sentence_compare_odd" to listOf<Any>(32L, 2), key(CompareLook(casesToday = 32, oddToday = 2)))
        assertEquals("sentence_compare_find" to listOf<Any>(32L), key(CompareLook(casesToday = 32, oddToday = 2, find = true)))
    }
    @Test fun aRestSaysWhy() {
        for ((rest, sentence) in listOf(CompareRest.DAY_LIMIT to "sentence_rest_limit", CompareRest.MISCOUNTS to "sentence_rest_miscounts", CompareRest.REACHED to "sentence_rest_reached",
            CompareRest.HUB_STOPPED to "sentence_rest_stopped", CompareRest.TROUBLE to "sentence_rest_trouble", CompareRest.OLD_WORDS to "sentence_can_help", null to "sentence_can_help"))
            assertEquals(sentence, HomeScreen.decide(input(state = NodeUiState.WAITING, work = CompareLook(rest = rest))).sentenceKey)
        assertEquals("sentence_not_checked", HomeScreen.decide(input(state = NodeUiState.WAITING, checked = false, work = CompareLook(rest = CompareRest.NOT_CHECKED))).sentenceKey)
        assertEquals(StageMode.WORK, HomeScreen.stageOfWork(19_999)); assertEquals(StageMode.SEARCH, HomeScreen.stageOfWork(20_000)); assertEquals(StageMode.SEARCH, HomeScreen.stageOfWork(-1))
    }

    @Test fun notConnectedLeadsToConnect() {
        val copy = HomeScreen.decide(input(connected = false, state = NodeUiState.OFF, serviceActive = false))
        assertEquals("headline_not_connected", copy.headlineKey)
        assertEquals("sentence_not_connected", copy.sentenceKey)
        assertEquals(HomeAction.CONNECT, copy.action)
        assertEquals("action_connect", copy.actionKey)
        assertNull(copy.blockedKind)
        // Connect wins even if a stale running flag is present.
        assertEquals(HomeAction.CONNECT,
            HomeScreen.decide(input(connected = false, state = NodeUiState.RUNNING, serviceActive = true)).action)
    }

    @Test fun everyStateHasItsWords() {
        val ready = HomeScreen.decide(input(state = NodeUiState.OFF, serviceActive = false))
        assertEquals("headline_ready", ready.headlineKey)
        assertEquals("sentence_ready", ready.sentenceKey)
        assertEquals(HomeAction.START, ready.action)

        val stopped = HomeScreen.decide(input(state = NodeUiState.PAUSED, serviceActive = false))
        assertEquals("headline_stopped", stopped.headlineKey)
        assertEquals("sentence_stopped", stopped.sentenceKey)
        assertEquals(HomeAction.START, stopped.action)

        val submitted = HomeScreen.decide(input(state = NodeUiState.SUBMITTED, totalJobs = 1L, monthJobs = 1L))
        assertEquals("headline_submitted", submitted.headlineKey)
        assertEquals("sentence_submitted", submitted.sentenceKey)
        assertEquals(HomeAction.STOP, submitted.action)

        val working = HomeScreen.decide(input(state = NodeUiState.RUNNING, activeJobTitle = "  Paint the fence  "))
        assertEquals("headline_working", working.headlineKey)
        assertNull(working.sentenceKey)
        assertEquals("Paint the fence", working.sentenceText)
        assertEquals(HomeAction.STOP, working.action)

        val workingUnknownTitle = HomeScreen.decide(input(state = NodeUiState.RUNNING, activeJobTitle = "   "))
        assertEquals("headline_working", workingUnknownTitle.headlineKey)
        assertNull(workingUnknownTitle.sentenceText)

        // It says that it can compute only after it has; earlier missions are no proof for this version.
        for (total in listOf(0L, 1L, 7L)) {
            val can = HomeScreen.decide(input(state = NodeUiState.WAITING, totalJobs = total))
            assertEquals("headline_can_help" to "sentence_can_help", can.headlineKey to can.sentenceKey)
            val notYet = HomeScreen.decide(input(state = NodeUiState.WAITING, totalJobs = total, checked = false))
            assertEquals("headline_waiting" to "sentence_not_checked", notYet.headlineKey to notYet.sentenceKey)
        }
    }

    @Test fun checkingHasItsOwnWords() {
        for (total in listOf(0L, 1L, 7L)) {
            val checking = HomeScreen.decide(input(state = NodeUiState.CHECKING, totalJobs = total, monthJobs = total))
            assertEquals("headline_checking", checking.headlineKey)
            assertEquals("sentence_checking", checking.sentenceKey)
        }
        // CHECKING is a short check, never the waiting/resting headline.
        assertFalse(HomeScreen.decide(input(state = NodeUiState.CHECKING)).headlineKey == "headline_can_help")
    }

    @Test fun stagePillFollowsState() {
    }

    @Test fun aFailedCheckIsNeverBlamedOnTheNetwork() {
        for (code in 1..19) for (phase in 0..3) {
            val text = WorkerQualificationDiagnostic.parse(code, 0, phase)!!.text() + "; existing data preserved"
            assertEquals(text, BlockedKind.UNKNOWN, HomeScreen.blockedKind(text))
        }
    }

    @Test fun everyBlockedReasonHasWords() {
        val cases = mapOf(
            "battery" to BlockedKind.BATTERY,
            "low battery" to BlockedKind.BATTERY,
            "charger" to BlockedKind.CHARGER,
            "not charging" to BlockedKind.CHARGER,
            "heat" to BlockedKind.HEAT,
            "thermal restricted" to BlockedKind.HEAT,
            "power saver" to BlockedKind.POWER_SAVER,
            "power_saver" to BlockedKind.POWER_SAVER,
            "memory" to BlockedKind.MEMORY,
            "low memory" to BlockedKind.MEMORY,
            "network" to BlockedKind.NETWORK,
            "offline" to BlockedKind.NETWORK,
            "timeout" to BlockedKind.NETWORK,
            "permission" to BlockedKind.PERMISSION,
            "Foreground start refused by Android" to BlockedKind.PERMISSION,
            "Foreground service or notification unavailable" to BlockedKind.PERMISSION,
            "unavailable" to BlockedKind.UNKNOWN,
            "Previous worker still stopping" to BlockedKind.UNKNOWN,
            "Service not running; Start to resume" to BlockedKind.UNKNOWN,
            "" to BlockedKind.UNKNOWN
        )
        for ((reason, kind) in cases) {
            assertEquals(reason, kind, HomeScreen.blockedKind(reason))
            val copy = HomeScreen.decide(input(state = NodeUiState.BLOCKED, blockedReason = reason))
            assertEquals(if (kind == BlockedKind.PERMISSION || kind == BlockedKind.UNKNOWN) "headline_look" else "headline_blocked", copy.headlineKey)
            assertEquals(kind, copy.blockedKind)
            assertEquals(HomeScreen.blockedSentenceKey(kind), copy.sentenceKey)
            assertNotNull(copy.sentenceKey)
        }
        assertEquals("blocked_battery", HomeScreen.blockedSentenceKey(BlockedKind.BATTERY))
        assertEquals("blocked_charger", HomeScreen.blockedSentenceKey(BlockedKind.CHARGER))
        assertEquals("blocked_heat", HomeScreen.blockedSentenceKey(BlockedKind.HEAT))
        assertEquals("blocked_power_saver", HomeScreen.blockedSentenceKey(BlockedKind.POWER_SAVER))
        assertEquals("blocked_memory", HomeScreen.blockedSentenceKey(BlockedKind.MEMORY))
        assertEquals("blocked_network", HomeScreen.blockedSentenceKey(BlockedKind.NETWORK))
        assertEquals("blocked_permission", HomeScreen.blockedSentenceKey(BlockedKind.PERMISSION))
        assertEquals("blocked_unknown", HomeScreen.blockedSentenceKey(BlockedKind.UNKNOWN))

        // Null reason still has the unknown sentence; not connected overrides blocked.
        val nullReason = HomeScreen.decide(input(state = NodeUiState.BLOCKED, blockedReason = null))
        assertEquals("blocked_unknown", nullReason.sentenceKey)
        val disconnected = HomeScreen.decide(input(connected = false, state = NodeUiState.BLOCKED, blockedReason = "battery"))
        assertEquals("headline_not_connected", disconnected.headlineKey)
        assertNull(disconnected.blockedKind)
    }

    @Test fun aBlockedPhoneSaysWhatHappensNext() {
        val day = TurnDiagnostics.failure(-15, null)
        val active = HomeScreen.decide(input(state = NodeUiState.BLOCKED, blockedReason = day, serviceActive = true))
        assertEquals("blocked_again", active.sentenceKey)
        // The runner has ended: nothing goes on by itself, and the button says Start.
        for (reason in listOf(day, "low battery", "network", TurnDiagnostics.failure(-46, null))) {
            val ended = HomeScreen.decide(input(state = NodeUiState.BLOCKED, blockedReason = reason, serviceActive = false))
            assertEquals(reason, "blocked_start_again", ended.sentenceKey)
            assertEquals(HomeAction.START, ended.action)
        }
        assertEquals("blocked_network", HomeScreen.decide(input(state = NodeUiState.BLOCKED, serviceActive = true,
            blockedReason = TurnDiagnostics.failure(-12, "Hub node status transport"))).sentenceKey)
        // "Started." does not stand under a phone that does not work, and no English stage name in its line.
        assertFalse(HomeScreen.startMessageHolds(NodeUiState.BLOCKED))
        assertTrue(HomeScreen.startMessageHolds(NodeUiState.WAITING))
        assertEquals("Sentence. (-15)", HomeScreen.blockedLine("Sentence.", day))
        assertEquals("Sentence.", HomeScreen.blockedLine("Sentence.", "low battery"))
    }

    @Test fun actionFollowsConnectionAndService() {
        assertEquals(HomeAction.STOP,
            HomeScreen.decide(input(connected = true, state = NodeUiState.WAITING, serviceActive = true)).action)
        assertEquals(HomeAction.START,
            HomeScreen.decide(input(connected = true, state = NodeUiState.WAITING, serviceActive = false)).action)
        assertEquals(HomeAction.STOP,
            HomeScreen.decide(input(connected = true, state = NodeUiState.BLOCKED, blockedReason = "battery", serviceActive = true)).action)
        assertEquals(HomeAction.START,
            HomeScreen.decide(input(connected = true, state = NodeUiState.BLOCKED, blockedReason = "battery", serviceActive = false)).action)
        assertEquals("action_connect", HomeScreen.actionKey(HomeAction.CONNECT))
        assertEquals("action_start", HomeScreen.actionKey(HomeAction.START))
        assertEquals("action_stop", HomeScreen.actionKey(HomeAction.STOP))
    }

    @Test fun theMonthsCountIsNeverBelowZero() {
        for (n in listOf(0L, 1L, 12L)) assertEquals(n, HomeScreen.decide(input(monthJobs = n)).monthCount)
        assertEquals(0L, HomeScreen.decide(input(monthJobs = -3L)).monthCount)
    }

    @Test fun theLampIsGreenWhileNothingIsAskedOfTheOwner() {
        fun lamp(state: NodeUiState, reason: String? = null, active: Boolean = true) = HomeScreen.lampOf(true, state, reason, active)
        NodeUiState.values().forEach { assertEquals(Lamp.BEFORE, HomeScreen.lampOf(false, it, "heat", true)) }
        NodeUiState.values().filter { it != NodeUiState.BLOCKED }.forEach { assertEquals(Lamp.ON, lamp(it, null, false)) }
        for (reason in listOf("heat", "battery", "charger", "power saver", "memory")) assertEquals(reason, Lamp.ON, lamp(NodeUiState.BLOCKED, reason))
        assertEquals(Lamp.LOST, lamp(NodeUiState.BLOCKED, "network"))
        // It looks again after a look without an answer: not green before the Hub has answered.
        for (state in listOf(NodeUiState.CHECKING, NodeUiState.WAITING)) assertEquals(Lamp.LOST, HomeScreen.lampOf(true, state, null, true, lastLookFailed = true))
        for (state in listOf(NodeUiState.RUNNING, NodeUiState.SUBMITTED)) assertEquals(Lamp.ON, HomeScreen.lampOf(true, state, null, true, lastLookFailed = true))
        assertEquals(Lamp.ON, HomeScreen.lampOf(true, NodeUiState.PAUSED, null, false, lastLookFailed = true))
        assertEquals(Lamp.CHECK, HomeScreen.lampOf(true, NodeUiState.BLOCKED, "permission", true, lastLookFailed = true))
        assertEquals(Lamp.CHECK, lamp(NodeUiState.BLOCKED, "permission"))
        assertEquals(Lamp.CHECK, lamp(NodeUiState.BLOCKED, null))
        for (reason in listOf("heat", "network")) assertEquals(reason, Lamp.CHECK, lamp(NodeUiState.BLOCKED, reason, active = false))
    }

    @Test fun cpuOfTheDayInItsOwnUnit() {
        assertEquals("fact_seconds" to listOf(0), HomeScreen.cpuWords(-1L))
        assertEquals("fact_seconds" to listOf(59), HomeScreen.cpuWords(59_999_999L))
        assertEquals("fact_under_second" to emptyList<Int>(), HomeScreen.cpuWords(200_000L))
        assertEquals("fact_minutes" to listOf(1), HomeScreen.cpuWords(60_000_000L))
        assertEquals("fact_minutes" to listOf(59), HomeScreen.cpuWords(3_599_000_000L))
        assertEquals("fact_hours" to listOf(1, 5), HomeScreen.cpuWords(3_900_000_000L))
        assertEquals("fact_hours_even" to listOf(24), HomeScreen.cpuWords(86_400_000_000L))
        assertEquals("fact_hours_even" to listOf(1), HomeScreen.cpuWords(3_659_000_000L))
    }

    @Test fun theSlidersReachEveryStepAndKeepWhatTheySay() {
        for (i in 0..SettingsScale.BATTERY_STEPS) assertEquals(i, SettingsScale.batteryStep(SettingsScale.battery(i)))
        assertEquals(20 to 90, SettingsScale.battery(0) to SettingsScale.battery(SettingsScale.BATTERY_STEPS))
        for (i in 0..SettingsScale.CPU_STEPS) assertEquals(i, SettingsScale.cpuStep(SettingsScale.cpuMinutes(i)))
        assertEquals(60, SettingsScale.cpuMinutes(0))
        assertNull(SettingsScale.cpuMinutes(SettingsScale.CPU_STEPS))
        // Without a limit of the owner's the built-in 30 percent holds, and the slider stands there.
        assertEquals(30, SettingsScale.battery(SettingsScale.batteryStep(SettingsDraft(batteryCap = false).effectiveBatteryPercent())))
        assertEquals(0 to 0, SettingsScale.batteryStep(0) to SettingsScale.cpuStep(0))
        assertEquals(SettingsScale.BATTERY_STEPS to SettingsScale.CPU_STEPS - 1, SettingsScale.batteryStep(100) to SettingsScale.cpuStep(1440))
        assertTrue(SettingsDraft.recommended(4096L).isRecommended(4096L))
        assertFalse(SettingsDraft.recommended(4096L).copy(chargingOnly = true).isRecommended(4096L))
    }

    private fun history(first: Long) = (first until first + 20).map {
        NodeTerminalEvent(it, if (it % 2 == 0L) "checked" else "check", NodeTerminalLevel.INFO, "ok")
    }

    // Negative control from f6c098e4fa, StepRunningView.renderHappened with no card.
    private fun previous(events: List<NodeTerminalEvent>) = Happened.latest(events).take(2)

    @Test fun runningCanScrollPastFourAndCatchUpAtTheTop() {
        val before = Happened.running(history(1), null, 0)
        val after = history(2)
        val expected = (21L downTo 2L).toList()
        assertFalse(previous(after).map { it.timestampMs } == expected)
        assertEquals(expected, Happened.running(after, before, 0).map { it.timestampMs })
        assertEquals(2, Happened.running(after.take(2), null, 0).size)
    }

    @Test fun readingOlderEventsHoldsTheSameRowsEvenAcrossEviction() {
        val before = history(1)
        val after = history(2)
        assertFalse(previous(before) == previous(after))
        val shown = Happened.running(before, null, 0)
        assertEquals(shown, Happened.running(after, shown, 1))
        assertEquals(shown, Happened.running(history(50), shown, 500))
    }

    @Test fun oneRowNeverCostsTheLastControlRow() {
        // API 34, 720x1480, scale 1.3. Stop bottom, then log height with margin.
        for ((stop, log) in listOf(1384 to 66, 1386 to 69, 1430 to 70, 1316 to 69)) {
            val free = 1432 - 24 - (stop + 10 + 96)
            val mode = Happened.placement(free, log, 0, log)
            assertFalse(mode == Happened.Placement.INLINE)
            val saved = if (mode == Happened.Placement.COMPACT_DETAILS) 68 else 0
            assertTrue(free + log + saved >= 0)
            assertEquals(mode, Happened.placement(free + log + saved, 0, saved, log))
        }
        assertEquals(Happened.Placement.INLINE, Happened.placement(0, 66, 0, 66))
        assertEquals(Happened.Placement.DETAILS, Happened.placement(-1, 66, 0, 66))
    }

    @Test fun whatHappenedIsToldInAPersonsWords() {
        fun e(at: Long, tag: String, words: String = "x") = NodeTerminalEvent(at, tag, NodeTerminalLevel.INFO, words)
        val log = listOf(e(1, "started"), e(2, "resting"), e(3, "check"), e(4, "resting"), e(5, "check"), e(6, "working"), e(7, "done"), e(8, "resting"), e(9, "blocked", "heat"))
        assertEquals(listOf(9L to "happened_hot", 7L to "happened_done", 6L to "happened_got"), Happened.latest(log).map { it.timestampMs to it.key })
        assertEquals(listOf(5L to "happened_looked", 1L to "happened_started"), Happened.latest(log.take(5)).map { it.timestampMs to it.key })
        assertEquals("happened_offline", Happened.keyOf(e(1, "blocked", "network")))
        assertEquals("happened_rested", Happened.keyOf(e(1, "blocked", "memory")))
        assertEquals("happened_rested", Happened.keyOf(e(1, "blocked", TurnDiagnostics.failure(-15, null))))
        // What waits for its owner does not say that it only rests.
        for (words in listOf("permission", "local limits", "Android refused the start")) assertEquals(words, "happened_ended", Happened.keyOf(e(1, "blocked", words)))
        for (words in listOf("heat", "network", "x")) assertEquals(words, "happened_ended", Happened.keyOf(e(1, "ended", words)))
        assertEquals("happened_stopped", Happened.keyOf(e(1, "stopped")))
        assertTrue(Happened.latest(emptyList()).isEmpty())
        val lost = listOf(e(1, "started"), e(2, "check"), e(3, "blocked", "network"))
        assertTrue(Happened.lastLookFailed(lost))
        assertTrue(Happened.lastLookFailed(lost + e(4, "check")))
        assertTrue(Happened.lastLookFailed(lost + e(4, "resting", "next look in 1 min") + e(5, "check")))
        assertFalse(Happened.lastLookFailed(lost + e(4, "check") + e(5, "resting", "no job, next report in 5 min")))
        assertFalse(Happened.lastLookFailed(lost + e(4, "blocked", "heat")))
        assertFalse(Happened.lastLookFailed(emptyList()))
    }

    @Test fun lastJobLinkUsesHubOriginAndJobId() {
        val linked = HomeScreen.decide(input(lastJobId = " iss_123 ", lastJobTitle = "Tidy the shed"))
        assertEquals("https://hub.example/missions/iss_123", linked.lastJobUrl)
        val slash = HomeScreen.decide(input(lastJobId = "iss_9", hubOrigin = "https://hub.example///"))
        assertEquals("https://hub.example/missions/iss_9", slash.lastJobUrl)
        assertNull(HomeScreen.decide(input(lastJobId = null)).lastJobUrl)
        assertNull(HomeScreen.decide(input(lastJobId = "   ")).lastJobUrl)
    }

    @Test fun whenSentenceUsesOwnerBatteryOrBuiltIn30AndChargerSwitch() {
        val off = HomeScreen.decide(input(ownerBatteryPercent = NO_OWNER_BATTERY_LIMIT, requireCharging = false))
        assertEquals("when_any_charger", off.whenKey)
        assertEquals(30, off.whenBatteryPercent)

        val owner = HomeScreen.decide(input(ownerBatteryPercent = 55, requireCharging = false))
        assertEquals("when_any_charger", owner.whenKey)
        assertEquals(55, owner.whenBatteryPercent)

        val chargerOnly = HomeScreen.decide(input(ownerBatteryPercent = NO_OWNER_BATTERY_LIMIT, requireCharging = true))
        assertEquals("when_charger_only", chargerOnly.whenKey)
        assertEquals(30, chargerOnly.whenBatteryPercent)

        assertEquals(30, HomeScreen.effectiveBatteryPercent(NO_OWNER_BATTERY_LIMIT))
        assertEquals(100, HomeScreen.effectiveBatteryPercent(150))
        assertEquals(0, HomeScreen.effectiveBatteryPercent(-5))
        assertEquals("when_charger_only", HomeScreen.whenKey(true))
        assertEquals("when_any_charger", HomeScreen.whenKey(false))
    }

    @Test fun safetyRestrictionReasonNamesEachClosedReason() {
        val policy = BackgroundPolicy(1, 40, true, false, 1024L)
        val safe = AndroidResourceSample(1000, 80, true, true, false, 2048, false)
        assertEquals("", safetyRestrictionReason(policy, safe, 1001))
        val unsetPolicy = policy.copy(minimumBattery = NO_OWNER_BATTERY_LIMIT, requireCharging = false)
        assertEquals("", safetyRestrictionReason(unsetPolicy, safe, 1001))

        assertEquals("unavailable", safetyRestrictionReason(policy, null, 1001))
        assertEquals("unavailable", safetyRestrictionReason(policy, safe, 6000))
        assertEquals("unavailable", safetyRestrictionReason(policy, safe, 999))
        assertEquals("unavailable", safetyRestrictionReason(policy.copy(generation = 0), safe, 1001))
        assertEquals("unavailable", safetyRestrictionReason(policy.copy(minimumBattery = -2), safe, 1001))
        assertEquals("unavailable", safetyRestrictionReason(policy.copy(minimumFreeMemory = 0L), safe, 1001))
        assertEquals("unavailable", safetyRestrictionReason(policy, safe.copy(batteryPercent = 101), 1001))

        assertEquals("battery", safetyRestrictionReason(policy, safe.copy(batterySafe = false), 1001))
        assertEquals("battery", safetyRestrictionReason(policy.copy(requireCharging = false),
            safe.copy(charging = false, batteryPercent = 20, batterySafe = true), 1001))
        assertEquals("battery", safetyRestrictionReason(policy.copy(requireCharging = false),
            safe.copy(charging = false, batteryPercent = 39, batterySafe = true), 1001))
        assertEquals("charger", safetyRestrictionReason(policy.copy(minimumBattery = 40),
            safe.copy(charging = false, batteryPercent = 50, batterySafe = true), 1001))
        assertEquals("heat", safetyRestrictionReason(unsetPolicy, safe.copy(thermalSafe = false), 1001))
        assertEquals("power saver", safetyRestrictionReason(unsetPolicy, safe.copy(powerSaveMode = true), 1001))
        assertEquals("", safetyRestrictionReason(unsetPolicy.copy(allowPowerSaver = true),
            safe.copy(powerSaveMode = true), 1001))
        assertEquals("memory", safetyRestrictionReason(unsetPolicy, safe.copy(lowMemory = true), 1001))
        assertEquals("memory", safetyRestrictionReason(unsetPolicy,
            safe.copy(availableMemoryBytes = 1023L), 1001))
    }
}

class JobHistoryTest {
    private val utc = ZoneId.of("UTC")
    private val jan31 = Instant.parse("2026-01-31T23:30:00Z").toEpochMilli()
    private val feb1 = Instant.parse("2026-02-01T00:30:00Z").toEpochMilli()
    private val mar1 = Instant.parse("2026-03-01T00:00:00Z").toEpochMilli()

    @Test fun calendarMonthRollsOverAndTotalKeepsCounting() {
        val first = JobCounter.recordJob(JobHistory(), jan31, " iss_1 ", " First job ", utc)
        assertEquals(1L, first.total)
        assertEquals("2026-01", first.monthKey)
        assertEquals(1L, first.monthCount)
        assertEquals("iss_1", first.lastJobId)
        assertEquals("First job", first.lastJobTitle)

        val second = JobCounter.recordJob(first, jan31 + 1000L, "iss_2", "Second job", utc)
        assertEquals(2L, second.total)
        assertEquals("2026-01", second.monthKey)
        assertEquals(2L, second.monthCount)
        assertEquals("iss_2", second.lastJobId)
        assertEquals("Second job", second.lastJobTitle)

        // New month starts its count at 1 while total keeps both prior jobs.
        val rolled = JobCounter.recordJob(second, feb1, "iss_3", null, utc)
        assertEquals(3L, rolled.total)
        assertEquals("2026-02", rolled.monthKey)
        assertEquals(1L, rolled.monthCount)
        assertEquals("iss_3", rolled.lastJobId)
        assertNull(rolled.lastJobTitle)

        // Reading an old month after the clock moved on shows zero for the current month.
        assertEquals(0L, JobCounter.monthCount(second, feb1, utc))
        assertEquals(1L, JobCounter.monthCount(rolled, feb1, utc))
        assertEquals("2026-03", JobCounter.monthKey(mar1, utc))
        assertEquals(0L, JobCounter.monthCount(rolled, mar1, utc))
    }

    @Test fun missingJobIdKeepsLastKnownJob() {
        val base = JobHistory(total = 4L, monthKey = "2026-01", monthCount = 4L,
            lastJobId = "iss_old", lastJobTitle = "Old title")
        val next = JobCounter.recordJob(base, jan31, "   ", "ignored", utc)
        assertEquals(5L, next.total)
        assertEquals(5L, next.monthCount)
        assertEquals("iss_old", next.lastJobId)
        assertEquals("Old title", next.lastJobTitle)
    }
}
