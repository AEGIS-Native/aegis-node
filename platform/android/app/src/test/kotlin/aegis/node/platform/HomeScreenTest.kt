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
        hubOrigin: String = "https://hub.example"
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
        hubOrigin = hubOrigin
    )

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

        val first = HomeScreen.decide(input(state = NodeUiState.WAITING, totalJobs = 0L))
        assertEquals("headline_waiting_first", first.headlineKey)
        assertEquals("sentence_waiting_first", first.sentenceKey)

        val one = HomeScreen.decide(input(state = NodeUiState.WAITING, totalJobs = 1L))
        assertEquals("headline_waiting_one", one.headlineKey)
        assertEquals("sentence_waiting_again", one.sentenceKey)

        val many = HomeScreen.decide(input(state = NodeUiState.WAITING, totalJobs = 7L))
        assertEquals("headline_waiting_more", many.headlineKey)
        assertEquals("sentence_waiting_again", many.sentenceKey)
    }

    @Test fun checkingHasItsOwnWords() {
        for (total in listOf(0L, 1L, 7L)) {
            val checking = HomeScreen.decide(input(state = NodeUiState.CHECKING, totalJobs = total, monthJobs = total))
            assertEquals("headline_checking", checking.headlineKey)
            assertEquals("sentence_checking", checking.sentenceKey)
        }
        // CHECKING is a short check, never the waiting/resting headline.
        assertFalse(HomeScreen.decide(input(state = NodeUiState.CHECKING)).headlineKey == "headline_waiting_more")
    }

    @Test fun stagePillFollowsState() {
        assertEquals("stage_pill_off", HomeScreen.stagePillKey(NodeUiState.OFF))
        assertEquals("headline_waiting_more", HomeScreen.stagePillKey(NodeUiState.WAITING))
        assertEquals("headline_checking", HomeScreen.stagePillKey(NodeUiState.CHECKING))
        assertEquals("headline_working", HomeScreen.stagePillKey(NodeUiState.RUNNING))
        assertEquals("headline_submitted", HomeScreen.stagePillKey(NodeUiState.SUBMITTED))
        assertEquals("headline_stopped", HomeScreen.stagePillKey(NodeUiState.PAUSED))
        assertEquals("headline_blocked", HomeScreen.stagePillKey(NodeUiState.BLOCKED))
    }

    @Test fun updatedAppWithPriorJobRestsNeverFirstJob() {
        // Old build stored missions_today > 0 without jobs_total: total 0, legacy marker true.
        val migrated = HomeScreen.decide(input(totalJobs = 0L, legacyJobDone = true))
        assertEquals("headline_waiting_more", migrated.headlineKey)
        assertEquals("sentence_waiting_again", migrated.sentenceKey)
        assertFalse(migrated.headlineKey == "headline_waiting_first")
        // After the first job under the new build total is 1, but a prior job still existed.
        val migratedAfterOne = HomeScreen.decide(input(totalJobs = 1L, legacyJobDone = true))
        assertEquals("headline_waiting_more", migratedAfterOne.headlineKey)
        // Without the legacy marker, a single job is "First job done".
        val freshOne = HomeScreen.decide(input(totalJobs = 1L, legacyJobDone = false))
        assertEquals("headline_waiting_one", freshOne.headlineKey)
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
            assertEquals("headline_blocked", copy.headlineKey)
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
        assertEquals("low battery", HomeScreen.blockedLine("Sentence.", "low battery"))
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

    @Test fun monthLineDistinguishesOneFromMany() {
        val one = HomeScreen.decide(input(monthJobs = 1L))
        assertEquals("month_jobs_one", one.monthKey)
        assertEquals(1L, one.monthCount)
        for (n in listOf(0L, 2L, 12L)) {
            val other = HomeScreen.decide(input(monthJobs = n))
            assertEquals("month_jobs_other", other.monthKey)
            assertEquals(n, other.monthCount)
        }
        val negative = HomeScreen.decide(input(monthJobs = -3L))
        assertEquals(0L, negative.monthCount)
        assertEquals("month_jobs_other", negative.monthKey)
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
