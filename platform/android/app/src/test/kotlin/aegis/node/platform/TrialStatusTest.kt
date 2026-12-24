package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class TrialStatusTest {
    private val sample = AndroidResourceSample(1000, 75, true, true, false, 104857600, false)
    private fun keys(s: AndroidResourceSample?, loaded: Boolean = true, connected: Boolean = true) = detailLines(loaded, s, connected).map { it.key }
    @Test fun aHealthyPhoneInFourLines() {
        assertEquals(listOf("details_connected", "details_battery", "details_heat_ok", "details_memory"), keys(sample))
        assertEquals(listOf<Any>(75), detailLines(true, sample, true)[1].numbers); assertEquals(listOf<Any>(100L), detailLines(true, sample, true)[3].numbers)
    }
    @Test fun whatIsMissingOrUnusualIsSaid() {
        assertEquals(listOf("details_library_missing", "details_not_connected", "details_phone_unread"), keys(null, loaded = false, connected = false))
        assertEquals(listOf("details_connected", "details_battery_free", "details_heat_stop", "details_saver", "details_memory_low"),
            keys(sample.copy(charging = false, thermalSafe = false, powerSaveMode = true, lowMemory = true)))
        assertEquals(DetailLine("details_heat_watch", listOf(9)), detailLines(true, sample.copy(thermalSafe = false, thermalWaitMs = 8_400), true)[2])
    }
    @Test fun whyThereIsNoMissionInTheWordsOfAPerson() {
        fun k(r: String?) = waitLines(r).map { it.key }
        for (nothing in listOf(null, "", SETTLING, "No matching CPU opportunity", NOTHING_ASKED)) assertEquals("$nothing", emptyList<String>(), k(nothing))
        assertEquals(listOf("details_wait_list"), k("Discovery page partial; Discovery index not ready; Pinned mission not in page"))
        assertEquals(listOf("details_wait_limit", "details_wait_report"), k("Remaining CPU allowance too low; CPU availability report: transport or receipt unavailable"))
        assertEquals(listOf("details_wait_fit", "details_wait_last", "details_wait_check"), k("Parallel mission unsupported; Original lease not yet reconciled; Worker CPU reservation not qualified"))
    }
    @Test fun ownerLimitsAndUnsafeStateDenyPowerThermal() {
        val sample = AndroidResourceSample(1000, 40, false, true, false, 1024, false)
        assertFalse(sample.permitsPowerThermal(50, false, false, 1))
        assertFalse(sample.permitsPowerThermal(30, true, false, 1))
        assertFalse(sample.copy(thermalSafe = false).permitsPowerThermal(30, false, false, 1))
        assertFalse(sample.copy(lowMemory = true).permitsPowerThermal(30, false, false, 1))
        assertTrue(sample.permitsPowerThermal(30, false, false, 1024))
    }
}
