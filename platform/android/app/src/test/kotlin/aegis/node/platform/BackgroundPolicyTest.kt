package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class BackgroundPolicyTest {
    private val p = BackgroundPolicy(1,40,true,false,1024)
    private val sample = AndroidResourceSample(1000,80,true,true,false,2048,false)
    @Test fun freshSafeObservationIsNotExecutionAuthority() {
        assertEquals(BackgroundObservation.SAFE_OBSERVED,observeBackground(p,sample,1001))
        assertFalse(p.copy(generation=0).permits(sample,1001))
        assertFalse(p.copy(minimumFreeMemory=0).permits(sample,1001))
    }
    @Test fun ownerAndSystemLimitsNarrow() {
        for (s in listOf(sample.copy(batteryPercent=39),sample.copy(charging=false),
            sample.copy(powerSaveMode=true),sample.copy(thermalSafe=false),
            sample.copy(lowMemory=true),sample.copy(availableMemoryBytes=1023))) {
            assertEquals(BackgroundObservation.RESTRICTED,observeBackground(p,s,1001))
        }
    }
    @Test fun thermalSignalFallbackAndStricterGuardWin() {
        val limits = ThermalLimits()
        assertEquals(ThermalMode.NORMAL, thermalMode(null, 399, false, limits)); assertEquals(ThermalMode.REDUCED, thermalMode(null, 400, false, limits))
        assertEquals(ThermalMode.REDUCED, thermalMode(-1, 449, false, limits))
        assertEquals(ThermalMode.NORMAL, thermalMode(0, null, false, limits))
        assertEquals(ThermalMode.UNAVAILABLE, thermalMode(null, null, false, limits))
        assertEquals(ThermalMode.UNAVAILABLE, thermalMode(-1, Int.MIN_VALUE, false, limits))
        assertEquals(ThermalMode.REDUCED, thermalMode(2, 410, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(3, 410, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(0, 450, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(null, 450, false, limits))
        assertEquals(ThermalMode.STOP, thermalMode(0, 410, true, limits))
        assertEquals(ThermalMode.UNAVAILABLE, thermalMode(0, 410, false, ThermalLimits(460,420)))
    }
    /** Feeds one reading a second (or `step`) and gives the time of the first one that lets work begin. */
    private fun ThermalRecovery.readyAt(from: Long, temp: Int?, os: Int? = 0, step: Long = 1000, until: Long = 400_000): Long? {
        for (t in from..until step step) if (update(os, temp, false, t) in listOf(ThermalMode.NORMAL, ThermalMode.REDUCED)) return t
        return null
    }
    @Test fun aCoolPhoneStartsAtItsFirstReading() {
        for ((os, temp) in listOf(0 to 250, 1 to 250, 0 to 380, 1 to 380, 0 to null, 0 to Int.MIN_VALUE)) {
            val g = ThermalRecovery()
            assertEquals("$os $temp", ThermalMode.NORMAL, g.update(os, temp, false, 5_000)); assertEquals(0L, g.waitMs)
        }
    }
    @Test fun theShareOfTimeByHeat() {
        for ((temp, share) in listOf(null to 100, 250 to 100, 399 to 100, 400 to 50, 429 to 50, 430 to 25, 449 to 25)) for (os in listOf(null, 0, 1)) assertEquals("$os $temp", share, heatShare(os, temp))
        for (temp in listOf(null, 250, 410, 449)) assertEquals("the system's word is stricter", 25, heatShare(2, temp))
    }
    @Test fun aWarmPhoneIsWatchedForTenSeconds() {
        for ((os, temp) in listOf(0 to 381, 1 to 420, 0 to 410, 0 to 435, 2 to 435, null to 250, 1 to null)) assertEquals("$os $temp", 10_000L, ThermalRecovery().readyAt(0, temp, os))
        val g = ThermalRecovery(); g.update(0, 400, false, 0); assertEquals(10_000L, g.waitMs); g.update(0, 400, false, 2_000); assertEquals(8_000L, g.waitMs)
    }
    @Test fun aHotStartWaitsTheMinute() {
        for ((os, temp) in listOf(3 to 300, 0 to 450)) {
            val g = ThermalRecovery()
            assertEquals("$os $temp", ThermalMode.STOP, g.update(os, temp, false, 0)); assertEquals(0L, g.waitMs) // it is heat, no waiting for a cool one
            assertEquals("$os $temp", 61_000L, g.readyAt(1_000, 250))
        }
        val g = ThermalRecovery(); g.update(0, 450, false, 0)
        assertEquals("after real heat it has to cool down to 42.0", null, g.readyAt(1_000, 421)); assertEquals(460_000L + 1_000, g.readyAt(401_000, 420, until = 900_000))
    }
    @Test fun heatInTheFirstSecondOfWorkStopsAndKeepsItsMinute() {
        val g = ThermalRecovery()
        assertEquals(ThermalMode.NORMAL, g.update(0, 300, false, 0))
        assertEquals(ThermalMode.STOP, g.update(0, 450, false, 250)); assertTrue(g.hot)
        assertEquals(60_500L, g.readyAt(500, 300))
        assertEquals(ThermalMode.STOP, g.update(3, 300, false, 61_000)); assertEquals(ThermalMode.STOP, g.update(0, 300, true, 61_500))
    }
    @Test fun aRestartDoesNotShortenTheMinuteAfterHeat() {
        assertEquals(60_000L, ThermalRecovery(heatBefore = true).readyAt(0, 250))
        val min = 60_000L; val wall = 1_800_000_000_000L
        assertTrue(heatIsYoung(wall, 100 * min, wall + 9 * min, 109 * min))
        assertFalse(heatIsYoung(wall, 100 * min, wall + 10 * min, 110 * min))
        assertTrue(heatIsYoung(wall, 100 * min, wall + 9 * min, 1 * min)) // the phone itself was restarted
        assertTrue(heatIsYoung(wall, 100 * min, wall + 900 * min, 102 * min)) // the clock was set forward
        assertTrue(heatIsYoung(wall, 100 * min, wall - 900 * min, 300 * min)) // and back
        assertFalse(heatIsYoung(0, 0, wall, 5 * min)) // never hot
    }
    @Test fun aSleepBetweenTwoCalmReadingsCountsWhole() {
        val g = ThermalRecovery(); g.update(3, 460, false, 0)
        assertEquals(ThermalMode.STOP, g.update(0, 420, false, 5_000))
        assertEquals(ThermalMode.NORMAL, g.update(1, 300, false, 5_000 + 20 * 60_000))
        val late = ThermalRecovery(); late.update(3, 460, false, 0)
        assertEquals(65_000L, late.readyAt(5_000, 300, step = 5_000)) // until version 6 this never ended
    }
    @Test fun hotAtOneEndOfTheSleepIsNoRest() {
        val hotAfter = ThermalRecovery(); hotAfter.update(3, 460, false, 0); hotAfter.update(0, 400, false, 5_000)
        assertEquals(ThermalMode.STOP, hotAfter.update(0, 430, false, 1_205_000)); assertEquals(0L, hotAfter.waitMs)
        // Still hot when it fell asleep: the minute begins at the wake, or the next sleep brings it whole.
        val hotBefore = ThermalRecovery(); hotBefore.update(3, 460, false, 0)
        assertEquals(ThermalMode.STOP, hotBefore.update(0, 300, false, 1_200_000)); assertEquals(60_000L, hotBefore.waitMs)
        assertEquals(ThermalMode.NORMAL, hotBefore.update(0, 300, false, 1_500_000))
    }
    @Test fun aGapWithWorkInItOrWithoutAReadingCountsTwoSeconds() {
        val g = ThermalRecovery(); g.update(3, 460, false, 0); g.update(0, 300, false, 1_000)
        g.work(); g.update(0, 300, false, 901_000); assertEquals(58_000L, g.waitMs)
        g.update(null, 300, false, 1_801_000); assertEquals(56_000L, g.waitMs)
        g.update(0, 300, false, 2_701_000); assertEquals(54_000L, g.waitMs) // the reading before had no word of the system
        g.update(0, null, false, 3_601_000); assertEquals(52_000L, g.waitMs)
    }
    @Test fun warmAgainWhileItIsWatchedBeginsAnew() {
        val g = ThermalRecovery(); g.update(3, 460, false, 0)
        for (t in 1_000L..50_000L step 1_000) g.update(0, 420, false, t)
        assertEquals(ThermalMode.STOP, g.update(0, 421, false, 51_000))
        assertEquals(112_000L, g.readyAt(52_000, 420))
    }
    @Test fun noReadingAndAClockThatGoesBackAreNoEvidence() {
        val g = ThermalRecovery()
        assertEquals(ThermalMode.UNAVAILABLE, g.update(null, null, false, 0)); assertEquals(ThermalMode.NORMAL, g.update(0, 300, false, 1_000))
        assertEquals(ThermalMode.UNAVAILABLE, g.update(-1, Int.MIN_VALUE, false, 2_000)); assertEquals(ThermalMode.NORMAL, g.update(0, 300, false, 3_000))
        assertEquals(ThermalMode.STOP, g.update(0, 300, false, 2_999)); assertEquals(ThermalMode.NORMAL, g.update(0, 300, false, 4_000))
        g.update(3, 300, false, 5_000); g.update(null, null, false, 6_000)
        assertEquals(67_000L, g.readyAt(7_000, 300)) // what was hot stays hot over a missing reading
    }
    @Test fun theSecondsAPersonReads() { assertEquals(listOf(1, 1, 1, 2, 60), listOf(0L, 1L, 1_000L, 1_001L, 60_000L).map(::secondsOf)) }
    @Test fun batteryFloorAndHysteresisAreIndependentOfOwnerThreshold() {
        val g=BatteryRecovery()
        assertFalse(g.update(29,false))
        assertTrue(g.update(30,false))
        assertTrue(g.update(21,false))
        assertFalse(g.update(20,false))
        assertFalse(g.update(29,false))
        assertTrue(g.update(25,true))
        assertFalse(g.update(25,false))
        assertTrue(g.update(30,true))
        assertTrue(g.update(29,false))
        assertFalse(g.update(null,false))
        assertFalse(g.update(29,false))
        assertTrue(g.update(30,false))
        val noExtra=p.copy(minimumBattery=NO_OWNER_BATTERY_LIMIT,requireCharging=false)
        val safe=sample.copy(charging=false,batteryPercent=25,batterySafe=true)
        assertTrue(noExtra.permits(safe,1001))
        assertFalse(noExtra.permits(safe.copy(batterySafe=false),1001))
        assertFalse(noExtra.permits(safe.copy(batteryPercent=20),1001))
        assertFalse(noExtra.copy(minimumBattery=40).permits(safe,1001))
        assertFalse(noExtra.copy(requireCharging=true).permits(safe,1001))
    }
    @Test fun missingStaleAndClockRegressionFailClosed() {
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,null,1001))
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,sample,6000))
        assertEquals(BackgroundObservation.UNAVAILABLE,observeBackground(p,sample,999))
    }
}
