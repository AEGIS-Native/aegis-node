package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StartAgainTest {
    @Test fun onlyAWorkingNodeWhoseOwnerChoseItStartsAgain() {
        assertEquals(StartAgain.Answer.START, StartAgain.decide(chosen = true, wasWorking = true, active = false))
        assertEquals(StartAgain.Answer.NOT_CHOSEN, StartAgain.decide(chosen = false, wasWorking = true, active = false))
        assertEquals(StartAgain.Answer.WAS_NOT_WORKING, StartAgain.decide(chosen = true, wasWorking = false, active = false))
        assertEquals(StartAgain.Answer.WORKS_ALREADY, StartAgain.decide(chosen = true, wasWorking = true, active = true))
    }

    @Test fun theChoiceIsOffUntilTheOwnerMakesIt() {
        assertFalse(SettingsDraft.recommended(8192L).startAfterRestart)
        assertFalse(SettingsResolver.resolve(OwnerSavedLimits(batteryPercent = 40), 8192L).startAfterRestart)
        assertTrue(SettingsResolver.resolve(OwnerSavedLimits(startAfterRestart = true), 8192L).startAfterRestart)
    }

    @Test fun theCableCountsAsTheCharger() {
        assertTrue(onCharger(charging = false, plugged = 1))
        assertTrue(onCharger(charging = true, plugged = 0))
        assertFalse(onCharger(charging = false, plugged = 0))
    }
}
