package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class EnrollmentSentenceTest {
    @Test fun closedCodeKeepsTheCodeLastAfterAPlainSentence() {
        assertEquals("Could not connect this phone. Try again from AEGIS Hub. (code -109)", enrollmentFailureMessage(EnrollmentStage.NATIVE_ENROLL))
        assertEquals("Could not connect this phone. Try again from AEGIS Hub. (code -113)", enrollmentFailureMessage(EnrollmentStage.BROWSER_REQUEST))
    }

    @Test fun everyUserSentenceIsFlavorNeutralAndNeverLeadsWithACode() {
        val codes = listOf(
            "DEVICE_CODE_INVALID", "DEVICE_CODE_EXPIRED", "DEVICE_CODE_EXPIRED_OR_USED", "DEVICE_CLOCK_SKEW",
            "DEVICE_PROOF_INVALID", "MAX_NODES_REACHED", "AGENT_NOT_YOURS", "CONSENT_DENIED", "STATE_MISMATCH",
            "MISSING_VERIFIER", "RETURN_URI_INVALID", "NETWORK_UNAVAILABLE", "HUB_TIMEOUT", "ALREADY_PAIRED", "STOP_FIRST", "HUB_CHECK_FAILED",
            "DEVICE_PAIRING_FAILED"
        )
        val sentences = codes.map { DevicePairing.errorSentence(it) } +
            EnrollmentStage.values().map { enrollmentFailureMessage(it) } +
            (-47..-10).map { TurnDiagnostics.failure(it, null) } +
            (-47..-10).map { TurnDiagnostics.failure(it, "Hub node status transport") }
        for (s in sentences) {
            assertFalse(s, s.contains("staging", ignoreCase = true))
            assertFalse(s, s.startsWith("["))
        }
    }
}
