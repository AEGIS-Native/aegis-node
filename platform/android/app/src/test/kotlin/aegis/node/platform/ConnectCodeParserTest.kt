package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class ConnectCodeParserTest {
    private val validNodeCode = "aaw_cc_11111111_" + "2".repeat(32)
    private val validAgentCode = "aaw_cc_aaaaaaaa_" + "b".repeat(32)

    @Test fun acceptsTwoIndependentValidConnectCodes() {
        val pair = ConnectCodeParser.parseConnectCodePair("  $validNodeCode ", "$validAgentCode\n")
        assertEquals(validNodeCode, pair.nodeConnectCode)
        assertEquals(validAgentCode, pair.agentConnectCode)
    }

    @Test fun refusesIdenticalOrMalformedConnectCodes() {
        assertThrows(IllegalArgumentException::class.java) {
            ConnectCodeParser.parseConnectCodePair(validNodeCode, validNodeCode)
        }
        for (bad in listOf(
            "",
            "aaw_cc_1111111_" + "2".repeat(32),
            "aaw_cc_11111111_" + "2".repeat(31) + "G",
            "aaw_ops_11111111_" + "2".repeat(32)
        )) {
            assertFalse(ConnectCodeParser.isValidConnectCode(bad))
            assertThrows(IllegalArgumentException::class.java) {
                ConnectCodeParser.parseConnectCodePair(bad, validAgentCode)
            }
            assertThrows(IllegalArgumentException::class.java) {
                ConnectCodeParser.parseConnectCodePair(validNodeCode, bad)
            }
        }
    }

    @Test fun refusesNonStagingOrigins() {
        assertEquals(
            ConnectCodeParser.STAGING_ORIGIN,
            ConnectCodeParser.requireStagingOrigin(ConnectCodeParser.STAGING_ORIGIN)
        )
        for (bad in listOf(
            "https://old-hub.example.invalid",
            "http://staging.aegishome.org",
            "${ConnectCodeParser.STAGING_ORIGIN}/",
            "${ConnectCodeParser.STAGING_ORIGIN}:443",
            "https://user@staging.aegishome.org",
            "https://localhost"
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                ConnectCodeParser.requireStagingOrigin(bad)
            }
        }
    }

    @Test fun refusesNonStandardOrMismatchedAgentCredentials() {
        val validCred = "aaw_agt_${"c".repeat(48)}"
        val redeemed = ConnectCodeParser.validateAgentRedeemFields(
            ok = true,
            credential = validCred,
            credentialMode = "STANDARD",
            agentId = "agt_1234",
            expectedAgentId = "agt_1234",
            status = "ACTIVE",
            credentialId = "cred_1",
            ownerId = "own_1",
            expiresAtMs = 999999L
        )
        assertEquals("STANDARD", redeemed.credentialMode)

        for (badMode in listOf("WEB_MCP", "DAILY_CHAT", "NODE", "")) {
            assertThrows(IllegalArgumentException::class.java) {
                ConnectCodeParser.validateAgentRedeemFields(
                    ok = true,
                    credential = validCred,
                    credentialMode = badMode,
                    agentId = "agt_1234",
                    expectedAgentId = "agt_1234",
                    status = "ACTIVE",
                    credentialId = "cred_1",
                    ownerId = "own_1",
                    expiresAtMs = 999999L
                )
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConnectCodeParser.validateAgentRedeemFields(
                ok = true,
                credential = validCred,
                credentialMode = "STANDARD",
                agentId = "agt_other",
                expectedAgentId = "agt_1234",
                status = "ACTIVE",
                credentialId = "cred_1",
                ownerId = "own_1",
                expiresAtMs = 999999L
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConnectCodeParser.validateAgentRedeemFields(
                ok = true,
                credential = validCred,
                credentialMode = "STANDARD",
                agentId = "agt_1234",
                expectedAgentId = "agt_1234",
                status = "REVOKED",
                credentialId = "cred_1",
                ownerId = "own_1",
                expiresAtMs = 999999L
            )
        }
    }
}
