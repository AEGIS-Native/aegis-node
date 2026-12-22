package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URLEncoder

/** Verifies single per-flavor BuildConfig origin binding across pairing, callback, and resume. */
class FlavorOriginBindingTest {
    private val staging = "https://ai-agent-world-staging.tradefabric-ops.workers.dev"
    private val prodHub = "https://hub.aegishome.org"
    private val pub32 = ByteArray(32) { (it + 1).toByte() }

    private fun otherOrigin(): String =
        if (BuildConfig.HUB_ORIGIN == prodHub) staging else prodHub

    private fun q(s: String): String = URLEncoder.encode(s, Charsets.UTF_8.name())

    /** ATLAS MAIL-AF3008BB: until the beta runs a real job, it says so. */
    @Test
    fun betaSaysItDoesNotRunJobsYet() {
        val expected = if (BuildConfig.FLAVOR == "beta")
            "This beta connects your phone to AEGIS Hub. It does not run jobs yet." else ""
        assertEquals(expected, BuildConfig.SCOPE_NOTICE)
    }

    /** ATLAS MAIL-9ECCD0F7: beta talks only to the real Hub, trial only to
     * staging. The transport every read, claim and return goes through cannot
     * even be built for another address. */
    @Test
    fun eachFlavorTalksOnlyToItsOwnHub() {
        val own = when (BuildConfig.FLAVOR) {
            "beta" -> prodHub
            "trial" -> staging
            else -> throw AssertionError("new flavor ${BuildConfig.FLAVOR}: name its Hub here")
        }
        assertEquals(own, BuildConfig.HUB_ORIGIN)
        AndroidConnectEnrollment(own)
        for (other in listOf(otherOrigin(), "https://staging.aegishome.org", "https://evil.example", "$own/", "$own:443")) {
            assertThrows(IllegalArgumentException::class.java) { AndroidConnectEnrollment(other) }
        }
    }

    @Test
    fun activeFlavorOriginAcceptedAndOppositeFlavorRejected() {
        assertEquals(BuildConfig.HUB_ORIGIN, ConnectCodeParser.HUB_ORIGIN)
        assertEquals(BuildConfig.HUB_ORIGIN, ConnectCodeParser.requireStagingOrigin(BuildConfig.HUB_ORIGIN))
        assertThrows(IllegalArgumentException::class.java) {
            ConnectCodeParser.requireStagingOrigin(otherOrigin())
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConnectCodeParser.requireStagingOrigin("http://${BuildConfig.HUB_ORIGIN.removePrefix("https://")}")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConnectCodeParser.requireStagingOrigin("https://evil.example")
        }
    }

    @Test
    fun pkceBuildUrlAndParseReturnEnforceActiveFlavorOriginAndExactPath() {
        val req = DevicePairing.generatePkceRequest(
            nowMs = 1_000_000L,
            origin = BuildConfig.HUB_ORIGIN,
            devicePub32 = pub32,
        )
        assertEquals(BuildConfig.HUB_ORIGIN, req.origin)

        val connectUrl = DevicePairing.buildConnectUrl(
            origin = BuildConfig.HUB_ORIGIN,
            state = req.state,
            challenge = req.challenge,
            devicePub32 = pub32,
            label = "Beta Device",
        )
        assertTrue(connectUrl.startsWith("${BuildConfig.HUB_ORIGIN}${DevicePairing.AUTHORIZE_PATH}?"))
        assertTrue(connectUrl.contains("client_id=${q(DevicePairing.CLIENT_ID)}"))
        assertTrue(connectUrl.contains("redirect_uri=${q(BuildConfig.HUB_ORIGIN + DevicePairing.RETURN_PATH)}"))

        // Crossed-flavor generatePkceRequest and buildConnectUrl denied
        assertThrows(IllegalArgumentException::class.java) {
            DevicePairing.generatePkceRequest(nowMs = 1_000_000L, origin = otherOrigin(), devicePub32 = pub32)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DevicePairing.buildConnectUrl(otherOrigin(), req.state, req.challenge, pub32, "Beta Device")
        }

        // Valid callback accepted
        val code = "devc_" + "ab".repeat(32)
        val good = "${BuildConfig.HUB_ORIGIN}${DevicePairing.RETURN_PATH}?code=${q(code)}&state=${q(req.state)}&iss=${q(BuildConfig.HUB_ORIGIN)}"
        val parsed = DevicePairing.parseReturnLink(
            uriString = good,
            expectedOrigin = BuildConfig.HUB_ORIGIN,
            pending = req,
            nowMs = 1_001_000L,
        )
        assertEquals(code, parsed.code)

        // Crossed-flavor callback denied
        val crossed = "${otherOrigin()}${DevicePairing.RETURN_PATH}?code=${q(code)}&state=${q(req.state)}&iss=${q(otherOrigin())}"
        assertThrows(DevicePairingException::class.java) {
            DevicePairing.parseReturnLink(crossed, expectedOrigin = BuildConfig.HUB_ORIGIN, pending = req, nowMs = 1_001_000L)
        }

        // Wrong path denied
        val badPath = "${BuildConfig.HUB_ORIGIN}/wrong/path?code=${q(code)}&state=${q(req.state)}&iss=${q(BuildConfig.HUB_ORIGIN)}"
        assertThrows(DevicePairingException::class.java) {
            DevicePairing.parseReturnLink(badPath, expectedOrigin = BuildConfig.HUB_ORIGIN, pending = req, nowMs = 1_001_000L)
        }

        // Mismatched pending origin denied (resume guard)
        val stalePending = req.copy(origin = otherOrigin())
        assertThrows(DevicePairingException::class.java) {
            DevicePairing.parseReturnLink(good, expectedOrigin = BuildConfig.HUB_ORIGIN, pending = stalePending, nowMs = 1_001_000L)
        }

        // Mismatched iss query param denied
        val badIss = "${BuildConfig.HUB_ORIGIN}${DevicePairing.RETURN_PATH}?code=${q(code)}&state=${q(req.state)}&iss=${q(otherOrigin())}"
        assertThrows(DevicePairingException::class.java) {
            DevicePairing.parseReturnLink(badIss, expectedOrigin = BuildConfig.HUB_ORIGIN, pending = req, nowMs = 1_001_000L)
        }
    }
}
