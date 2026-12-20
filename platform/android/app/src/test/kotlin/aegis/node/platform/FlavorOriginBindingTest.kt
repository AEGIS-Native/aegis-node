package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Verifies single per-flavor BuildConfig origin binding across pairing, callback, and resume. */
class FlavorOriginBindingTest {
    private val staging = "https://ai-agent-world-staging.tradefabric-ops.workers.dev"
    private val prodHub = "https://hub.aegishome.org"

    private fun otherOrigin(): String =
        if (BuildConfig.HUB_ORIGIN == prodHub) staging else prodHub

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
    fun pairingStoresFlavorOriginAndRejectsCrossFlavorOrBadPathCallback() {
        val (pending, uri) = DevicePairing.begin(
            origin = BuildConfig.HUB_ORIGIN,
            clientId = "aegis_node_android",
            nowMs = 1_000_000L,
        )
        assertEquals(BuildConfig.HUB_ORIGIN, pending.origin)
        assertEquals(true, uri.startsWith("${BuildConfig.HUB_ORIGIN}/oauth/authorize?"))

        val good = "${BuildConfig.HUB_ORIGIN}${DevicePairing.RETURN_PATH}?code=ok123&state=${pending.state}&iss=${BuildConfig.HUB_ORIGIN}"
        val code = DevicePairing.consumeReturn(pending, good, nowMs = 1_001_000L, expectedOrigin = BuildConfig.HUB_ORIGIN)
        assertEquals("ok123", code)

        // Crossed-flavor callback denied
        val crossed = "${otherOrigin()}${DevicePairing.RETURN_PATH}?code=ok123&state=${pending.state}&iss=${otherOrigin()}"
        assertThrows(DevicePairingException::class.java) {
            DevicePairing.consumeReturn(pending, crossed, nowMs = 1_001_000L, expectedOrigin = BuildConfig.HUB_ORIGIN)
        }

        // Wrong path denied
        val badPath = "${BuildConfig.HUB_ORIGIN}/wrong/path?code=ok123&state=${pending.state}&iss=${BuildConfig.HUB_ORIGIN}"
        assertThrows(DevicePairingException::class.java) {
            DevicePairing.consumeReturn(pending, badPath, nowMs = 1_001_000L, expectedOrigin = BuildConfig.HUB_ORIGIN)
        }
    }
}
