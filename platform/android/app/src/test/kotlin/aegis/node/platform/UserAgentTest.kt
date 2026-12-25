package aegis.node.platform

import org.junit.Assert.assertTrue
import org.junit.Test

/** CLO MAIL-7BDBA6A7: the app's own requests say its name and version and nothing of the phone. */
class UserAgentTest {
    @Test fun theAppSaysOnlyItsNameAndVersion() {
        val ua = UpdateLook.nodeUserAgent()
        assertTrue(ua, Regex("^AEGIS-Node/[A-Za-z0-9._-]+$").matches(ua))
        assertTrue(!ua.contains("Android", true) && !ua.contains("Linux", true) && !ua.contains("Build/", true))
    }
}
