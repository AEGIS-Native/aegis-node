package aegis.node.platform

import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Test

/** The shield's art and motion only get better. These files are pinned: who changes one
 * writes the new number here in the same commit, and that commit names what got visibly better. */
class ShieldPinTest {
    private val pins = mapOf(
        "src/main/res/drawable-nodpi/emblem.webp" to "f577233f15809195154fa67b07f575f2f99d76997e90f531519afb38ddaee9e0",
        "src/main/kotlin/aegis/node/platform/AegisShieldStageView.kt" to "d70be6240581a8f459fc5afa88bb13eed135e01f94d928a9833615c5ab7ce3f7",
        "src/main/kotlin/aegis/node/platform/StageMotion.kt" to "cee8185f47e1ba97607c02917ec15e32451ca4587667db01fc2fd38a9247cc64",
        "src/main/kotlin/aegis/node/platform/NightGround.kt" to "6c963286f53eac03c6935cc048806878f83b1926db4871c37a8050f1f32354ff",
    )

    @Test fun theShieldIsTheApprovedOne() = pins.forEach { (path, pin) ->
        val bytes = File(path).readBytes()
        val now = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals("$path changed: see the words at the top of this test", pin, now)
    }
}
