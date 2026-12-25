package aegis.node.platform

import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Test

/** The shield's art and motion only get better (Founder 3646, 3652). These files are pinned: who changes one
 * writes the new number here in the same commit, and that commit names what got visibly better. */
class ShieldPinTest {
    private val pins = mapOf(
        "src/main/res/drawable-nodpi/emblem.webp" to "f577233f15809195154fa67b07f575f2f99d76997e90f531519afb38ddaee9e0",
        "src/main/kotlin/aegis/node/platform/AegisShieldStageView.kt" to "c4ba9a3c2dbe5839ca4cf989054693407338df95c148677fb34d0cc3fb6bb122",
        "src/main/kotlin/aegis/node/platform/StageMotion.kt" to "7bb06645716b602f05a8495b57966de29b70cdf71de9275d87d94028b4d3ae75",
        "src/main/kotlin/aegis/node/platform/NightGround.kt" to "3ef2931f4981ba3148d2d5e2019f64fa048fbd1b12476eda90f5bee802735adf",
    )

    @Test fun theShieldIsTheApprovedOne() = pins.forEach { (path, pin) ->
        val bytes = File(path).readBytes()
        val now = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals("$path changed: see the words at the top of this test", pin, now)
    }
}
