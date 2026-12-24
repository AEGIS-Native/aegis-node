package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

class LicencesTest {
    private val root = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }.first { File(it, "platform/fixed-worker/slot/compare").isDirectory }
    private val text = File(root, "platform/android/app/src/main/res/raw/licences.txt").readText()

    @Test fun everyProgramOfThisAppStandsInTheListByItsHash() {
        val programs = File(root, "platform/fixed-worker/slot/compare").listFiles()!!.filter { it.name.endsWith(".wasm") }
        assertTrue(programs.size >= 6)
        for (one in programs) {
            val sha = MessageDigest.getInstance("SHA-256").digest(one.readBytes()).joinToString("") { "%02x".format(it) }
            assertTrue(one.name, "$sha  ${one.name}" in text)
        }
    }

    /** The libraries of the worker changed: run platform/android/licences/licences.py and read what it writes. */
    @Test fun theListWasMadeFromTheLibrariesOfToday() {
        val lock = MessageDigest.getInstance("SHA-256").digest(File(root, "platform/fixed-worker/Cargo.lock").readBytes()).joinToString("") { "%02x".format(it) }
        assertEquals(File(root, "platform/android/licences/made-from.txt").readText().trim(), lock)
    }

    @Test fun theTypefaceKotlinAndTheWholeApacheTextStandThere() {
        for (words in listOf("SIL OPEN FONT LICENSE Version 1.1", "Kotlin standard library", "Rust standard library", "TERMS AND CONDITIONS FOR USE, REPRODUCTION", "END OF TERMS AND CONDITIONS")) assertTrue(words, words in text)
    }

    @Test fun nodeJsAndWhatOurBuildAddsStandThereWithTheirTexts() {
        val texts = File(root, "platform/android/licences/texts").listFiles()!!
        assertEquals(setOf("nodejs-24.24.0.txt", "ndk-cpufeatures.txt", "libcxx.txt"), texts.map { it.name }.toSet())
        for (one in texts) assertTrue(one.name, one.readText().trim() in text)
        val version = File(root, "platform/android/cage/node/SHA256").readLines().filter { it.isNotBlank() }.map { it.substringAfter("  node-").substringBefore("-") }.toSet()
        assertEquals("the licence of the Node.js that is inside", setOf("24.24.0"), version)
    }

    @Test fun thePiecesOfTheScreenHoldEveryLineAndNoneIsTooLong() {
        val pieces = Licences.pieces(text)
        assertEquals(text.lines().map { it.trim() }.filter { it.isNotEmpty() }, pieces.flatMap { it.lines() }.map { it.trim() }.filter { it.isNotEmpty() })
        assertTrue(pieces.all { it.lines().size <= 40 })
    }
}
