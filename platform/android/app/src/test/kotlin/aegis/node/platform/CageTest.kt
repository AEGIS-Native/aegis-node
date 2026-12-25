package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CageTest {
    private val root = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }.first { File(it, "platform/android/cage").isDirectory }
    private val file = "/data/x/cage-planted"
    private fun said(change: (String) -> String = { it }) = CageRules.tryOut(file).joinToString("\n", postfix = "\n") { change("$it a call: no Permission denied wanted no right") }

    @Test fun theCageIsClosedOnlyWhenEveryCallAnsweredAndEachIsRight() {
        assertTrue(CageRules.closed(0, said(), file))
        for (one in CageRules.tryOut(file)) assertFalse(one, CageRules.closed(0, said { if (it.startsWith("$one ")) it.replace("right", "WRONG") else it }, file))
        assertFalse("ended with an error", CageRules.closed(1, said(), file))
        assertFalse("one line is missing", CageRules.closed(0, said().substringAfter("\n"), file))
        assertFalse("nothing began", CageRules.closed(0, "", file))
        assertFalse("another file was tried", CageRules.closed(0, said(), "/data/y"))
    }

    /** The numbers are places in cage/wallprobe.c; a call put in before them would shift them all. */
    @Test fun theNumbersOfTheTryOutMeanWhatTheySay() {
        val names = Regex("""C\("([^"]+)", "(ok|no|end)"""").findAll(File(root, "platform/android/cage/wallprobe.c").readText()).map { it.groupValues[1] to it.groupValues[2] }.toList()
        assertEquals(listOf("read a file of Android" to "ok", "executable memory" to "no", "memory made executable later" to "no", "write a file" to "no", "start a program" to "no", "a new process" to "no", "socket net" to "no", "socket local" to "no", "socket netlink" to "no"),
            CageRules.tryOut(file).dropLast(1).map { names[it.toInt()] })
    }

    @Test fun whatTheKernelSaysIsReadRight() {
        val stat = "77 (a) name (x) S 1 2 3 4 5 6 7 8 9 10 11 12 130 20 20 0 1"
        assertEquals(150L, CageRules.childTicks(stat))
        assertEquals(23L, CageRules.ownTicks(stat))
        val status = "Name:\tnode\nVmHWM:\t  181000 kB\nVmRSS:\t   90000 kB\n"
        assertEquals(181000L, CageRules.kilobytes(status, "VmHWM")); assertEquals(0L, CageRules.kilobytes("", "VmRSS"))
    }

    @Test fun aRunThatALimitEndedIsNeverWrong() {
        for (code in listOf(0, 1, 7, 13)) assertEquals(CageEnd.ENDED, CageRules.endOf(code))
        assertEquals(CageEnd.MEMORY, CageRules.endOf(134)); assertEquals(CageEnd.MEMORY, CageRules.endOf(137)); assertEquals(CageEnd.WALL, CageRules.endOf(159))
        assertEquals(384, CageRules.heapMb(512)); assertEquals(64, CageRules.heapMb(10))
    }

    @Test fun aRunWithoutAMeasurementIsChargedTheTimeItLasted() {
        // no answer at all, a cage that died (FAILED without a time), and a stopped run
        for (run in listOf(null, CageRun(CageEnd.FAILED, why = "DeadObjectException"), CageRun(CageEnd.STOPPED))) {
            val charged = CageRules.charged(run, 4_000)
            assertEquals(4_000L, charged.cpuMs); assertEquals(4_000L, charged.ms)
        }
        val measured = CageRun(CageEnd.ENDED, ms = 300, cpuMs = 200)
        assertEquals(measured, CageRules.charged(measured, 4_000))
    }
}
