package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** own-runs-v1 section 7: what one run says to the Hub, without a phone. */
class OwnRunTest {
    private val input = "a".repeat(64)
    private fun run(vararg tests: String) = OwnRun("run_1", input, tests.toList(), 1_000)
    private fun end(end: CageEnd = CageEnd.ENDED, code: Int = 0, ms: Long = 5, output: String = "") = CageRun(end, code, ms, 3, 40, output = output)
    private fun OwnRun.json() = record("0.1.12", 2_000)
    private fun has(json: String, vararg parts: String) = parts.forEach { assertTrue("$it in $json", it in json) }

    @Test fun allRightIsEndedOk() {
        val r = run("a.mjs", "b.mjs").ended(0, end()).ended(1, end())
        assertNull(r.next())
        has(r.json(), "\"outcome\":\"ENDED_OK\"", "\"exit_code\":0,\"limit\":null", "\"tests_seen\":2,\"tests_ok\":2", "\"runner_version\":\"phone-runner/0.1.12\"",
            "\"machine\":\"own-phone\"", "\"path\":\"b.mjs\",\"end\":\"ENDED\",\"code\":0,\"ms\":5,\"cpu_ms\":3,\"peak_mb\":40", "\"log_tail\":\"\"")
    }
    @Test fun aWrongCodeAndEveryLimitOfOneFileIsEndedError() {
        for (bad in listOf(end(code = 1, output = "boom"), end(CageEnd.TIME, output = "boom"), end(CageEnd.MEMORY, output = "boom"), end(CageEnd.WALL, output = "boom"))) {
            val r = run("a.mjs", "b.mjs").ended(0, bad).ended(1, end(output = "fine"))
            has(r.json(), "\"outcome\":\"ENDED_ERROR\"", "\"exit_code\":1", "\"tests_ok\":1", "\"log_tail\":\"boom\"", "\"log_bytes\":4")
        }
    }
    @Test fun tenMinutesStopTheRunWithAndWithoutAFileDone() {
        val some = run("a.mjs", "b.mjs").ended(0, end(ms = 600_000))
        assertNull(some.next())
        has(some.json(), "\"outcome\":\"STOPPED_AT_LIMIT\"", "\"exit_code\":null,\"limit\":\"time\"", "\"tests_seen\":1")
        has(run("a.mjs").json(), "\"outcome\":\"STOPPED_AT_LIMIT\"", "\"tests\":null,\"tests_seen\":null,\"tests_ok\":null", "\"files\":[]")
    }
    @Test fun ourCageFailingSaysNothingOfTheProject() {
        for ((bad, word) in listOf(CageEnd.OPEN to "CAGE_OPEN", CageEnd.FAILED to "CAGE_FAILED")) {
            val r = run("a.mjs", "b.mjs").ended(0, end(bad, output = "secret"))
            assertNull(r.next())
            has(r.json(), "\"outcome\":\"MACHINE_FAILED\",\"reason\":\"$word\"", "\"tests\":null", "\"log_tail\":\"\",\"log_sha256\":null", "\"files\":null}")
        }
    }
    @Test fun aFileThatWasStoppedRunsAgainAndThreeTimesIsEnough() {
        var r = run("a.mjs").ended(0, end(CageEnd.STOPPED)).ended(0, end(CageEnd.STOPPED))
        assertEquals(0, r.next())
        r = r.ended(0, end(CageEnd.STOPPED))
        has(r.json(), "\"reason\":\"CAGE_FAILED\"")
    }
    @Test fun theTailIsCleanAndWithinItsBytes() {
        assertEquals("ab\n\tc", OwnPlan.tail("a\u0007b\u202e\n\t\u200bc"))
        val t = OwnPlan.tail("x".repeat(10) + "\u00e9".repeat(5_000))
        assertEquals(1_500, t.length)
        assertEquals("\ud83d\ude00", OwnPlan.tail("\ud800\ud83d\ude00"))
    }
    @Test fun theLargestRecordFitsThroughTheHubsDoor() {
        val names = (10 until 74).map { "d/".repeat(59) + it }
        var r = OwnRun("run_1", input, names, 1_000)
        for (i in names.indices) r = r.ended(i, end(code = 255, output = "\"\n\\".repeat(2_000)))
        assertTrue(r.json().toByteArray().size + 400 < OwnPlan.MOST_CALL)
    }
    @Test fun aRefusedKeyOrRunStopsAtRunAlive() {
        for (status in listOf(401, 403, 409, 404, 302)) assertEquals("$status", false, OwnPlan.goesOn(status, null))
        assertEquals(false, OwnPlan.goesOn(200, false))
    }
    @Test fun noAnswerAServerFaultAndTooManyAsksAreNoNo() {
        for (status in listOf<Int?>(null, 500, 503, 429)) assertTrue("$status", OwnPlan.goesOn(status, null))
        assertTrue(OwnPlan.goesOn(200, true))
        assertTrue(OwnPlan.goesOn(200, null))
    }
    @Test fun whatAnAnswerToTheCodeAsksFor() {
        assertEquals(OwnPlan.Code.TAKE, OwnPlan.code(200, true, ""))
        for ((status, right) in listOf<Pair<Int?, Boolean>>(null to false, 503 to false, 429 to false, 200 to false)) assertEquals(OwnPlan.Code.AGAIN, OwnPlan.code(status, right, ""))
        assertEquals(OwnPlan.Code.NOT_OURS, OwnPlan.code(409, false, "STALE_HEAD"))
        assertEquals(OwnPlan.Code.NOT_OURS, OwnPlan.code(403, false, "CAPABILITY_DENIED"))
        assertEquals(OwnPlan.Code.NO_COMMIT, OwnPlan.code(403, false, "COMMIT_NOT_FOUND: gone"))
        assertEquals(OwnPlan.Code.TOO_LARGE, OwnPlan.code(403, false, "REPOSITORY_TOO_LARGE: big"))
    }
}
