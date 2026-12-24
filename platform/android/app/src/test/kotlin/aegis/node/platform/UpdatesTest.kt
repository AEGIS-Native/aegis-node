package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdatesTest {
    private val day = 86_400_000L
    @Test fun aFileThatWasTakenBackDoesNotWaitForItsTurn() {
        assertTrue(UpdatePlan.keeps("update", "b", "b"))
        assertFalse("the Hub stopped it", UpdatePlan.keeps("stopped", "b", "b"))
        assertFalse("a newer one is offered and has to wait for Wi-Fi", UpdatePlan.keeps("update", "b", "c"))
        for (word in listOf("refused", "newest", "failed_here", "later", "turned_off")) assertFalse(word, UpdatePlan.keeps(word, "b", "b"))
        for (word in listOf("update", "stopped", "newest")) assertTrue("nothing lies here", UpdatePlan.keeps(word, "", "b"))
    }
    @Test fun aVersionThatHasNotLookedLooksAtOnceThenEveryFiveHours() {
        val s = UpdateState(askedAt = 100 * day, askedBy = "a")
        assertFalse(UpdatePlan.due(s, "a", 100 * day + UpdatePlan.EVERY_MS - 1))
        assertTrue(UpdatePlan.due(s, "a", 100 * day + UpdatePlan.EVERY_MS))
        assertTrue("another build", UpdatePlan.due(s, "b", 100 * day + 1))
        assertTrue("the clock went back", UpdatePlan.due(s, "a", 99 * day))
        assertTrue(UpdatePlan.due(UpdateState(), "a", 0))
    }
    @Test fun itLoadsWithoutAQuestionAndWithoutHarm() {
        fun may(pressed: Boolean = false, metered: Boolean = false, waited: Long = 0, battery: Int = 50, charging: Boolean = false, free: Long = 100) =
            UpdatePlan.mayLoad(if (pressed) UpdatePress.LOOK else UpdatePress.NONE, metered, waited, battery, charging, free, 10)
        assertNull(may())
        assertEquals("waits_wifi", may(metered = true)); assertEquals("waits_wifi", may(metered = true, waited = 3 * day - 1))
        assertNull("three days without Wi-Fi are enough", may(metered = true, waited = 3 * day)); assertNull("a person presses", may(pressed = true, metered = true))
        assertEquals("battery", may(battery = 19)); assertEquals("battery", may(pressed = true, battery = 10)); assertNull(may(battery = 10, charging = true)); assertNull(may(battery = 20))
        assertNull("a battery that can not be read stops nothing", may(battery = -1))
        assertEquals("no_room", may(free = 29)); assertNull(may(free = 30))
    }
    @Test fun aLargeVersionComesOverMobileDataOnlyAtThePressThatNamesItsSize() {
        fun may(press: UpdatePress, bytes: Long, metered: Boolean = true, waited: Long = 0, battery: Int = 50) = UpdatePlan.mayLoad(press, metered, waited, battery, false, 1_000_000_000, bytes)
        val large = UpdatePlan.LARGE + 1
        for (waited in listOf(0L, 3 * day, 300 * day)) for (press in listOf(UpdatePress.NONE, UpdatePress.LOOK)) assertEquals("only_wifi", may(press, large, waited = waited))
        assertNull(may(UpdatePress.MOBILE, large)); assertNull("on Wi-Fi by itself", may(UpdatePress.NONE, large, metered = false))
        assertEquals("the battery goes first", "battery", may(UpdatePress.MOBILE, large, battery = 10))
        assertNull("exactly ten are small", may(UpdatePress.NONE, UpdatePlan.LARGE, waited = 3 * day)); assertEquals("waits_wifi", may(UpdatePress.NONE, UpdatePlan.LARGE))
        assertEquals(UpdatePress.MOBILE, UpdatePlan.press(true, "a", "a", 7, 0))
        assertEquals("Android began the job again with the same press", UpdatePress.LOOK, UpdatePlan.press(true, "a", "a", 7, 7))
        assertEquals("another version came meanwhile: its size was never shown", UpdatePress.LOOK, UpdatePlan.press(true, "a", "b", 7, 0))
        assertEquals(UpdatePress.LOOK, UpdatePlan.press(true, "", "", 7, 0)); assertEquals(UpdatePress.NONE, UpdatePlan.press(false, "", "a", 7, 0))
        assertEquals("30", UpdatePlan.megabytes(29_900_001)); assertEquals("40", UpdatePlan.megabytes(40_000_000)); assertEquals("41", UpdatePlan.megabytes(40_000_001))
    }
    @Test fun onlyWhatWasReallyReadIsANo() {
        val ours = AppFile("a.b", 7, setOf("s"))
        assertNull(UpdatePlan.judge(ours, AppFile("a.b", 8, setOf("s"))))
        assertNull(UpdatePlan.judge(ours, null)); assertNull(UpdatePlan.judge(ours, AppFile(null, 0, emptySet())))
        assertEquals("other_app", UpdatePlan.judge(ours, AppFile("a.c", 8, setOf("s"))))
        assertEquals("older", UpdatePlan.judge(ours, AppFile("a.b", 7, setOf("s")))); assertEquals("older", UpdatePlan.judge(ours, AppFile("a.b", 6, setOf("s"))))
        assertEquals("other_signer", UpdatePlan.judge(ours, AppFile("a.b", 8, setOf("t")))); assertEquals("other_signer", UpdatePlan.judge(ours, AppFile("a.b", 8, setOf("s", "t"))))
    }
    @Test fun theHubSendsOnOnlyToTheFileStore() {
        assertTrue(UpdatePlan.mayFollow("https://storage.googleapis.com/bucket/x?X-Goog-Signature=1"))
        for (no in listOf(null, "", "http://storage.googleapis.com/x", "https://storage.googleapis.com.evil.example/x", "https://a@storage.googleapis.com/x", "https://storage.googleapis.com:444/x",
            "https://evil.example/storage.googleapis.com", "file:///x", "//storage.googleapis.com/x", "https://storage.googleapis.com/x#y", "not an address")) assertFalse("$no", UpdatePlan.mayFollow(no))
    }
    @Test fun bytesThatAreNoTextAreNoText() {
        assertEquals("ab\n", exactText("ab\n".toByteArray())); assertNull(exactText(byteArrayOf(0xC3.toByte(), 0x28)))
    }
    @Test fun aLookDoesNotEndALoadThatRunsAndNothingIsLoadingForEver() {
        assertTrue(UpdatePlan.loads("loading", 1_000, 1_000)); assertTrue(UpdatePlan.loads("loading", 1_000, 600_999)); assertFalse(UpdatePlan.loads("loading", 1_000, 601_000))
        assertFalse("a clock that went back", UpdatePlan.loads("loading", 1_000, 999)); for (w in listOf("", "update", "only_wifi", "cut")) assertFalse(w, UpdatePlan.loads(w, 1_000, 1_000))
    }
    @Test fun everyWordOfTheUpdaterHasItsLine() {
        for (w in listOf("", "newest", "nothing_offered", "ready", "asks", "update", "loading", "later", "waits_job", "waits_wifi", "only_wifi", "battery", "no_room", "no_answer", "cut", "turned_off", "needs_yes",
            "refused", "refused_file", "older", "other_app", "other_signer", "android_no", "android_refused", "failed_here", "stopped")) {
            val l = updateLine(w, "0.1.8"); detailRes(l.key)
            assertEquals(w, l.key in setOf("update_ready", "update_soon", "update_loading", "update_wifi", "update_only_wifi", "update_battery", "update_room"), l.numbers.isNotEmpty())
        }
    }
    @Test fun aVersionThatWasCalledBackSaysSoAndWaits() {
        val kind = HomeScreen.blockedKind(HomeScreen.CALLED_BACK)
        assertEquals(BlockedKind.CALLED_BACK, kind); assertEquals("blocked_called_back", HomeScreen.blockedSentenceKey(kind, true)); assertTrue(goesOnByItself(kind, true))
    }
}
