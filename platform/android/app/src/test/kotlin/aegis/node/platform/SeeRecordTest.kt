package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** phone-see-v1, the part without a phone. */
class SeeRecordTest {
    private val hosts = setOf("hub.example.org")

    @Test fun onlyAnHttpsPageOfTheListIsOpened() {
        for (good in listOf("https://hub.example.org", "https://hub.example.org/", "https://hub.example.org/missions?op=1#x", "https://HUB.example.org/a"))
            assertTrue(good, SeeAsk.mayOpen(good, hosts))
        for (bad in listOf(null, "", "http://hub.example.org/", "https://hub.example.org:443/", "https://hub.example.org:8443/", "https://a:b@hub.example.org/", "https://hub.example.org@evil.example/",
            "https://hub.example.org\\@evil.example/", "https://hub.example.org.evil.example/", "https://evil.example/hub.example.org", "https://sub.hub.example.org/", "https://hub.example.org./",
            "https:hub.example.org", "https:///hub.example.org", "https://", "//hub.example.org/", "javascript:alert(1)", "file:///data/data/x", "intent://hub.example.org#Intent;end", "about:blank",
            "data:text/html,x", "https://hub.example.org/ a", "https://hub.example.org/\n", "https://hub.example.org/ü", " https://hub.example.org/", "https://hub.example.org/" + "a".repeat(500)))
            assertFalse("$bad", SeeAsk.mayOpen(bad, hosts))
        assertTrue(SeeAsk.mayOpen("https://hub.aegishome.org/missions"))
        assertEquals(BuildConfig.HUB_ORIGIN, "https://" + SeeAsk.HOSTS.first())
    }

    /** `n` of 4096 points in another colour. */
    private fun page(n: Int, colour: Int = 7) = IntArray(4096) { if (it < n) colour else 0 }

    @Test fun theTimesComeFromThePictures() {
        val t = SeeTimes(); t.before(page(0))
        assertFalse(t.done(5_000, true))
        t.picture(900, page(0)); assertNull(t.firstMs)                     // still one plain color
        t.picture(1_000, page(4096)); assertNull(t.firstMs)                // another plain color is not yet a page
        assertEquals(1, t.changes.size)
        t.picture(1_400, page(4096).also { it[0] = 1 }); assertEquals(1_400L, t.firstMs) // the smallest thing on it is
        t.picture(3_000, page(2000)); t.picture(3_100, page(2030))         // the second one is under one in a hundred
        assertFalse("still loading", t.done(12_000, false)); assertFalse(t.done(10_999, true)); assertTrue(t.done(11_000, true))
        assertEquals(3_000L, t.stoodMs(11_000)); assertFalse(t.stillMoving(11_000))
        assertEquals(listOf(1_000L, 1_400L, 3_000L), t.changes.map { it.atMs })
    }
    @Test fun aSlowChangeAddsUpAndABlinkingSignDoesNot() {
        val slow = SeeTimes(); slow.before(page(0)); slow.picture(100, page(10))
        for (i in 1..20) slow.picture(100L + i * 100, page(10 + i * 10))
        assertTrue("${slow.changes.size}", slow.changes.size in 4..7)
        val blink = SeeTimes(); blink.before(page(0)); blink.picture(100, page(1000))
        for (i in 1..200) blink.picture(100L + i * 100, page(1000 + (i % 2) * 40))
        assertEquals(100L, blink.stoodMs(20_100)); assertEquals(1, blink.changes.size)
    }
    @Test fun aPageThatNeverStandsHasNoSuchTime() {
        val t = SeeTimes(); t.before(page(0))
        for (i in 1..300) t.picture(i * 100L, page(1000 + (i % 2) * 1000))
        assertFalse(t.done(29_999, true)); assertTrue(t.done(30_000, false))
        assertNull(t.stoodMs(30_000)); assertTrue(t.stillMoving(30_000)); assertEquals(100L, t.firstMs)
        assertEquals(SeeTimes.MAX_CHANGES, t.changes.size); assertEquals(30_000L, t.changes.last().atMs)
    }
    @Test fun nothingDrawnIsNoTime() {
        val t = SeeTimes(); t.before(page(0))
        assertTrue(t.done(30_000, true)); assertNull(t.firstMs); assertNull(t.stoodMs(30_000)); assertFalse(t.stillMoving(30_000)); assertEquals(0, t.pictures)
    }

    @Test fun thePhoneComesFirst() {
        assertNull(seeBlocked(30, false, false, 1)); assertNull(seeBlocked(5, true, true, 0))
        assertEquals("battery", seeBlocked(29, false, false, 0)); assertEquals("power saver", seeBlocked(90, false, true, 0))
        assertEquals("heat", seeBlocked(90, true, false, 2)); assertEquals("battery unknown", seeBlocked(-1, true, false, 0))
    }

    private fun record(outcome: SeeOutcome) = SeeRecord("ask_1", "https://hub.example.org/a?secret=1#frag", "https://hub.example.org/b?me=2", outcome, null, 1_798_000_000_000, 404, 1_400, 3_000, false,
        listOf(SeeTimes.Change(1_400, 1), SeeTimes.Change(3_000, 48)), (1..30).map { "https://x.example/$it.png?visitor=9" to "net \"gone\"\n" }, setOf("place", "download"), 12_345,
        "Maker", "Mödel", "14", "113.0", 1080, 2201, "Wi-Fi", true, "ab")
    @Test fun theRecordIsOneLineOfPlainSigns() {
        val j = record(SeeOutcome.SEEN).json()
        assertTrue(j, j.startsWith("""{"v":"aegis-see-record/1","ask_id":"ask_1","address":"https://hub.example.org/a","ended_at":"https://hub.example.org/b","outcome":"SEEN","why":null,"seen_at_ms":1798000000000,"http_error":404,"first_ms":1400,"stood_ms":3000,"still_moving":false,"changes":[[1400,1],[3000,48]],"refused":["download","place"],"not_loaded":[{"address":"https://x.example/1.png","why":"net \"gone\"\u000a"},"""))
        assertTrue(j, j.endsWith(""""bytes":12345,"maker":"Maker","model":"M\u00f6del","android":"14","browser":"113.0","width":1080,"height":2201,"network":"Wi-Fi","in_use":true,"picture_sha256":"ab"}"""))
        assertEquals(20, Regex("x\\.example").findAll(j).count())
        for (never in listOf("secret", "visitor", "frag", "me=2", "\n")) assertFalse(never, j.contains(never))
    }
    @Test fun theNoteOfAVisitIsReadAsItWasWritten() {
        assertEquals("ask_1" to "https://hub.example.org/a", SeeNote.read(SeeNote.write("ask_1", "https://hub.example.org/a")))
        assertEquals("" to "none", SeeNote.read(SeeNote.write("", "none")))
        assertEquals("a b" to "c d", SeeNote.read(SeeNote.write("a\nb", "c\nd")))
        for (bad in listOf("", "one", "one\n", "a\nb\nc")) assertNull(bad, SeeNote.read(bad))
    }
    @Test fun whatWasNotSeenHasNoTime() {
        for (o in listOf(SeeOutcome.NOT_REACHED, SeeOutcome.NOT_SEEN, SeeOutcome.LEFT_THE_LIST, SeeOutcome.STOPPED_BY_OWNER)) {
            val j = record(o).json()
            assertTrue(j, j.contains(""""first_ms":null,"stood_ms":null,"still_moving":false,"changes":[]"""))
        }
    }
}
