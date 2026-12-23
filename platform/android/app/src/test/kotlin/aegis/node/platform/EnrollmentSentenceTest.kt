package aegis.node.platform

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EnrollmentSentenceTest {
    private fun words(language: String): Map<String, String> {
        val res = listOf("src/main/res", "app/src/main/res").map(::File).first { it.isDirectory }
        val rows = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File(res, "$language/messages.xml")).getElementsByTagName("string")
        return (0 until rows.length).associate { rows.item(it).attributes.getNamedItem("name").nodeValue to rows.item(it).textContent }
    }

    @Test fun everyMessageStandsInBothLanguagesWithTheSamePlaces() {
        val en = words("values"); val ko = words("values-ko")
        assertEquals(en.keys, ko.keys)
        val place = Regex("%\\d\\$[ds]")
        for ((k, v) in en) {
            assertTrue(k, v.isNotBlank() && ko.getValue(k).isNotBlank() && ko[k] != v)
            assertEquals(k, place.findAll(v).map { it.value }.toList(), place.findAll(ko.getValue(k)).map { it.value }.toList())
        }
    }

    @Test fun everyClosedCodeHasWordsAndNoneShowsTheCodeOrTheServer() {
        val en = words("values")
        for (code in DevicePairing.ERROR_CODES + "SOMETHING_NEW") {
            val s = en.getValue(DevicePairing.errorKey(code))
            assertFalse(s, s.contains(code)); assertFalse(s, s.contains("staging", ignoreCase = true)); assertTrue(s, s.endsWith("."))
        }
    }

    @Test fun engineReasonsNeverLeadWithACode() {
        for (s in (-47..-10).flatMap { listOf(TurnDiagnostics.failure(it, null), TurnDiagnostics.failure(it, "Hub node status transport")) }) {
            assertFalse(s, s.contains("staging", ignoreCase = true)); assertFalse(s, s.startsWith("["))
        }
    }
}
