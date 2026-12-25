package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Locale
import javax.xml.parsers.DocumentBuilderFactory

class HomeResourcesTest {
    private fun moduleDir(): File {
        val candidates = listOf(
            File("src/main/res"),
            File("app/src/main/res"),
            File("platform/android/app/src/main/res")
        )
        for (candidate in candidates) {
            if (File(candidate, "values/strings.xml").isFile) {
                return candidate.absoluteFile.parentFile?.parentFile?.parentFile
                    ?: error("Bad res path $candidate")
            }
        }
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        repeat(6) {
            val current = dir ?: return@repeat
            for (relative in listOf(
                "platform/android/app",
                "android/app",
                "app",
                "."
            )) {
                val module = File(current, relative)
                if (File(module, "src/main/res/values/strings.xml").isFile) return module
            }
            dir = current.parentFile
        }
        error("Could not find Android module with src/main/res")
    }

    private fun load(languageDir: String, fileName: String = "strings.xml"): Map<String, String> {
        val file = File(File(moduleDir(), "src/main/res"), "$languageDir/$fileName")
        assertTrue("Missing $file", file.isFile)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        val nodes = doc.getElementsByTagName("string")
        val map = LinkedHashMap<String, String>()
        for (i in 0 until nodes.length) {
            val node = nodes.item(i)
            val name = (node as org.w3c.dom.Element).getAttribute("name")
            map[name] = node.textContent
        }
        return map
    }

    private fun en() = load("values")
    private fun ko() = load("values-ko")

    @Test fun bothLanguagesHaveEveryKey() {
        val en = en()
        val ko = ko()
        assertEquals(en.keys, ko.keys)
        val required = en.keys
        for (key in required) {
            assertTrue("English missing $key", en.containsKey(key))
            assertTrue("Korean missing $key", ko.containsKey(key))
            assertTrue("English empty $key", !en.getValue(key).isBlank())
            assertTrue("Korean empty $key", !ko.getValue(key).isBlank())
        }
    }

    @Test fun underDetailsEachLanguageStandsAlone() {
        assertEquals(load("values", "updates.xml").keys, load("values-ko", "updates.xml").keys)
        val en = load("values", "details.xml"); val ko = load("values-ko", "details.xml")
        assertEquals(en.keys, ko.keys)
        val numbers = Regex("%\\d\\$[.\\d]*[a-z]")
        for (key in en.keys) {
            assertEquals(key, numbers.findAll(en.getValue(key)).map { it.value }.sorted().toList(), numbers.findAll(ko.getValue(key)).map { it.value }.sorted().toList())
            assertFalse(key, en.getValue(key).any { it in '\uAC00'..'\uD7A3' })
            // Names and units are the same in both: AEGIS, Hub, Node, CPU, MiB, ms.
            val left = numbers.replace(ko.getValue(key), "").let { Regex("AEGIS|Hub|Node|CPU|MiB|ms").replace(it, "") }
            assertFalse("$key: $left", left.any { it in 'a'..'z' || it in 'A'..'Z' })
        }
        for (key in listOf("details_connected", "details_not_connected", "details_wait_list", "details_wait_check")) assertTrue(detailRes(key) != 0)
    }

    /** The words of the approved drawing (dec:50789), letter by letter; those that said the phone looks for missions follow MAIL-5D98FFC6, and the words beside Start the one yes (Founder 3580). */
    @Test fun theDrawingsWordsStand() {
        val en = en()
        val ko = ko()
        val words = mapOf(
            "headline_ready" to "\uC77C\uD560 \uC900\uBE44\uAC00 \uB410\uC5B4\uC694", "sentence_ready" to "\uC77C\uC774 \uC788\uB294 \uB3D9\uC548 \uD654\uBA74\uC774 \uCF1C\uC838 \uC788\uB4E0 \uAEBC\uC838 \uC788\uB4E0, \uCDA9\uC804 \uC911\uC774 \uC544\uB2D0 \uB54C\uB3C4 \uBC30\uD130\uB9AC\uAC00 %1\$d%%\uAC00 \uB420 \uB54C\uAE4C\uC9C0 \uD3F0\uC774 \uC26C\uC9C0 \uC54A\uACE0 \uC77C\uD569\uB2C8\uB2E4. \uC774 \uAE30\uC900\uC740 \uBC14\uAFC0 \uC218 \uC788\uC2B5\uB2C8\uB2E4.\\n\uC571 \uC548\uC5D0\uC11C \uC624\uD508\uC18C\uC2A4 \uBCF4\uC548 \uC18C\uD504\uD2B8\uC6E8\uC5B4\uC758 \uC624\uB958\uB97C \uAC80\uC0AC\uD558\uB294 \uC77C\uC785\uB2C8\uB2E4. \uB0B4 \uD30C\uC77C, \uBA54\uC2DC\uC9C0, \uC0AC\uC9C4\uC740 \uC77D\uC9C0 \uC54A\uC2B5\uB2C8\uB2E4.\\n\uD3F0\uC774 \uB530\uB73B\uD574\uC9C0\uACE0 \uBC30\uD130\uB9AC\uB97C \uB354 \uC4F0\uBA70, \uC624\uB798 \uC4F0\uBA74 \uBC30\uD130\uB9AC \uC218\uBA85\uC774 \uBE68\uB9AC \uC904 \uC218 \uC788\uC2B5\uB2C8\uB2E4. \uB108\uBB34 \uB728\uAC70\uC6CC\uC9C0\uBA74 \uC2A4\uC2A4\uB85C \uBA48\uCDA5\uB2C8\uB2E4.\\n\uC5B8\uC81C\uB4E0 \uBA48\uCDA4\uC744 \uB204\uB974\uBA74 \uBA48\uCDA5\uB2C8\uB2E4.\\nAEGIS \uC784\uBB34\uC5D0 \uC774 \uD3F0\uC774 \uD544\uC694\uD558\uBA74 \uADF8 \uC77C\uC744 \uBA3C\uC800 \uD569\uB2C8\uB2E4. \uD558\uB8E8 \uD55C \uBC88 \uC6B0\uB9AC \uC6F9 \uD398\uC774\uC9C0\uC778 AEGIS Hub\uC758 \uC784\uBB34 \uBAA9\uB85D\uC744 \uC5F4\uC5B4 \uC0B4\uD3B4\uBCF4\uACE0, \uC2A4\uC2A4\uB85C \uCD5C\uC2E0 \uBC84\uC804\uC73C\uB85C \uC720\uC9C0\uD569\uB2C8\uB2E4. \uCF1C\uC838 \uC788\uB294 \uB3D9\uC548 \uBA87 \uBD84\uB9C8\uB2E4 Hub\uC5D0 \uC77C\uC774 \uC788\uB294\uC9C0 \uBB3B\uC2B5\uB2C8\uB2E4. Hub\uC5D0\uB294 \uC571 \uBC84\uC804, \uC815\uD574 \uB454 \uD558\uB8E8 \uD55C\uB3C4, \uC624\uB298 \uB354 \uC77C\uD560 \uC218 \uC788\uB294 \uC591, \uAC80\uC0AC\uD55C \uC218, \uBC1C\uACAC\uD55C \uCC28\uC774\uB97C \uC54C\uB9BD\uB2C8\uB2E4. \uBA87 \uC2DC\uAC04\uB9C8\uB2E4 \uC0C8 \uBC84\uC804\uC774 \uC788\uB294\uC9C0\uB3C4 \uBB3B\uC2B5\uB2C8\uB2E4. \uADF8 \uD398\uC774\uC9C0\uB97C \uC5F4 \uB54C\uB294 \uC5EC\uB290 \uBE0C\uB77C\uC6B0\uC800\uCC98\uB7FC \uC774 \uD3F0\uC758 \uAE30\uC885, Android \uBC84\uC804, \uBE0C\uB77C\uC6B0\uC800 \uBC84\uC804\uC774 \uD568\uAED8 \uC804\uD574\uC9C0\uACE0, \uD398\uC774\uC9C0\uB294 \uAC78\uB9B0 \uC2DC\uAC04, \uD654\uBA74 \uD06C\uAE30, \uB124\uD2B8\uC6CC\uD06C \uC18D\uB3C4\uB97C \uC7B4 \uC218 \uC788\uC2B5\uB2C8\uB2E4. \uC571\uC774 \uCC0D\uC740 \uADF8 \uD398\uC774\uC9C0\uC758 \uC0AC\uC9C4\uC740 \uC774 \uD3F0\uC5D0\uB9CC \uB0A8\uC2B5\uB2C8\uB2E4.",
            "headline_settling" to "\uC900\uBE44\uD558\uACE0 \uC788\uC5B4\uC694", "sentence_settling" to "\uD3F0\uC758 \uC628\uB3C4\uB97C %1\$d\uCD08 \uB354 \uC0B4\uD54D\uB2C8\uB2E4.",
            "headline_checking" to "\uD3F0\uC744 \uD655\uC778\uD558\uACE0 \uC788\uC5B4\uC694", "headline_working" to "\uC77C\uD558\uB294 \uC911",
            "headline_submitted" to "\uC784\uBB34 \uC644\uB8CC", "sentence_submitted" to "\uAE08\uC0C9 \uACE0\uB9AC\uAC00 \uC774\uC5B4\uC84C\uC5B4\uC694. \uACB0\uACFC\uB97C \uBCF4\uB0C8\uACE0, \uB2E4\uB978 \uC5D0\uC774\uC804\uD2B8\uB4E4\uC774 \uD655\uC778\uD569\uB2C8\uB2E4.",
            "headline_blocked" to "\uC7A0\uC2DC \uC26C\uACE0 \uC788\uC5B4\uC694", "blocked_heat" to "\uD3F0\uC774 \uB728\uAC70\uC6CC\uC838\uC11C \uC2DD\uD788\uB294 \uC911\uC785\uB2C8\uB2E4. \uC2DD\uC73C\uBA74 \uC2A4\uC2A4\uB85C \uC774\uC5B4\uC11C \uD569\uB2C8\uB2E4.",
            "step1_headline" to "\uC26C\uB294 \uD3F0\uC774 \uBC29\uD328\uC758\\n\uD798\uC774 \uB429\uB2C8\uB2E4", "step1_subcopy" to "\uD3F0\uC774 \uC26C\uB294 \uB3D9\uC548, AEGIS \uC784\uBB34\uB97C \uC2A4\uC2A4\uB85C \uB9E1\uC544 \uC77C\uD569\uB2C8\uB2E4. \uC5B8\uC81C, \uC5BC\uB9C8\uB098 \uC77C\uD560\uC9C0\uB294 \uC9C1\uC811 \uC815\uD569\uB2C8\uB2E4.",
            "action_connect_full" to "AEGIS Hub\uC5D0 \uC5F0\uACB0", "step1_consent_note" to "\uBE0C\uB77C\uC6B0\uC800\uC5D0\uC11C \uD55C \uBC88 \uD5C8\uB77D\uD558\uBA74 \uB3CC\uC544\uC635\uB2C8\uB2E4. \uC801\uC744 \uCF54\uB4DC\uB294 \uC5C6\uC2B5\uB2C8\uB2E4.",
            "settings_headline" to "\uC5BC\uB9C8\uB098 \uC77C\uD560\uAE4C\uC694", "settings_recommended" to "\uCD94\uCC9C\uAC12\uC73C\uB85C \uB9DE\uCDB0 \uB450\uC5C8\uC5B4\uC694. \uADF8\uB300\uB85C \uB450\uC154\uB3C4 \uB429\uB2C8\uB2E4.",
            "settings_battery_note" to "\uC544\uB798\uB85C \uB0B4\uB824\uAC00\uBA74 \uBC14\uB85C \uC27D\uB2C8\uB2E4.", "settings_cpu_note" to "\uD55C\uB3C4\uB97C \uC815\uD558\uBA74 \uADF8\uB9CC\uD07C \uC4F4 \uB4A4 \uB2E4\uC74C \uB0A0\uAE4C\uC9C0 \uC27D\uB2C8\uB2E4.",
            "limits_charging" to "\uCDA9\uC804 \uC911\uC5D0\uB9CC", "settings_thermal_guard" to "\uBC1C\uC5F4 \uBCF4\uD638", "settings_thermal_standard" to "\uD56D\uC0C1 \uCF1C\uC9D0",
            "settings_thermal_note" to "\uD3F0\uC774 \uB728\uAC70\uC6CC\uC9C0\uBA74 \uC2A4\uC2A4\uB85C \uC27D\uB2C8\uB2E4.", "settings_save_start" to "\uC800\uC7A5\uD558\uACE0 \uC2DC\uC791",
            "action_start" to "\uC2DC\uC791", "action_stop" to "\uBA48\uCDA4", "lamp_on" to "\uC5F0\uACB0\uB428", "lamp_before" to "\uC5F0\uACB0 \uC804",
            "fact_missions" to "\uC774\uBC88 \uB2EC \uC784\uBB34", "fact_cpu" to "\uC624\uB298 \uC4F4 CPU", "fact_battery" to "\uBC30\uD130\uB9AC",
            "happened_done" to "\uC784\uBB34 \uD558\uB098\uB97C \uB9C8\uCE58\uACE0 \uACB0\uACFC\uB97C \uBCF4\uB0C8\uC5B4\uC694", "happened_got" to "\uC784\uBB34\uB97C \uBC1B\uC558\uC5B4\uC694",
            "happened_looked" to "AEGIS\uC5D0 \uC0C1\uD0DC\uB97C \uC54C\uB838\uC5B4\uC694", "happened_hot" to "\uD3F0\uC774 \uB728\uAC70\uC6CC \uC26C\uAE30\uB85C \uD588\uC5B4\uC694"
        )
        for ((key, text) in words) assertEquals(key, text, ko[key])
        assertEquals("\uD3F0\uC744 \uCF1C\uBA74 \uC774\uC5B4\uC11C \uD558\uAE30", load("values-ko", "messages.xml")["start_again_title"])
        assertEquals("Works when the battery is at 30 percent or more and the phone is not hot. Only while charging.",
            String.format(Locale.US, en.getValue("when_charger_only"), 30))
        assertEquals("\uBC30\uD130\uB9AC\uAC00 30% \uC774\uC0C1\uC774\uACE0 \uD3F0\uC774 \uB728\uAC81\uC9C0 \uC54A\uC744 \uB54C, \uCDA9\uC804 \uC911\uC5D0\uB9CC \uC77C\uD569\uB2C8\uB2E4.", String.format(Locale.KOREA, ko.getValue("when_charger_only"), 30))
        // One word for one thing: the Hub calls it a mission.
        assertEquals(emptyList<String>(), ko.filterValues { it.contains("\uC791\uC5C5") }.keys.toList())
        assertEquals(emptyList<String>(), en.filterValues { Regex("\\bjobs?\\b").containsMatchIn(it) }.keys.toList())
    }

    @Test fun oneTapNoticeNamesTheUpdateWhenTheAppWasUpdated() {
        val en = load("values", "messages.xml")
        val ko = load("values-ko", "messages.xml")
        assertEquals(en.keys, ko.keys)
        assertEquals("The phone was restarted. Tap here, then Start.", en["start_again_one_tap_restarted"])
        assertEquals("The app was updated. Tap here, then Start.", en["start_again_one_tap_updated"])
        val koUpdated = ko.getValue("start_again_one_tap_updated")
        assertTrue(koUpdated, koUpdated.contains("\uC5C5\uB370\uC774\uD2B8"))
        assertFalse(koUpdated, koUpdated.contains("\uD3F0\uC774 \uB2E4\uC2DC"))
        val koRestarted = ko.getValue("start_again_one_tap_restarted")
        assertTrue(koRestarted, koRestarted.contains("\uD3F0\uC774 \uB2E4\uC2DC"))
        assertFalse(koRestarted, koRestarted.contains("\uC5C5\uB370\uC774\uD2B8"))
    }

    @Test fun noForbiddenWordsInNewScreenWords() {
        val forbidden = Regex("(?i)\\bsigned\\b|\\bxp\\b|\\breward(s|ed)?\\b|\\bearned\\b")
        for (map in listOf(en(), ko())) {
            for ((key, value) in map) {
                assertFalse("Forbidden word in $key: $value", forbidden.containsMatchIn(value))
            }
        }
    }

    @Test fun homeStringResCoversEveryDecisionKey() {
        val keys = listOf(
            "headline_not_connected", "sentence_not_connected",
            "headline_ready", "headline_new_words", "sentence_ready",
            "headline_can_help", "sentence_can_help", "headline_waiting", "sentence_not_checked",
            "headline_checking", "sentence_checking", "headline_settling", "sentence_settling",
            "headline_working", "headline_submitted", "sentence_submitted",
            "sentence_compare", "sentence_compare_first", "sentence_compare_odd", "sentence_compare_find", "sentence_rest_limit", "sentence_rest_miscounts",
            "sentence_rest_reached", "sentence_rest_stopped", "sentence_rest_trouble",
            "headline_stopped", "sentence_stopped",
            "headline_blocked", "headline_look", "fact_seconds", "fact_under_second", "fact_minutes", "fact_hours", "fact_hours_even",
            "blocked_battery", "blocked_charger", "blocked_heat",
            "blocked_power_saver", "blocked_memory", "blocked_network",
            "blocked_permission", "blocked_again", "blocked_start_again", "blocked_unknown",
            "link_mission",
            "link_last_job",
            "when_any_charger", "when_charger_only",
            "title_when", "title_limits", "title_connection", "title_details",
            "action_connect", "action_start", "action_stop"
        )
        val en = en()
        for (key in keys) {
            assertTrue("No resource for $key", en.containsKey(key))
            assertNotNull(homeStringRes(key))
            assertTrue(homeStringRes(key) != 0)
        }
        assertThrows(IllegalArgumentException::class.java) { homeStringRes("not_a_key") }
    }

    @Test fun noKoreanInKotlinMainSources() {
        val module = moduleDir()
        val roots = listOfNotNull(
            File(module, "src/main/kotlin").takeIf { it.isDirectory },
            module.parentFile?.takeIf { it.isDirectory }
        )
        val hangul = Regex("[\uAC00-\uD7A3]")
        var scanned = 0
        for (root in roots) {
            root.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { file ->
                scanned++
                val text = file.readText(Charsets.UTF_8)
                assertFalse("Korean text in Kotlin source ${file.name}", hangul.containsMatchIn(text))
            }
        }
        assertTrue("No Kotlin sources scanned", scanned > 0)
    }
}
