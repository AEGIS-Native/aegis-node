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
        val required = listOf(
            "headline_not_connected", "sentence_not_connected",
            "headline_ready", "sentence_ready",
            "headline_waiting_first", "sentence_waiting_first",
            "headline_waiting_one", "headline_waiting_more", "sentence_waiting_again",
            "headline_checking", "sentence_checking",
            "headline_working",
            "headline_submitted", "sentence_submitted",
            "headline_stopped", "sentence_stopped",
            "headline_blocked",
            "blocked_battery", "blocked_charger", "blocked_heat",
            "blocked_power_saver", "blocked_memory", "blocked_network",
            "blocked_permission", "blocked_again", "blocked_start_again", "blocked_unknown",
            "month_jobs_one", "month_jobs_other",
            "link_last_job",
            "when_any_charger", "when_charger_only",
            "title_when", "title_limits", "title_connection", "title_details",
            "fold_open_desc", "fold_closed_desc",
            "action_connect", "action_start", "action_stop",
            "action_connect_again", "action_connect_full",
            "connection_connected_as", "connection_connected", "connection_not_connected",
            "limits_set_battery", "limits_battery_label", "limits_battery_label_none",
            "limits_memory_label", "limits_set_cpu", "limits_cpu_label",
            "limits_cpu_label_none", "limits_charging", "limits_power_saver",
            "limits_unknown",
            "details_refresh", "details_repair", "details_manual_codes",
            "step1_headline", "step1_subcopy", "step1_consent_note", "step1_continue",
            "action_settings", "recommended_badge",
            "settings_battery_title", "settings_power_mode", "settings_power_allow",
            "settings_power_charger_only", "settings_power_note",
            "settings_thermal_guard", "settings_thermal_standard", "settings_thermal_note",
            "settings_cpu_title", "settings_cpu_note", "settings_more_limits",
            "settings_memory_title", "settings_memory_note",
            "settings_power_saver_title", "settings_power_saver_off", "settings_power_saver_on",
            "settings_power_saver_note", "settings_save_start", "settings_save_changes",
            "stage_pill_off", "terminal_empty", "terminal_content_desc",
            "details_limits_summary",
            "settings_value_none", "settings_value_yes", "settings_value_no",
            "settings_cpu_value", "settings_battery_value", "settings_memory_value"
        )
        for (key in required) {
            assertTrue("English missing $key", en.containsKey(key))
            assertTrue("Korean missing $key", ko.containsKey(key))
            assertTrue("English empty $key", !en.getValue(key).isBlank())
            assertTrue("Korean empty $key", !ko.getValue(key).isBlank())
        }
    }

    @Test fun exactRequiredWordsInEnglish() {
        val en = en()
        assertEquals("Connect your phone", en["headline_not_connected"])
        assertEquals("Your phone helps only when you allow it.", en["sentence_not_connected"])
        assertEquals("Ready to start", en["headline_ready"])
        assertEquals("Tap Start. You can stop at any time.", en["sentence_ready"])
        assertEquals("Waiting for the first job", en["headline_waiting_first"])
        assertEquals("Nothing to do right now, so your phone rests.", en["sentence_waiting_first"])
        assertEquals("First job done \u2713", en["headline_waiting_one"])
        assertEquals("Resting", en["headline_waiting_more"])
        assertEquals("It starts again by itself when there is a job.", en["sentence_waiting_again"])
        assertEquals("Looking for a job", en["headline_checking"])
        assertEquals("This takes a moment.", en["sentence_checking"])
        assertEquals("Working", en["headline_working"])
        assertEquals("Job done \u2713", en["headline_submitted"])
        assertEquals("The result is on AEGIS Hub.", en["sentence_submitted"])
        assertEquals("Stopped", en["headline_stopped"])
        assertEquals("Nothing runs until you tap Start.", en["sentence_stopped"])
        assertEquals("Not working now", en["headline_blocked"])
        assertEquals("The battery is low. It goes on by itself.", en["blocked_battery"])
        assertEquals("Something needs a look. Open Details.", en["blocked_unknown"])
        assertEquals("This month: %d job", en["month_jobs_one"])
        assertEquals("This month: %d jobs", en["month_jobs_other"])
        assertEquals("See this job on AEGIS Hub", en["link_last_job"])
        assertEquals("Works when the battery has %d percent or more and the phone is not hot. A charger is not needed.",
            en["when_any_charger"])
        assertEquals("Works when the battery has %d percent or more and the phone is not hot. Only on the charger.",
            en["when_charger_only"])
        assertEquals("When it works", en["title_when"])
        assertEquals("Limits", en["title_limits"])
        assertEquals("Connection", en["title_connection"])
        assertEquals("Details", en["title_details"])
        assertEquals("This month: 1 job", String.format(Locale.US, en.getValue("month_jobs_one"), 1L))
        assertEquals("This month: 2 jobs", String.format(Locale.US, en.getValue("month_jobs_other"), 2L))
        assertEquals("Works when the battery has 30 percent or more and the phone is not hot. Only on the charger.",
            String.format(Locale.US, en.getValue("when_charger_only"), 30))
    }

    @Test fun exactRequiredWordsInKorean() {
        val ko = ko()
        assertEquals("\uD3F0\uC744 \uC5F0\uACB0\uD558\uC138\uC694", ko["headline_not_connected"])
        assertEquals("\uD5C8\uB77D\uD558\uC2E4 \uB54C\uB9CC \uD3F0\uC774 \uB3D5\uC2B5\uB2C8\uB2E4.", ko["sentence_not_connected"])
        assertEquals("\uC2DC\uC791\uD560 \uC900\uBE44\uAC00 \uB410\uC5B4\uC694", ko["headline_ready"])
        assertEquals("\uC2DC\uC791\uC744 \uB204\uB974\uC138\uC694. \uC5B8\uC81C\uB4E0 \uBA48\uCD9C \uC218 \uC788\uC5B4\uC694.", ko["sentence_ready"])
        assertEquals("\uCCAB \uC791\uC5C5\uC744 \uAE30\uB2E4\uB9AC\uACE0 \uC788\uC5B4\uC694", ko["headline_waiting_first"])
        assertEquals("\uC9C0\uAE08\uC740 \uD560 \uC77C\uC774 \uC5C6\uC5B4 \uD3F0\uC774 \uC26C\uACE0 \uC788\uC5B4\uC694.", ko["sentence_waiting_first"])
        assertEquals("\uCCAB \uC791\uC5C5 \uC644\uB8CC \u2713", ko["headline_waiting_one"])
        assertEquals("\uC26C\uACE0 \uC788\uC5B4\uC694", ko["headline_waiting_more"])
        assertEquals("\uC791\uC5C5\uC774 \uC0DD\uAE30\uBA74 \uC2A4\uC2A4\uB85C \uB2E4\uC2DC \uC2DC\uC791\uD574\uC694.", ko["sentence_waiting_again"])
        assertEquals("\uC791\uC5C5\uC744 \uCC3E\uACE0 \uC788\uC5B4\uC694", ko["headline_checking"])
        assertEquals("\uC7A0\uC2DC\uBA74 \uB3FC\uC694.", ko["sentence_checking"])
        assertEquals("\uC791\uC5C5 \uC911\uC774\uC5D0\uC694", ko["headline_working"])
        assertEquals("\uC791\uC5C5 \uC644\uB8CC \u2713", ko["headline_submitted"])
        assertEquals("\uACB0\uACFC\uB97C AEGIS Hub\uC5D0 \uBCF4\uB0C8\uC5B4\uC694.", ko["sentence_submitted"])
        assertEquals("\uBA48\uCDC4\uC5B4\uC694", ko["headline_stopped"])
        assertEquals("\uC2DC\uC791\uC744 \uB204\uB97C \uB54C\uAE4C\uC9C0 \uC544\uBB34\uAC83\uB3C4 \uD558\uC9C0 \uC54A\uC544\uC694.", ko["sentence_stopped"])
        assertEquals("\uC9C0\uAE08\uC740 \uC77C\uD558\uC9C0 \uC54A\uC544\uC694", ko["headline_blocked"])
        assertEquals("\uBC30\uD130\uB9AC\uAC00 \uBD80\uC871\uD574\uC694. \uCDA9\uC804\uB418\uBA74 \uC2A4\uC2A4\uB85C \uC774\uC5B4\uC11C \uD574\uC694.", ko["blocked_battery"])
        assertEquals("\uD655\uC778\uC774 \uD544\uC694\uD574\uC694. \uC790\uC138\uD788\uB97C \uC5F4\uC5B4 \uBCF4\uC138\uC694.", ko["blocked_unknown"])
        assertEquals("\uC774\uBC88 \uB2EC: \uC791\uC5C5 %d\uAC1C", ko["month_jobs_one"])
        assertEquals("\uC774\uBC88 \uB2EC: \uC791\uC5C5 %d\uAC1C", ko["month_jobs_other"])
        assertEquals("AEGIS Hub\uC5D0\uC11C \uC774 \uC791\uC5C5 \uBCF4\uAE30", ko["link_last_job"])
        assertEquals("\uBC30\uD130\uB9AC\uAC00 %d%% \uC774\uC0C1\uC774\uACE0 \uD3F0\uC774 \uB728\uAC81\uC9C0 \uC54A\uC744 \uB54C \uC77C\uD574\uC694. \uCDA9\uC804\uAE30\uB294 \uC5C6\uC5B4\uB3C4 \uB3FC\uC694.",
            ko["when_any_charger"])
        assertEquals("\uBC30\uD130\uB9AC\uAC00 %d%% \uC774\uC0C1\uC774\uACE0 \uD3F0\uC774 \uB728\uAC81\uC9C0 \uC54A\uC744 \uB54C \uC77C\uD574\uC694. \uCDA9\uC804 \uC911\uC5D0\uB9CC \uC77C\uD574\uC694.",
            ko["when_charger_only"])
        assertEquals("\uC5B8\uC81C \uC77C\uD558\uB098\uC694", ko["title_when"])
        assertEquals("\uC81C\uD55C", ko["title_limits"])
        assertEquals("\uC5F0\uACB0", ko["title_connection"])
        assertEquals("\uC790\uC138\uD788", ko["title_details"])
        assertEquals("\uC774\uBC88 \uB2EC: \uC791\uC5C5 1\uAC1C",
            String.format(Locale.KOREA, ko.getValue("month_jobs_one"), 1L))
        assertEquals("\uC774\uBC88 \uB2EC: \uC791\uC5C5 2\uAC1C",
            String.format(Locale.KOREA, ko.getValue("month_jobs_other"), 2L))
        assertEquals("\uBC30\uD130\uB9AC\uAC00 30% \uC774\uC0C1\uC774\uACE0 \uD3F0\uC774 \uB728\uAC81\uC9C0 \uC54A\uC744 \uB54C \uC77C\uD574\uC694. \uCDA9\uC804 \uC911\uC5D0\uB9CC \uC77C\uD574\uC694.",
            String.format(Locale.KOREA, ko.getValue("when_charger_only"), 30))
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
            "headline_ready", "sentence_ready",
            "headline_waiting_first", "sentence_waiting_first",
            "headline_waiting_one", "headline_waiting_more", "sentence_waiting_again",
            "headline_checking", "sentence_checking", "stage_pill_off",
            "headline_working", "headline_submitted", "sentence_submitted",
            "headline_stopped", "sentence_stopped",
            "headline_blocked",
            "blocked_battery", "blocked_charger", "blocked_heat",
            "blocked_power_saver", "blocked_memory", "blocked_network",
            "blocked_permission", "blocked_again", "blocked_start_again", "blocked_unknown",
            "month_jobs_one", "month_jobs_other", "link_last_job",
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
