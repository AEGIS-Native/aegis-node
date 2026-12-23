package aegis.node.platform

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** A color has one place. Whoever writes one by hand into a screen makes the next look change only half of them. */
class PaletteTest {
    private val sources: List<File> by lazy {
        val inside = "src/main/kotlin/aegis/node/platform"
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        var found: File? = null
        while (dir != null && found == null) {
            found = listOf(inside, "app/$inside", "platform/android/app/$inside").map { File(dir, it) }
                .firstOrNull { File(it, "Palette.kt").isFile }
            dir = dir.parentFile
        }
        requireNotNull(found) { "the sources of the screens are not found" }
            .listFiles { f -> f.name.endsWith(".kt") }!!.sortedBy { it.name }
    }

    private val colors: Map<String, String> by lazy {
        Regex("const val (\\w+) = \"(#[0-9A-F]{6})\"").findAll(sources.single { it.name == "Palette.kt" }.readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
    }

    /** A color in any form Kotlin has for it: "#RGB" to "#AARRGGBB", eight hexadecimal digits with or without signs between and behind them, any maker or name of Color but the empty one, a color of Android's own.
     * Known limit: it does not see a color by its name through the helper, color("red"). */
    private val byHand = Regex(
        "\"#[0-9A-Fa-f]{3,8}\"" +
            "|\\b0[xX](?:_*[0-9A-Fa-f]){8}(?![0-9A-Fa-f_])" +
            "|\\bColor\\.(?!TRANSPARENT\\b|parseColor\\((?!\"))\\w+" +
            "|\\bR\\.color\\."
    )

    @Test
    fun theEyeOfThisTestSeesEveryFormAndNothingElse() {
        listOf(
            "color(\"#FFFFFF\")", "roundedDrawable(\"#fff\", 12)", "\"#80FFFFFF\"", "setTextColor(0xFF112233.toInt())", "setTextColor(0xFF112233L.toInt())",
            "setTextColor(0xFF_11_22_33.toInt())", "0Xff112233", "0xFF112233u", "Color.valueOf(0.5f, 0.1f, 1f).toArgb()", "Color.rgb(1, 2, 3)", "Color.argb(1, 2, 3, 4)",
            "Color.WHITE", "Color.HSVToColor(hsv)", "Color.parseColor(\"red\")", "android.graphics.Color.RED", "getColor(R.color.accent)", "getColor(android.R.color.white)"
        ).forEach { assertTrue(it, byHand.containsMatchIn(it)) }
        listOf(
            "color(Palette.CARD)", "Color.TRANSPARENT", "Color.parseColor(hex)", "private const val NOTICE = 0x414549", "put(it.toInt() and 0xFF)", "0xFF112233445566L",
            "\"1 / 3\"", "\"#%d\"", "ForegroundColorSpan(colorInt)", "R.string.color_note"
        ).forEach { assertTrue(it, !byHand.containsMatchIn(it)) }
    }

    @Test
    fun noScreenWritesAColorByHand() {
        val own = setOf("Palette.kt", "AegisShieldStageView.kt", "NodeTerminalLog.kt") // the shield and a log line's level draw with their own
        assertTrue("the screens are read", sources.size >= 15)
        val found = sources.filter { it.name !in own }.flatMap { f ->
            f.readLines().mapIndexedNotNull { i, line -> if (byHand.containsMatchIn(line)) "${f.name}:${i + 1} ${line.trim()}" else null }
        }
        assertEquals(emptyList<String>(), found)
    }

    @Test
    fun everyNameIsAColorAndIsUsed() {
        assertTrue("the palette is read", colors.size >= 30)
        val palette = sources.single { it.name == "Palette.kt" }.readText().substringAfter("fun chipOf")
        val screens = sources.filter { it.name != "Palette.kt" }.joinToString("\n") { it.readText() }
        assertEquals(emptyList<String>(), colors.keys.filter { !Regex("Palette\\.$it\\b").containsMatchIn(screens) && !Regex("\\b$it\\b").containsMatchIn(palette) })
    }

    @Test
    fun everyStateHasItsChipAndStatesThatDifferLookDifferent() {
        val chips = NodeUiState.values().associateWith { Palette.chipOf(it) }
        assertEquals(chips[NodeUiState.OFF], chips[NodeUiState.PAUSED])
        assertEquals(chips[NodeUiState.CHECKING], chips[NodeUiState.RUNNING])
        assertEquals(5, chips.values.toSet().size)
    }

    private fun light(hex: String): Double {
        val (r, g, b) = listOf(1, 3, 5).map { hex.substring(it, it + 2).toInt(16) / 255.0 }
            .map { if (it <= 0.03928) it / 12.92 else Math.pow((it + 0.055) / 1.055, 2.4) }
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    private fun contrast(words: String, ground: String): Double {
        val (a, b) = listOf(light(words), light(ground)).sortedDescending()
        return (a + 0.05) / (b + 0.05)
    }

    @Test
    fun wordsCanBeReadOnTheirGround() {
        assertEquals(21.0, contrast("#FFFFFF", "#000000"), 0.01)
        val pairs = with(Palette) {
            listOf(
                BAR_TEXT to BAR, BAR_SUB to BAR, HEADLINE to PAGE, SUB to PAGE, NOTE to PAGE, LINK to PAGE, ACCENT to PAGE,
                TEXT to CARD, LABEL to CARD, SUB to CARD, NOTE to CARD, ACCENT to CARD, LINK to CARD, ACCENT to CHIP,
                ON_PRIMARY to PRIMARY, STOP_TEXT to STOP, TERMINAL_TEXT to TERMINAL, TERMINAL_DIM to TERMINAL
            )
        } + NodeUiState.values().map { Palette.chipOf(it) }.map { (ground, words) -> words to ground }
        // Weak since before this file: the stop button (3.95) and the time in the log (3.80). The new look has to mend them; no third may come.
        val weak = setOf(Palette.STOP_TEXT to Palette.STOP, Palette.TERMINAL_DIM to Palette.TERMINAL)
        assertEquals(weak, pairs.filter { (words, ground) -> contrast(words, ground) < 4.5 }.toSet())
    }
}
