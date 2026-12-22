package aegis.node.platform

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

internal enum class NodeTerminalLevel(val colorHex: Int) {
    INFO(0xFF93C5FD.toInt()),
    DONE(0xFF34D399.toInt()),
    WAIT(0xFFFBBF24.toInt()),
    WARN(0xFFF87171.toInt())
}

internal data class NodeTerminalEvent(
    val timestampMs: Long,
    val tag: String,
    val level: NodeTerminalLevel,
    val message: String
)

/** Bounded ring buffer of real local node events for the Step 3 terminal status strip (dec:48441).
 * Written by the engine at the moment a thing happens; the screen only reads it. */
internal class NodeTerminalLog(
    private val maxEntries: Int = 20,
    private val timeZone: TimeZone = TimeZone.getDefault()
) {
    private val entries = ArrayDeque<NodeTerminalEvent>(maxEntries)

    @Synchronized
    fun append(
        timestampMs: Long,
        tag: String,
        level: NodeTerminalLevel,
        message: String
    ) {
        val cleanTag = tag.trim().lowercase(Locale.US).ifEmpty { "info" }.take(8)
        val cleanMsg = message.trim()
        if (cleanMsg.isEmpty()) return
        if (entries.size >= maxEntries) {
            entries.removeFirst()
        }
        entries.addLast(NodeTerminalEvent(timestampMs, cleanTag, level, cleanMsg))
    }

    @Synchronized
    fun recent(limit: Int = 5): List<NodeTerminalEvent> {
        if (limit <= 0 || entries.isEmpty()) return emptyList()
        val start = (entries.size - limit).coerceAtLeast(0)
        return entries.toList().subList(start, entries.size)
    }

    @Synchronized
    fun clear() {
        entries.clear()
    }

    fun formatLine(event: NodeTerminalEvent): String {
        val fmt = SimpleDateFormat("HH:mm:ss", Locale.US).apply {
            this.timeZone = this@NodeTerminalLog.timeZone
        }
        val ts = fmt.format(Date(event.timestampMs))
        val paddedTag = event.tag.padEnd(8, ' ')
        return "$ts  $paddedTag ${event.message}"
    }

    @Synchronized
    fun renderLines(limit: Int = 5): List<String> = recent(limit).map(::formatLine)
}
