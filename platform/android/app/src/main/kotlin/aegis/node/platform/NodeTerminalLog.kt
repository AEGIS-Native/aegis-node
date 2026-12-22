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
 * Never invents progress; deduplicates identical consecutive state ticks from the 1s UI refresh loop. */
internal class NodeTerminalLog(
    private val maxEntries: Int = 20,
    private val timeZone: TimeZone = TimeZone.getDefault()
) {
    private val entries = ArrayDeque<NodeTerminalEvent>(maxEntries)
    private var lastSnapshotKey: String? = null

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
    fun appendFromSnapshot(snapshot: NodeLiveSnapshot, nowMs: Long) {
        val key = listOf(
            snapshot.state.name,
            snapshot.activeMissionName.orEmpty(),
            snapshot.blockedReason.orEmpty(),
            snapshot.missionsDoneToday.toString()
        ).joinToString("|")
        if (key == lastSnapshotKey) return
        lastSnapshotKey = key

        when (snapshot.state) {
            NodeUiState.OFF -> append(nowMs, "off", NodeTerminalLevel.INFO, "node stopped")
            NodeUiState.PAUSED -> append(nowMs, "paused", NodeTerminalLevel.WAIT, "paused by owner")
            NodeUiState.CHECKING -> append(nowMs, "check", NodeTerminalLevel.INFO, "polling Hub for matching work")
            NodeUiState.RUNNING -> {
                val mission = snapshot.activeMissionName?.takeIf { it.isNotBlank() } ?: "mission"
                append(nowMs, "running", NodeTerminalLevel.INFO, "working on $mission")
            }
            NodeUiState.SUBMITTED -> {
                val cpuSec = snapshot.cpuUsedUsToday / 1_000_000.0
                val cpuText = String.format(Locale.US, "%.1fs CPU", cpuSec)
                append(
                    nowMs,
                    "done",
                    NodeTerminalLevel.DONE,
                    "submitted (${snapshot.missionsDoneToday} today, $cpuText)"
                )
            }
            NodeUiState.WAITING -> {
                val nextText = snapshot.nextWakeMinutes?.let { "next check ~$it min (Android schedule)" }
                    ?: "waiting for matching work"
                val detail = snapshot.blockedReason?.takeIf { it.isNotBlank() } ?: nextText
                append(nowMs, "resting", NodeTerminalLevel.WAIT, detail)
            }
            NodeUiState.BLOCKED -> {
                val reason = snapshot.blockedReason?.takeIf { it.isNotBlank() } ?: "device limits active"
                append(nowMs, "blocked", NodeTerminalLevel.WARN, reason)
            }
        }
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
        lastSnapshotKey = null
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
