package aegis.node.platform

import java.time.Instant
import java.time.ZoneId
import java.util.Locale

/** Job counts kept next to missions_today: all-time total, current calendar-month
 * count, the last job's id and title, and a marker for a job counted by the
 * previous build that had no total yet. */
internal data class JobHistory(
    val total: Long = 0L,
    val monthKey: String = "",
    val monthCount: Long = 0L,
    val lastJobId: String? = null,
    val lastJobTitle: String? = null,
    val legacyDone: Boolean = false
)

internal object JobCounter {
    fun monthKey(nowMs: Long, zone: ZoneId = ZoneId.systemDefault()): String {
        val date = Instant.ofEpochMilli(nowMs).atZone(zone)
        return String.format(Locale.ROOT, "%04d-%02d", date.year, date.monthValue)
    }

    fun monthCount(history: JobHistory, nowMs: Long, zone: ZoneId = ZoneId.systemDefault()): Long =
        if (history.monthKey == monthKey(nowMs, zone)) history.monthCount.coerceAtLeast(0L) else 0L

    fun recordJob(
        history: JobHistory,
        nowMs: Long,
        jobId: String?,
        jobTitle: String?,
        zone: ZoneId = ZoneId.systemDefault()
    ): JobHistory {
        val key = monthKey(nowMs, zone)
        val baseMonth = if (history.monthKey == key) history.monthCount.coerceAtLeast(0L) else 0L
        val cleanId = jobId?.trim()?.takeIf { it.isNotEmpty() }
        val cleanTitle = jobTitle?.trim()?.takeIf { it.isNotEmpty() }
        return history.copy(
            total = history.total.coerceAtLeast(0L) + 1L,
            monthKey = key,
            monthCount = baseMonth + 1L,
            lastJobId = if (cleanId != null) cleanId else history.lastJobId,
            lastJobTitle = if (cleanId != null) cleanTitle else history.lastJobTitle
        )
    }
}
