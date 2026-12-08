package aegis.node.platform

internal enum class NodeUiState(val label: String) {
    OFF("Off"),
    WAITING("Waiting for next wake"),
    CHECKING("Checking"),
    RUNNING("Running mission"),
    SUBMITTED("Submitted"),
    PAUSED("Paused"),
    BLOCKED("Blocked")
}

internal data class NodeLiveSnapshot(
    val state: NodeUiState,
    val blockedReason: String?,
    val lastWakeMs: Long,
    val nextWakeMinutes: Int?,
    val wakesToday: Long,
    val missionsDoneToday: Long,
    val cpuUsedUsToday: Long,
    val cpuLimitUsToday: Long,
    val activeMissionName: String?,
    val activeElapsedSec: Long,
    val activeCpuUsedUs: Long,
    val activeCpuReservedUs: Long
)

internal object NodeLiveStatus {
    fun validateSliderLimits(
        batteryPercent: Int,
        memoryMiB: Long,
        totalRamMiB: Long,
        cpuMinutesPerDay: Int = 10
    ): String? {
        if (batteryPercent !in 0..100) {
            return "Battery limit must be within 0–100%"
        }
        val maxMem = totalRamMiB.coerceAtLeast(1L)
        if (memoryMiB !in 1L..maxMem) {
            return "Memory limit must be within 1–$maxMem MiB"
        }
        if (cpuMinutesPerDay !in 0..60) {
            return "CPU allowance must be within 0–60 min/day"
        }
        return null
    }

    fun formatNextWake(state: NodeUiState, lastWakeMs: Long, nowMs: Long, periodMs: Long): String {
        if (state != NodeUiState.WAITING && state != NodeUiState.SUBMITTED) {
            return "Next wake: inactive"
        }
        val remainingMs = if (lastWakeMs > 0L && nowMs >= lastWakeMs) {
            (lastWakeMs + periodMs - nowMs).coerceAtLeast(60_000L)
        } else {
            periodMs
        }
        val mins = ((remainingMs + 59_999L) / 60_000L).toInt().coerceAtLeast(1)
        return "Next wake: about $mins min, decided by Android"
    }

    fun shouldPulse(state: NodeUiState, animatorDurationScale: Float): Boolean =
        animatorDurationScale > 0f && (state == NodeUiState.CHECKING || state == NodeUiState.RUNNING)

    fun badgeText(state: NodeUiState, blockedReason: String?): String =
        if (state == NodeUiState.BLOCKED && !blockedReason.isNullOrBlank()) {
            "Blocked: $blockedReason"
        } else {
            state.label
        }
}
