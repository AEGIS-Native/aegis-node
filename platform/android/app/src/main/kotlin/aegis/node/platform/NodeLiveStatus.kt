package aegis.node.platform

internal enum class NodeUiState(val label: String) {
    OFF("Off"),
    WAITING("Waiting for work"),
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
    internal data class ServiceCompletion(val blockedReason: String?)

    /** Only the matching runner may publish teardown. Pause disables
     * consent, not the responsibility to report a failed native turn. */
    fun serviceCompletion(expectedGeneration: Long, storedGeneration: Long,
        reason: String?, wasBlocked: Boolean, detail: String?): ServiceCompletion? {
        if (expectedGeneration <= 0L || expectedGeneration != storedGeneration) return null
        return ServiceCompletion(reason?.let {
            if (wasBlocked && !detail.isNullOrBlank()) detail else it
        })
    }

    fun validateSliderLimits(
        batteryPercent: Int,
        memoryMiB: Long,
        totalRamMiB: Long,
        cpuMinutesPerDay: Int = ContinuousAllocation.NO_OWNER_CAP
    ): String? {
        if (!validOwnerBatteryLimit(batteryPercent)) {
            return "Battery limit must be unset or within 0–100%"
        }
        val maxMem = totalRamMiB.coerceAtLeast(1L)
        if (memoryMiB !in 1L..maxMem) {
            return "Memory limit must be within 1–$maxMem MiB"
        }
        if (!ContinuousAllocation.valid(cpuMinutesPerDay)) {
            return "CPU allowance must be unset or within 0–1440 min/day"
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
        } else if (state == NodeUiState.WAITING && !blockedReason.isNullOrBlank()) {
            "Waiting: $blockedReason"
        } else {
            state.label
        }
}
