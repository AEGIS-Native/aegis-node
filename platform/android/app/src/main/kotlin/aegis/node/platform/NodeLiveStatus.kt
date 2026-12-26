package aegis.node.platform

internal enum class NodeUiState { OFF, WAITING, CHECKING, RUNNING, SUBMITTED, PAUSED, BLOCKED }

internal data class NodeLiveSnapshot(
    val state: NodeUiState,
    val blockedReason: String?,
    val lastWakeMs: Long,
    val lastAnswerMs: Long,
    val nextWakeMinutes: Int?,
    val wakesToday: Long,
    val missionsDoneToday: Long,
    val cpuUsedUsToday: Long,
    val cpuLimitUsToday: Long,
    val activeMissionName: String?,
    val activeElapsedSec: Long,
    val activeCpuUsedUs: Long,
    val activeCpuReservedUs: Long,
    val totalJobs: Long = 0L,
    val monthJobs: Long = 0L,
    val lastJobId: String? = null,
    val lastJobTitle: String? = null,
    val legacyJobDone: Boolean = false,
    val activeJobId: String? = null,
    val activeJobTitle: String? = null
)

internal object NodeLiveStatus {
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
}
