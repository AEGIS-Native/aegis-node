package aegis.node.platform

/** Local diagnostic consent only. Never an execution grant or a CPU budget.
 * All resource limits come from the local owner, not the mission. */
internal data class BackgroundPolicy(
    val generation: Long,
    val minimumBattery: Int,
    val requireCharging: Boolean,
    val allowPowerSaver: Boolean,
    val minimumFreeMemory: Long
) {
    fun valid(): Boolean = generation > 0 && validOwnerBatteryLimit(minimumBattery) &&
        minimumFreeMemory > 0
    fun permits(sample: AndroidResourceSample?, now: Long): Boolean =
        valid() && sample != null && now > 0 &&
        sample.observedAtMs in 1..now && now - sample.observedAtMs < 5000 &&
        sample.permitsPowerThermal(minimumBattery, requireCharging, allowPowerSaver, minimumFreeMemory)
}
internal enum class BackgroundObservation { UNAVAILABLE, RESTRICTED, SAFE_OBSERVED }
internal fun observeBackground(policy: BackgroundPolicy, sample: AndroidResourceSample?, now: Long): BackgroundObservation =
    when {
        sample == null || now <= 0 || sample.observedAtMs !in 1..now ||
            now - sample.observedAtMs >= 5000 -> BackgroundObservation.UNAVAILABLE
        policy.permits(sample, now) -> BackgroundObservation.SAFE_OBSERVED
        else -> BackgroundObservation.RESTRICTED
    }
/** Closed display label for a restricted observation; same checks as permitsPowerThermal. */
/** Cool again after heat, or warm at a start: the temperature is watched for a while before any work. A cool phone never comes here. */
internal const val SETTLING = "settling"
internal fun safetyRestrictionReason(policy: BackgroundPolicy, sample: AndroidResourceSample?, now: Long): String {
    if (sample == null || now <= 0 || sample.observedAtMs !in 1..now ||
        now - sample.observedAtMs >= 5000) return "unavailable"
    if (policy.generation <= 0 || !validOwnerBatteryLimit(policy.minimumBattery) ||
        policy.minimumFreeMemory <= 0L) return "unavailable"
    if (policy.permits(sample, now)) return ""
    return when {
        sample.batteryPercent !in 0..100 -> "unavailable"
        !sample.batterySafe || (!sample.charging && sample.batteryPercent <= 20) -> "battery"
        policy.minimumBattery != NO_OWNER_BATTERY_LIMIT &&
            sample.batteryPercent < policy.minimumBattery -> "battery"
        policy.requireCharging && !sample.charging -> "charger"
        !sample.thermalSafe -> if (sample.thermalWaitMs > 0) SETTLING else "heat"
        sample.powerSaveMode && !policy.allowPowerSaver -> "power saver"
        sample.lowMemory || sample.availableMemoryBytes < policy.minimumFreeMemory -> "memory"
        else -> "unavailable"
    }
}
