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
