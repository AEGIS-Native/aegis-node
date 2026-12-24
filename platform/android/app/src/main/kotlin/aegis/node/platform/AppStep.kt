package aegis.node.platform

/** The three guided app steps (dec:48441, android-node-app-ux-v1). */
internal enum class AppStep { CONNECT, SETTINGS, RUNNING }

/** One pure decision for which step a phone shows. */
internal object StepRouter {
    fun decide(connected: Boolean, hasSavedLimits: Boolean, setupConfirmed: Boolean): AppStep = when {
        !connected -> AppStep.CONNECT
        !hasSavedLimits && !setupConfirmed -> AppStep.SETTINGS
        else -> AppStep.RUNNING
    }
}

/** Owner's saved resource limits, or null for a field the owner never set.
 * -1 keeps the existing meaning for "no owner minimum battery" and "no owner CPU cap". */
internal data class OwnerSavedLimits(
    val batteryPercent: Int? = null,
    val chargingOnly: Boolean? = null,
    val memoryMiB: Long? = null,
    val cpuMinutes: Int? = null,
    val allowPowerSaver: Boolean? = null,
    val startAfterRestart: Boolean? = null
)

/** Draft values edited on the Settings step and used by Start. */
internal data class SettingsDraft(
    val batteryCap: Boolean = true,
    val batteryPercent: Int = RECOMMENDED_BATTERY_PERCENT,
    val chargingOnly: Boolean = false,
    val memoryMiB: Long = 1024L,
    /** No limit of a day unless the owner sets one: a Node works without rest (Founder 3581). */
    val cpuCap: Boolean = false,
    val cpuMinutes: Int = OLD_CPU_MINUTES,
    val allowPowerSaver: Boolean = false,
    /** Never recommended silently: it stays off until the owner turns it on. */
    val startAfterRestart: Boolean = true
) {
    companion object {
        const val RECOMMENDED_BATTERY_PERCENT = 30
        /** What versions before 7 recommended; now only where the slider of an owner without a limit has its number. */
        const val OLD_CPU_MINUTES = 60

        fun recommendedMemoryMiB(totalRamMiB: Long): Long =
            (totalRamMiB / 8L).coerceAtLeast(1L)

        fun recommended(totalRamMiB: Long): SettingsDraft = SettingsDraft(
            batteryCap = true,
            batteryPercent = RECOMMENDED_BATTERY_PERCENT,
            chargingOnly = false,
            memoryMiB = recommendedMemoryMiB(totalRamMiB),
            cpuCap = false,
            allowPowerSaver = false
        )
    }

    fun ownerBatteryChoice(): Int =
        if (batteryCap) batteryPercent else NO_OWNER_BATTERY_LIMIT

    fun ownerCpuChoice(): Int =
        if (cpuCap) cpuMinutes else ContinuousAllocation.NO_OWNER_CAP

    fun effectiveBatteryPercent(): Int = HomeScreen.effectiveBatteryPercent(ownerBatteryChoice())

    fun isBatteryRecommended(): Boolean =
        batteryCap && batteryPercent == RECOMMENDED_BATTERY_PERCENT

    fun isPowerRecommended(): Boolean =
        !chargingOnly && effectiveBatteryPercent() == RECOMMENDED_BATTERY_PERCENT

    fun isCpuRecommended(): Boolean =
        !cpuCap

    fun isMemoryRecommended(totalRamMiB: Long): Boolean =
        memoryMiB == recommendedMemoryMiB(totalRamMiB)

    fun isPowerSaverRecommended(): Boolean = !allowPowerSaver

    fun isRecommended(totalRamMiB: Long): Boolean = isBatteryRecommended() && isPowerRecommended() &&
        isCpuRecommended() && isMemoryRecommended(totalRamMiB) && isPowerSaverRecommended()
}

/** The sliders' steps: battery from 20 to 90 percent by five, CPU from one hour to no limit by the hour. */
internal object SettingsScale {
    const val BATTERY_STEPS = 14
    const val CPU_STEPS = 23

    fun battery(step: Int): Int = 20 + step.coerceIn(0, BATTERY_STEPS) * 5
    fun batteryStep(percent: Int): Int = ((percent - 20) / 5).coerceIn(0, BATTERY_STEPS)

    /** Null at the right end: no limit of the owner's. */
    fun cpuMinutes(step: Int): Int? = if (step >= CPU_STEPS) null else (step.coerceAtLeast(0) + 1) * 60
    fun cpuStep(minutes: Int?): Int = if (minutes == null) CPU_STEPS else (minutes / 60 - 1).coerceIn(0, CPU_STEPS - 1)
}

/** Recommended values fill only fields the owner never set; saved owner choices stay. */
internal object SettingsResolver {
    /** What the node enforces now: the running service's policy when there is one, else the saved
     * Settings. A Settings draft is editor state only and is never an input here. */
    fun inForce(
        policy: BackgroundPolicy?,
        cpuMinutes: Int?,
        saved: OwnerSavedLimits,
        totalRamMiB: Long
    ): SettingsDraft {
        val savedDraft = resolve(saved, totalRamMiB)
        if (policy == null) return savedDraft
        val cpu = cpuMinutes?.takeIf { ContinuousAllocation.valid(it) }
            ?: ContinuousAllocation.NO_OWNER_CAP
        return savedDraft.copy(
            batteryCap = policy.minimumBattery != NO_OWNER_BATTERY_LIMIT,
            batteryPercent = if (policy.minimumBattery == NO_OWNER_BATTERY_LIMIT) savedDraft.batteryPercent
                else policy.minimumBattery.coerceIn(0, 100),
            chargingOnly = policy.requireCharging,
            memoryMiB = (policy.minimumFreeMemory / 1048576L).coerceAtLeast(1L),
            cpuCap = cpu != ContinuousAllocation.NO_OWNER_CAP,
            cpuMinutes = if (cpu == ContinuousAllocation.NO_OWNER_CAP) savedDraft.cpuMinutes
                else cpu.coerceIn(0, ContinuousAllocation.MAX_SERIAL_MINUTES),
            allowPowerSaver = policy.allowPowerSaver
        )
    }

    /** Only the exact hour, and only from an owner who has not yet read the words of version 7. */
    fun isOldCpuAdvice(startTextRead: Int, savedCpuMinutes: Int?): Boolean = startTextRead == 0 && savedCpuMinutes == SettingsDraft.OLD_CPU_MINUTES

    fun resolve(owner: OwnerSavedLimits, totalRamMiB: Long): SettingsDraft {
        val recommended = SettingsDraft.recommended(totalRamMiB)
        val battery = owner.batteryPercent?.takeIf { validOwnerBatteryLimit(it) }
        val batteryCap = when {
            owner.batteryPercent == null -> recommended.batteryCap
            battery == null -> recommended.batteryCap
            else -> battery != NO_OWNER_BATTERY_LIMIT
        }
        val batteryPercent = if (battery == null || battery == NO_OWNER_BATTERY_LIMIT) {
            recommended.batteryPercent
        } else {
            battery.coerceIn(0, 100)
        }
        val cpu = owner.cpuMinutes?.takeIf { ContinuousAllocation.valid(it) }
        val cpuCap = when {
            owner.cpuMinutes == null -> recommended.cpuCap
            cpu == null -> recommended.cpuCap
            else -> cpu != ContinuousAllocation.NO_OWNER_CAP
        }
        val cpuMinutes = if (cpu == null || cpu == ContinuousAllocation.NO_OWNER_CAP) {
            recommended.cpuMinutes
        } else {
            cpu.coerceIn(0, ContinuousAllocation.MAX_SERIAL_MINUTES)
        }
        val maxRam = totalRamMiB.coerceAtLeast(1L)
        val memory = owner.memoryMiB?.takeIf { it in 1L..maxRam } ?: recommended.memoryMiB
        return SettingsDraft(
            batteryCap = batteryCap,
            batteryPercent = batteryPercent,
            chargingOnly = owner.chargingOnly ?: recommended.chargingOnly,
            memoryMiB = memory,
            cpuCap = cpuCap,
            cpuMinutes = cpuMinutes,
            allowPowerSaver = owner.allowPowerSaver ?: recommended.allowPowerSaver,
            startAfterRestart = owner.startAfterRestart ?: true
        )
    }
}
