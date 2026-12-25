package aegis.node.platform

import android.content.Context

/** One small store for the three-step setup: whether setup is confirmed and the
 * Settings draft. Existing saved owner limits live in AndroidBackground's prefs and
 * are read as owner choices (never replaced by recommended values). */
internal class SettingsStore(context: Context) {
    private val appPrefs = context.getSharedPreferences(APP_PREFS, Context.MODE_PRIVATE)
    private val backgroundPrefs = context.getSharedPreferences(BACKGROUND_PREFS, Context.MODE_PRIVATE)

    fun setupConfirmed(): Boolean = appPrefs.getBoolean(KEY_SETUP_CONFIRMED, false)

    fun startAfterRestart(): Boolean = appPrefs.getBoolean(KEY_START_AGAIN, true)

    /** Which version of the words beside Start this owner has read and pressed on. A later version turns nothing on that needs newer words. */
    fun startTextRead(): Int = appPrefs.getInt(KEY_START_TEXT, 0)
    fun startTextIsRead(): Boolean = startTextRead() >= START_TEXT
    fun noteStartTextRead() { appPrefs.edit().putInt(KEY_START_TEXT, START_TEXT).commit() }
    /** Android's own question about installing is put once in the life of the app (one yes: Start). */
    fun askedToInstall(): Boolean = appPrefs.getBoolean(KEY_ASKED_INSTALL, false)
    fun noteAskedToInstall() { appPrefs.edit().putBoolean(KEY_ASKED_INSTALL, true).commit() }
    /** Start was tapped and Android's settings are open: go on when the person comes back. Kept, because Android may end the app at that yes. */
    fun startWaits(nowMs: Long) { appPrefs.edit().putLong(KEY_START_WAITS, nowMs).commit() }
    fun takeStartWaits(nowMs: Long): Boolean {
        val at = appPrefs.getLong(KEY_START_WAITS, 0)
        if (at != 0L) appPrefs.edit().remove(KEY_START_WAITS).commit()
        return at != 0L && nowMs - at in 0..600_000L
    }

    fun setSetupConfirmed(confirmed: Boolean) {
        appPrefs.edit().putBoolean(KEY_SETUP_CONFIRMED, confirmed).apply()
    }

    /** A connected phone that has saved limits (including a paused policy) opens on Running. */
    fun hasSavedLimits(): Boolean {
        if (appPrefs.getBoolean(KEY_LIMITS_SAVED, false)) return true
        return backgroundPrefs.contains("generation") ||
            backgroundPrefs.contains("battery") ||
            backgroundPrefs.contains("memory") ||
            backgroundPrefs.contains("charging") ||
            backgroundPrefs.contains("saver") ||
            backgroundPrefs.contains("cpu_minutes")
    }

    fun readSavedOwnerLimits(): OwnerSavedLimits {
        if (appPrefs.getBoolean(KEY_LIMITS_SAVED, false)) {
            return OwnerSavedLimits(
                batteryPercent = if (appPrefs.contains(KEY_BATTERY_PERCENT)) {
                    if (appPrefs.getBoolean(KEY_BATTERY_CAP, true)) appPrefs.getInt(KEY_BATTERY_PERCENT, 30)
                    else NO_OWNER_BATTERY_LIMIT
                } else null,
                chargingOnly = if (appPrefs.contains(KEY_CHARGING_ONLY)) {
                    appPrefs.getBoolean(KEY_CHARGING_ONLY, false)
                } else null,
                memoryMiB = if (appPrefs.contains(KEY_MEMORY_MIB)) {
                    appPrefs.getLong(KEY_MEMORY_MIB, 0L)
                } else null,
                cpuMinutes = if (appPrefs.contains(KEY_CPU_MINUTES)) {
                    if (appPrefs.getBoolean(KEY_CPU_CAP, true)) appPrefs.getInt(KEY_CPU_MINUTES, 60)
                    else ContinuousAllocation.NO_OWNER_CAP
                } else null,
                allowPowerSaver = if (appPrefs.contains(KEY_ALLOW_POWER_SAVER)) {
                    appPrefs.getBoolean(KEY_ALLOW_POWER_SAVER, false)
                } else null,
                startAfterRestart = startAfterRestart()
            )
        }
        return OwnerSavedLimits(
            batteryPercent = if (backgroundPrefs.contains("battery")) {
                backgroundPrefs.getInt("battery", NO_OWNER_BATTERY_LIMIT)
            } else null,
            chargingOnly = if (backgroundPrefs.contains("charging")) {
                backgroundPrefs.getBoolean("charging", true)
            } else null,
            memoryMiB = if (backgroundPrefs.contains("memory")) {
                backgroundPrefs.getLong("memory", 0L)
            } else null,
            cpuMinutes = if (backgroundPrefs.contains("cpu_minutes")) {
                backgroundPrefs.getInt("cpu_minutes", ContinuousAllocation.NO_OWNER_CAP)
            } else null,
            allowPowerSaver = if (backgroundPrefs.contains("saver")) {
                backgroundPrefs.getBoolean("saver", false)
            } else null
        )
    }

    /** The hour a day that versions before 7 recommended goes, once, with the update; any other limit is the owner's own and stays.
     * Both places are written: what is saved, and what is in force, also for a Node that is working at this moment or is off. */
    fun dropOldCpuAdvice() {
        if (appPrefs.getBoolean(KEY_OLD_CPU_LOOKED, false)) return
        appPrefs.edit().putBoolean(KEY_OLD_CPU_LOOKED, true).commit()
        if (!SettingsResolver.isOldCpuAdvice(startTextRead(), readSavedOwnerLimits().cpuMinutes)) return
        appPrefs.edit().putBoolean(KEY_CPU_CAP, false).putInt(KEY_CPU_MINUTES, SettingsDraft.OLD_CPU_MINUTES).commit()
        if (backgroundPrefs.contains("cpu_minutes")) backgroundPrefs.edit().putInt("cpu_minutes", ContinuousAllocation.NO_OWNER_CAP).commit()
    }

    fun saveDraft(draft: SettingsDraft, setupConfirmed: Boolean = true) {
        appPrefs.edit()
            .putBoolean(KEY_LIMITS_SAVED, true)
            .putBoolean(KEY_BATTERY_CAP, draft.batteryCap)
            .putInt(KEY_BATTERY_PERCENT, draft.batteryPercent)
            .putBoolean(KEY_CHARGING_ONLY, draft.chargingOnly)
            .putLong(KEY_MEMORY_MIB, draft.memoryMiB)
            .putBoolean(KEY_CPU_CAP, draft.cpuCap)
            .putInt(KEY_CPU_MINUTES, draft.cpuMinutes)
            .putBoolean(KEY_ALLOW_POWER_SAVER, draft.allowPowerSaver)
            .putBoolean(KEY_START_AGAIN, draft.startAfterRestart)
            .putBoolean(KEY_SETUP_CONFIRMED, setupConfirmed)
            .apply()
    }

    companion object {
        const val APP_PREFS = "android-node-ux-v1"
        const val BACKGROUND_PREFS = "background-observation-v1"
        /** 1: work without rest, also on battery; a page of the Hub once a day; updates by itself (CLO, version 7). Goes up when the words promise more. */
        /** The words beside Start, by number. It goes up when they say something new that an owner agrees to; the work without a mission waits for the newest. */
        /** 3: the words say that tests run on the phone, and programs that other people wrote (version 12). A phone that read number 2 reads them again. */
        const val START_TEXT = 3
        private const val KEY_OLD_CPU_LOOKED = "old_cpu_looked"
        private const val KEY_START_TEXT = "start_text_read"
        private const val KEY_ASKED_INSTALL = "asked_install"
        private const val KEY_START_WAITS = "start_waits"
        private const val KEY_LIMITS_SAVED = "limits_saved"
        private const val KEY_SETUP_CONFIRMED = "setup_confirmed"
        private const val KEY_BATTERY_CAP = "battery_cap"
        private const val KEY_BATTERY_PERCENT = "battery_percent"
        private const val KEY_CHARGING_ONLY = "charging_only"
        private const val KEY_MEMORY_MIB = "memory_mib"
        private const val KEY_CPU_CAP = "cpu_cap"
        private const val KEY_CPU_MINUTES = "cpu_minutes"
        // Once on, always on (Founder 3544). Up to version code 4 "off" was the default and was stored with every
        // save, so it is nobody's choice; an "off" under this key is made by hand and is kept.
        private const val KEY_START_AGAIN = "start_after_restart_chosen"
        private const val KEY_ALLOW_POWER_SAVER = "allow_power_saver"
    }
}
