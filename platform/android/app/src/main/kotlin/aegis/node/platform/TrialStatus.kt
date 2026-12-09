package aegis.node.platform

// Display real local observations only. Loading a library never establishes
// enrollment, an executable lease, enforcement or permission to run a worker.
internal fun trialStatus(loaded: Boolean, sample: AndroidResourceSample?,
    paired: Boolean=false, foreground: Boolean=false, state: NodeUiState=NodeUiState.OFF): String = buildString {
    appendLine(if(foreground) "Node service: foreground" else "Node service: stopped")
    appendLine(if (loaded) "Native library: loaded" else "Native library: unavailable")
    appendLine(if(paired) "Enrollment: local credentials present (Hub status checked on Start)" else "Enrollment: local pairing incomplete")
    appendLine("Mission execution: "+when {
        !foreground -> "stopped"
        state==NodeUiState.BLOCKED -> "blocked by current checks"
        state==NodeUiState.RUNNING -> "turn in progress"
        state==NodeUiState.SUBMITTED -> "submission confirmed"
        else -> "checking / waiting for eligible work"
    })
    appendLine("CPU capacity / enforced limit: unverified")
    if (sample == null) {
        appendLine("Local resource observation: unavailable")
    } else {
        appendLine("Battery: ${sample.batteryPercent}%")
        appendLine("Charging: ${if (sample.charging) "yes" else "no"}")
        appendLine("Thermal: ${if (sample.thermalSafe) "safe range" else "restricted"}")
        appendLine("Power saver: ${if (sample.powerSaveMode) "on" else "off"}")
        appendLine("Available memory: ${sample.availableMemoryBytes / 1048576} MiB (observation only)")
        appendLine("Low memory: ${if (sample.lowMemory) "yes" else "no"}")
    }
}
