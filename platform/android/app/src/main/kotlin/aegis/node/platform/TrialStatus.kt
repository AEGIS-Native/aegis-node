package aegis.node.platform

// Display real local observations only. Loading a library never establishes
// enrollment, an executable lease, enforcement or permission to run a worker.
internal fun trialStatus(loaded: Boolean, sample: AndroidResourceSample?): String = buildString {
    appendLine("Trial build — Node inactive")
    appendLine(if (loaded) "Native library: loaded (proof not exercised)" else "Native library: unavailable")
    appendLine("Enrollment: not attempted")
    appendLine("Mission execution: disabled")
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
