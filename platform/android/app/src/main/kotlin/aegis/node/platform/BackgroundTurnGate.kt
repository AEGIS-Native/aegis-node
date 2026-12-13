package aegis.node.platform

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** A resource read can block while the installer changes policy or stops.
 * Reuse the current token and generation; a read cannot renew authority. */
internal fun activeTurnSafety(stop: AtomicBoolean, policyCurrent: () -> Boolean,
    refresh: () -> Boolean, sampleSafe: () -> Boolean): Boolean {
    if (stop.get() || !policyCurrent() || stop.get()) return false
    if (!refresh() || stop.get()) return false
    if (!policyCurrent() || stop.get()) return false
    return sampleSafe() && !stop.get()
}

/** Process-wide fence for one OS wake. Cancellation does not release the
 * slot: only the exact runner's completion may do so, after native cleanup.
 * The durable Rust device lock remains the cross-process/restart authority. */
internal class BackgroundTurnGate {
    private val current = AtomicReference<AtomicBoolean?>(null)
    fun acquire(): AtomicBoolean? {
        val stop = AtomicBoolean(false)
        return if (current.compareAndSet(null, stop)) stop else null
    }
    fun stop(token: AtomicBoolean) {
        token.set(true)
    }
    fun stopCurrent(): Boolean {
        val active=current.get() ?: return false
        active.set(true);return true
    }
    fun release(token: AtomicBoolean): Boolean = current.compareAndSet(token, null)
}
