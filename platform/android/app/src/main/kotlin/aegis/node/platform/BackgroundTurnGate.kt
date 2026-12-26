package aegis.node.platform

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
