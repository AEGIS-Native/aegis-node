package aegis.node.platform

import kotlin.math.abs
import kotlin.math.exp

/** What the shield does. The motion is the state: a person sees it before a word is read. */
internal enum class StageMode { REST, LISTEN, SEARCH, WORK, DONE, STOPPED }

/** Speeds in turns a second, the rest as shares from 0 to 1; arc is the gold ring in hundredths of a circle.
 * Every number is the approved drawing's (dec:50789). */
internal data class StageLook(
    val outer: Float,
    val inner: Float,
    val sweepSpeed: Float,
    val ringSpeed: Float,
    val signalSpeed: Float,
    val haloSpeed: Float,
    val gold: Float,
    val arc: Float,
    val sweep: Float,
    val rings: Float,
    val signals: Float,
    val light: Float,
    val saturation: Float,
    val amber: Float,
    /** The light in the middle of the shield: only while the phone works (Founder 3547). */
    val nucleus: Float
) {
    companion object {
        private val SEARCH = StageLook(
            outer = 1 / 44f, inner = 1 / 30f, sweepSpeed = 1 / 11f, ringSpeed = 1 / 4.6f, signalSpeed = 1 / 3.2f, haloSpeed = 1 / 6f,
            gold = 0f, arc = 22f, sweep = 1f, rings = 1f, signals = 1f, light = 1f, saturation = 1f, amber = 0f, nucleus = 0f
        )
        private val REST = SEARCH.copy(
            outer = 0f, inner = 0f, sweepSpeed = 0f, ringSpeed = 0f, signalSpeed = 0f,
            sweep = 0f, rings = 0f, signals = 0f, light = 0.72f, saturation = 0.55f
        )

        fun of(mode: StageMode): StageLook = when (mode) {
            StageMode.SEARCH -> SEARCH
            StageMode.LISTEN -> SEARCH.copy(sweep = 0f) // it waits to be called, it does not look around
            StageMode.WORK -> SEARCH.copy(
                outer = 1 / 12f, inner = 1 / 8f, sweepSpeed = 1 / 2.8f, signalSpeed = 1 / 1.4f, haloSpeed = 1 / 2.6f,
                gold = 1f, light = 1.18f, saturation = 1.12f, nucleus = 1f
            )
            StageMode.DONE -> SEARCH.copy(ringSpeed = 1 / 1.8f, gold = 1f, arc = 100f, light = 1.25f)
            StageMode.REST -> REST
            StageMode.STOPPED -> REST.copy(light = 0.6f, saturation = 0.5f, amber = 1f)
        }
    }
}

/** Where every moving part stands now. A change of state changes where the values go, never where they are: nothing jumps. */
internal class StageMotion(mode: StageMode) {
    var mode: StageMode = mode
        private set
    var look: StageLook = StageLook.of(mode)
        private set

    // phases, each from 0 to 1
    var outer = 0f; private set
    var inner = 0f; private set
    var sweep = 0f; private set
    var ring = 0f; private set
    var signal = 0f; private set
    var halo = 0f; private set
    var floating = 0f; private set
    var gold = 0f; private set
    var nucleus = 0f; private set
    private var goldSpeed = if (mode == StageMode.WORK) GOLD_SPEED else 0f

    /** At rest and arrived there: nothing turns any more. */
    val onlyBreathes: Boolean
        get() = (mode == StageMode.REST || mode == StageMode.STOPPED) && goldSpeed == 0f && look.copy(arc = 0f) == StageLook.of(mode).copy(arc = 0f)

    fun goTo(next: StageMode) {
        mode = next
    }

    /** For a phone that wants no motion: the end of the change at once. */
    fun settle() {
        look = StageLook.of(mode)
        goldSpeed = if (mode == StageMode.WORK) GOLD_SPEED else 0f
    }

    fun step(seconds: Float) {
        val dt = seconds.coerceIn(0f, LONGEST_STEP)
        val to = StageLook.of(mode)
        val slow = 1f - exp(-dt / 0.35f)
        val soft = 1f - exp(-dt / 0.2f)
        val from = look
        look = StageLook(
            outer = near(from.outer, to.outer, slow),
            inner = near(from.inner, to.inner, slow),
            sweepSpeed = near(from.sweepSpeed, to.sweepSpeed, slow),
            ringSpeed = near(from.ringSpeed, to.ringSpeed, slow),
            signalSpeed = near(from.signalSpeed, to.signalSpeed, slow),
            haloSpeed = near(from.haloSpeed, to.haloSpeed, slow),
            gold = near(from.gold, to.gold, soft),
            // An unseen ring takes its first length at once: a new job does not begin with a closed ring that opens.
            arc = if (from.gold == 0f) to.arc else if (to.gold == 0f) from.arc else near(from.arc, to.arc, 1f - exp(-dt / 0.25f)),
            sweep = near(from.sweep, to.sweep, soft),
            rings = near(from.rings, to.rings, soft),
            signals = near(from.signals, to.signals, soft),
            light = near(from.light, to.light, soft),
            saturation = near(from.saturation, to.saturation, soft),
            amber = near(from.amber, to.amber, soft),
            nucleus = near(from.nucleus, to.nucleus, soft)
        )
        goldSpeed = near(goldSpeed, if (mode == StageMode.WORK) GOLD_SPEED else 0f, slow)
        outer = turn(outer, look.outer, dt)
        inner = turn(inner, look.inner, dt)
        sweep = turn(sweep, look.sweepSpeed, dt)
        ring = turn(ring, look.ringSpeed, dt)
        signal = turn(signal, look.signalSpeed, dt)
        halo = turn(halo, look.haloSpeed, dt)
        floating = turn(floating, 1 / 7f, dt)
        gold = turn(gold, goldSpeed, dt)
        nucleus = turn(nucleus, 1 / 3f, dt)
    }

    companion object {
        const val LONGEST_STEP = 0.1f
        private const val GOLD_SPEED = 1 / 3.4f

        private fun turn(phase: Float, speed: Float, dt: Float): Float = (phase + speed * dt) % 1f

        private fun near(from: Float, to: Float, share: Float): Float {
            val next = from + (to - from) * share
            return if (abs(to - next) < 0.0005f) to else next
        }

        /** The curves of a style sheet: ease-in (0.42, 1), ease-out (0, 0.58), ease-in-out (0.42, 0.58). */
        fun ease(x1: Float, x2: Float, t: Float): Float {
            if (t <= 0f) return 0f
            if (t >= 1f) return 1f
            var low = 0f
            var high = 1f
            repeat(14) {
                val s = (low + high) / 2
                val x = 3 * (1 - s) * (1 - s) * s * x1 + 3 * (1 - s) * s * s * x2 + s * s * s
                if (x < t) low = s else high = s
            }
            val s = (low + high) / 2
            return 3 * (1 - s) * s * s + s * s * s
        }

        /** There and back, both ways eased: 0 at the ends of a phase, 1 in its middle. */
        fun swing(phase: Float): Float = ease(0.42f, 0.58f, if (phase < 0.5f) phase * 2 else (1 - phase) * 2)
    }
}
