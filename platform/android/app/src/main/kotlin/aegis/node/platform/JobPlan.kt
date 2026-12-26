package aegis.node.platform

/** An Activity signals only. The service consumes a burst once, between children. */
internal class JobRefresh {
    private val pending = java.util.concurrent.atomic.AtomicBoolean(false)
    fun opened() = pending.set(true)
    fun requested() = pending.get()
    fun take() = pending.getAndSet(false)

    fun minutes(now: Long, jobs: Long, tests: Long): Int {
        if (requested()) return 0
        val left = minOf(jobs, tests) - now
        return if (left <= 0L) 0 else ((left + 59_999L) / 60_000L).toInt()
    }
}

internal data class CodeCell(val target: String, val n: Int, val d: Int, val w: Int, val known: Int, val upper: Int, val beat: Int) {
    fun valid() = n in 2..32 && w in 1..n/2 && d in 2..2*w && d % 2 == 0 &&
        known in 1..63 && upper in (known+1)..64 && beat in 0 until upper && target == "cw-$n-$d-$w"
    fun request() = "cw:$n:$d:$w:${maxOf(known, beat)+1}"
}

internal data class PhoneJob(val id: String, val kind: String, val mission: CompareMission?,
    val cells: List<CodeCell> = emptyList(), val project: String = "")

/** Only eligible work enters the queue. A newly eligible job goes before a second turn. */
internal class JobPlan {
    private val seen = mutableSetOf<String>()
    private val order = mutableListOf<String>()
    fun choose(ready: List<PhoneJob>, listed: Set<String>): PhoneJob? {
        seen.retainAll(listed)
        order.retainAll(listed)
        val finite = ready.filter { it.kind != "compare" }
        val choices = finite.ifEmpty { ready }
        return choices.firstOrNull { it.id !in seen } ?: choices.minByOrNull { order.indexOf(it.id) }
    }
    fun taken(job: PhoneJob): Boolean {
        order.remove(job.id)
        order.add(job.id)
        return seen.add(job.id)
    }
    companion object {
        // The existing foreground turn consumes this deadline. No alarm wakes a resting phone.
        const val REFRESH_MS = 1_800_000L
        const val DAILY = 6_000_000
        const val NOTES = 8
        fun reservation(used: Int) = minOf(DAILY,used + 32)
        fun previousFirst(old: Set<String>, open: Set<String>) = old.any { it in open }
    }
}
