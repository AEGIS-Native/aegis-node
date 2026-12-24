package aegis.node.platform

/** Over what the phone is on the net at this moment. */
internal enum class SeeNet { WIFI, MOBILE, OTHER, NONE }

/** Why no look is made now. */
internal enum class SeeNo { NO_NET, NOT_ON_WIFI, MOBILE_ENOUGH, HAD_TODAY, LATER }

/** PS-DAY (phone-see-v1): what was looked at today, and whether one more look may begin. No clock and no phone in here. */
internal data class SeeDay(val day: Long = -1, val done: Boolean = false, val tries: Int = 0, val lastTryMs: Long = 0, val onMobile: Int = 0) {
    private fun at(today: Long) = if (day == today) this else SeeDay(day = today, lastTryMs = lastTryMs)

    fun no(today: Long, nowMs: Long, byItself: Boolean, net: SeeNet, wifiOnly: Boolean): SeeNo? {
        val d = at(today)
        return when {
            byItself && d.done -> SeeNo.HAD_TODAY
            // A last try that lies in the future was written under another clock and holds nothing up.
            byItself && (d.tries >= MAX_TRIES || nowMs - d.lastTryMs in 0 until AGAIN_MS) -> SeeNo.LATER
            net == SeeNet.NONE -> SeeNo.NO_NET
            wifiOnly && net != SeeNet.WIFI -> SeeNo.NOT_ON_WIFI
            net == SeeNet.MOBILE && d.onMobile >= MAX_MOBILE -> SeeNo.MOBILE_ENOUGH
            else -> null
        }
    }
    /** Written before the look begins, so that one which takes the whole app with it is counted too. */
    fun begun(today: Long, nowMs: Long, byItself: Boolean, net: SeeNet): SeeDay = at(today).let {
        it.copy(tries = it.tries + if (byItself) 1 else 0, lastTryMs = if (byItself) nowMs else it.lastTryMs, onMobile = it.onMobile + if (net == SeeNet.MOBILE) 1 else 0)
    }
    /** The day counts by its begin: a look over midnight belongs to the day before. */
    fun ended(outcome: SeeOutcome?): SeeDay = if (outcome == SeeOutcome.SEEN || outcome == SeeOutcome.NOT_REACHED) copy(done = true) else this
    fun doneOn(today: Long): Boolean = day == today && done

    companion object {
        const val MAX_TRIES = 3
        const val MAX_MOBILE = 2
        const val AGAIN_MS = 3_600_000L
    }
}
