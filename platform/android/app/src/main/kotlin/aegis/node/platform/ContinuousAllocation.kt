package aegis.node.platform

/** Owner cap is optional. The existing serial fixed worker cannot consume
 * more than one CPU-second per elapsed second. The finite accounting
 * envelope is a physical upper bound, NOT measured idle or a grant.
 * The Rust worker must still qualify each exact finite workload. */
internal object ContinuousAllocation {
    const val NO_OWNER_CAP = -1
    const val MAX_SERIAL_MINUTES = 1440
    const val US_PER_MINUTE = 60_000_000L
    fun valid(minutes: Int) = minutes in NO_OWNER_CAP..MAX_SERIAL_MINUTES
    fun accountingEnvelopeUs(minutes: Int): Long? = when {
        !valid(minutes) -> null
        minutes == NO_OWNER_CAP -> MAX_SERIAL_MINUTES * US_PER_MINUTE
        else -> minutes * US_PER_MINUTE
    }
    fun ownerLimitUs(minutes: Int): Long? =
        if (minutes == NO_OWNER_CAP) null else accountingEnvelopeUs(minutes)
}
