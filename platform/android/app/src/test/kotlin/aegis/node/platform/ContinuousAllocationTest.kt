package aegis.node.platform

import org.junit.Assert.*
import org.junit.Test

class ContinuousAllocationTest {
    @Test fun optionalCapDoesNotCreateInfiniteOrFabricatedCapacity() {
        assertNull(ContinuousAllocation.ownerLimitUs(-1))
        assertEquals(86_400_000_000L,ContinuousAllocation.accountingEnvelopeUs(-1))
        assertEquals(0L,ContinuousAllocation.accountingEnvelopeUs(0))
        assertEquals(3_660_000_000L,ContinuousAllocation.accountingEnvelopeUs(61))
        assertEquals(86_400_000_000L,ContinuousAllocation.accountingEnvelopeUs(1440))
        assertNull(ContinuousAllocation.accountingEnvelopeUs(-2))
        assertNull(ContinuousAllocation.accountingEnvelopeUs(1441))
    }
}
