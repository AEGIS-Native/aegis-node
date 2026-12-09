package aegis.node.platform

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class MeasuredCpuWireTest {
    private fun wire(value: Long) = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array()
    @Test fun exactLittleEndianMeasuredMicroseconds() {
        assertEquals(183_429L, decodeMeasuredCpuUs(wire(183_429L)))
        assertEquals(4_500_000_000L, decodeMeasuredCpuUs(wire(4_500_000_000L)))
    }
    @Test fun invalidMeasurementsAreNotSuccessfulZeroOrOverflow() {
        for (bytes in listOf(byteArrayOf(), ByteArray(7), ByteArray(9), wire(0), wire(-1), wire(9007199254740992L))) {
            assertTrue(runCatching { decodeMeasuredCpuUs(bytes) }.isFailure)
        }
    }
}
