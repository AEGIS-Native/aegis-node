package aegis.node.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream

/** OW-UNPACK: what the cage takes of a bundle, and what it refuses before anything of it runs. */
class OwnBundleTest {
    private class Entry(val name: String, val body: String = "", val kind: Char = '0', val mode: String = "0000644")

    private fun tar(entries: List<Entry>, spoil: (ByteArray) -> Unit = {}): ByteArray {
        val out = ByteArrayOutputStream()
        for (e in entries) {
            val body = e.body.toByteArray(); val h = ByteArray(512); val name = e.name.toByteArray()
            name.copyInto(h, 0, 0, minOf(100, name.size))
            (e.mode + "\u0000").toByteArray().copyInto(h, 100)
            (body.size.toString(8).padStart(11, '0') + "\u0000").toByteArray().copyInto(h, 124)
            h[156] = e.kind.code.toByte(); "ustar\u000000".toByteArray().copyInto(h, 257)
            for (i in 148 until 156) h[i] = 32
            (h.sumOf { it.toInt() and 255 }.toString(8).padStart(6, '0') + "\u0000 ").toByteArray().copyInto(h, 148)
            spoil(h); out.write(h); out.write(body); out.write(ByteArray((512 - body.size % 512) % 512))
        }
        out.write(ByteArray(1024))
        return out.toByteArray()
    }
    private fun gz(bytes: ByteArray): ByteArray = ByteArrayOutputStream().also { o -> GZIPOutputStream(o).use { it.write(bytes) } }.toByteArray()
    private fun read(entries: List<Entry>) = OwnBundle.read(gz(tar(entries)).inputStream())
    private fun list(vararg files: String) = Entry("files.json", "{\"v\":1,\"files\":[" + files.joinToString(",") { "\"$it\"" } + "]}")
    private val good = listOf(list("t/a.test.mjs"), Entry("code/t/a.test.mjs", "1"), Entry("code/lib.mjs", "2"))
    private fun refused(entries: List<Entry>) = assertThrows(OwnBundle.Refused::class.java) { read(entries) }

    @Test fun aWholeBundleIsTakenAndWrittenAnewWithoutTheRootOfCode() {
        val got = read(good)
        assertEquals(listOf("t/a.test.mjs"), got.tests)
        val names = (0 until got.tar.size step 512).map { String(got.tar, it, 100).trimEnd('\u0000') }.filter { it.endsWith(".mjs") }
        assertEquals(listOf("t/a.test.mjs", "lib.mjs"), names)
    }
    @Test fun everyWayOutOfItsPlaceIsRefused() {
        for (name in listOf("code/../a", "code/a/../../b", "/etc/x", "code//a", "code/./a", "code\\a", "other/a", "files.json/x"))
            refused(listOf(list("a"), Entry("code/a", "1"), Entry(name, "x")))
    }
    @Test fun linksExecuteBitsAndOtherKindsAreRefused() {
        for (kind in listOf('1', '2', '3', '5', '6', 'g', 'x', 'L')) refused(good + Entry("code/l", kind = kind))
        refused(good + Entry("code/x", "1", mode = "0000755"))
        refused(good + Entry("code/y", "1", mode = "0000645"))
    }
    @Test fun oneNameIsOneThing() {
        refused(good + Entry("code/lib.mjs", "again"))
        refused(good + Entry("code/lib.mjs/inside", "x"))
    }
    @Test fun theListNamesOnlyFilesThatAreThere() {
        refused(listOf(Entry("code/a", "1")))
        refused(listOf(list("b"), Entry("code/a", "1")))
        refused(listOf(list("a", "a"), Entry("code/a", "1")))
        refused(listOf(list(), Entry("code/a", "1")))
        refused(listOf(list("../files.json"), Entry("code/a", "1")))
        refused(listOf(list("a b"), Entry("code/a b", "1")))
        refused(listOf(list(".a"), Entry("code/.a", "1")))
        for (bad in listOf("{}", "{\"v\":2,\"files\":[\"a\"]}", "{\"v\":1,\"files\":[\"a\"],\"run\":\"sh\"}", "{\"v\":1,\"files\":[\"a\"]}x", "[\"a\"]", "{\"v\":1,\"v\":1,\"files\":[\"a\"]}"))
            assertNull(bad, OwnList.parse(bad))
        assertEquals(listOf("a/é"), OwnList.parse(" { \"files\" : [ \"a\\/\\u00e9\" ] , \"v\" : 1 } "))
    }
    @Test fun sizesAreHeldWhileUnpacking() {
        refused(listOf(list("a"), Entry("code/a", "1")) + (0 until 11).map { Entry("code/big$it", "x".repeat(1_000_000)) })
        val noise = java.util.Random(1).let { r -> ByteArray(1_200_000).also(r::nextBytes) }
        assertThrows(OwnBundle.Refused::class.java) { OwnBundle.read(gz(noise).inputStream()) }
        assertThrows(OwnBundle.Refused::class.java) { OwnBundle.read("not gzip at all".toByteArray().inputStream()) }
    }
    @Test fun aSpoiledHeaderOrSomethingBehindTheEndIsRefused() {
        assertThrows(OwnBundle.Refused::class.java) { OwnBundle.read(gz(tar(good) { it[0] = 'z'.code.toByte() }).inputStream()) }
        assertThrows(OwnBundle.Refused::class.java) { OwnBundle.read(gz(tar(good) + "more".toByteArray()).inputStream()) }
        assertThrows(OwnBundle.Refused::class.java) { OwnBundle.read(gz(tar(good).copyOf(600)).inputStream()) }
    }
    @Test fun aLongPathComesAsPrefixAndNameAndGoesOnAsAnExtendedHeader() {
        val deep = "d/".repeat(60) + "f.mjs"
        val long = tar(listOf(list("a"), Entry("code/a", "1"), Entry("f.mjs", "2"))) { h -> if (String(h, 0, 5) == "f.mjs") {
            ("code/" + "d/".repeat(60)).removeSuffix("/").toByteArray().copyInto(h, 345)
            for (i in 148 until 156) h[i] = 32
            (h.sumOf { it.toInt() and 255 }.toString(8).padStart(6, '0') + "\u0000 ").toByteArray().copyInto(h, 148) } }
        assertTrue(String(OwnBundle.read(gz(long).inputStream()).tar).contains("path=$deep"))
    }
    @Test fun fourThousandFilesOfCodeAreTakenAndOneMoreIsNot() {
        fun many(n: Int) = listOf(list("f0")) + (0 until n).map { Entry("code/f$it", "") }
        assertEquals(listOf("f0"), read(many(4000)).tests)
        refused(many(4001))
    }
}
