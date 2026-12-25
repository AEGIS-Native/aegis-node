package aegis.node.platform

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.zip.GZIPInputStream

/**
 * The bundle of a test run that the person's own agent sent (own-runs-v1 OW-BUNDLE, OW-UNPACK): a gzipped tar with `files.json` and `code/`. Its content
 * counts as a stranger's (OW-HOSTILE). It is read in the cage alone, never in the process that holds the Node's key, and everything that is not asked for
 * is refused. What passes is written anew as a plain tar of `code/`, so that the cage's Node.js sees exactly what was looked at and nothing else.
 */
internal object OwnBundle {
    const val MOST_PACKED = 1_048_576
    const val MOST_OPEN = 10_485_760L
    /** The tar beside the content: a header and padding for each entry. */
    private const val MOST_TAR = MOST_OPEN + 4_194_304L
    private const val MOST_ENTRIES = 4_000
    const val MOST_FILES = 64
    /** The record names a test by its path, and the Hub takes 120 signs. */
    const val MOST_NAME = 120
    private const val MOST_PATH = 240

    class Refused(val why: String) : Exception(why)
    class Checked(val tests: List<String>, val tar: ByteArray)

    fun read(gz: InputStream): Checked = try {
        val packed = bounded(gz, MOST_PACKED.toLong(), "over 1 MB packed")
        entries(bounded(GZIPInputStream(packed.inputStream()), MOST_TAR, "over 10 MB unpacked"))
    } catch (e: IOException) { throw Refused("not a gzip archive") }

    private fun bounded(i: InputStream, most: Long, why: String): ByteArray {
        val out = ByteArrayOutputStream(); val part = ByteArray(65_536)
        while (true) { val n = i.read(part); if (n < 0) break; if (out.size() + n.toLong() > most) throw Refused(why); out.write(part, 0, n) }
        return out.toByteArray()
    }

    private fun text(bytes: ByteArray, from: Int, length: Int): String = try {
        Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes, from, length)).toString()
    } catch (e: java.nio.charset.CharacterCodingException) { throw Refused("a name that is not UTF-8") }

    private fun field(all: ByteArray, at: Int, length: Int): String { var n = 0; while (n < length && all[at + n] != 0.toByte()) n++; return text(all, at, n) }
    private fun octal(all: ByteArray, at: Int, length: Int): Long {
        val s = field(all, at, length).trim()
        if (s.isEmpty() || s.length > 12 || s.any { it !in '0'..'7' }) throw Refused("a header with a number that is none")
        return s.toLong(8)
    }

    fun safe(path: String): Boolean = path.isNotEmpty() && path.length <= MOST_PATH && !path.startsWith("/") && '\\' !in path && path.none { it.code < 32 || it.code == 127 } &&
        path.split('/').none { it.isEmpty() || it == "." || it == ".." }

    private fun entries(all: ByteArray): Checked {
        val files = LinkedHashMap<String, ByteArray>(); val folders = HashSet<String>()
        var at = 0; var long: String? = null; var count = 0; var content = 0L
        while (true) {
            if (at + 512 > all.size) throw Refused("the archive is cut")
            if ((at until at + 512).all { all[it] == 0.toByte() }) break
            if (++count > MOST_ENTRIES) throw Refused("too many entries")
            var sum = 0L; for (i in 0 until 512) sum += if (i in 148 until 156) 32 else all[at + i].toInt() and 255
            if (sum != octal(all, at + 148, 8)) throw Refused("a header whose sum is wrong")
            val size = octal(all, at + 124, 12); val kind = all[at + 156].toInt().toChar()
            if (size > MOST_OPEN) throw Refused("over 10 MB unpacked")
            val body = at + 512; val next = body + ((size + 511) / 512 * 512).toInt()
            if (next > all.size) throw Refused("the archive is cut")
            if (kind == 'x') {
                if (long != null || size > 4096) throw Refused("an extended header that is not taken")
                long = paxPath(all, body, size.toInt()); at = next; continue
            }
            val prefix = field(all, at + 345, 155)
            var name = long ?: (if (prefix.isEmpty()) "" else "$prefix/") + field(all, at, 100); long = null
            when (kind) {
                '5' -> { name = name.removeSuffix("/"); if (size != 0L || !safe(name)) throw Refused("a folder that is not taken")
                    if (name != "code" && !name.startsWith("code/")) throw Refused("a second root: $name")
                    folders.add(name) }
                '0', '\u0000' -> {
                    if (!safe(name)) throw Refused("a path that leaves its place")
                    if (name != "files.json" && !name.startsWith("code/")) throw Refused("a second root: $name")
                    if (octal(all, at + 100, 8) and 73L != 0L) throw Refused("a file with the execute bit") // 0111
                    content += size; if (content > MOST_OPEN) throw Refused("over 10 MB unpacked")
                    if (files.put(name, all.copyOfRange(body, body + size.toInt())) != null) throw Refused("one path twice")
                }
                '1', '2' -> throw Refused("a link")
                else -> throw Refused("an entry of a kind that is not taken")
            }
            at = next
        }
        if (long != null) throw Refused("an extended header without its file")
        for (i in at until all.size) if (all[i] != 0.toByte()) throw Refused("bytes behind the end of the archive")
        for (name in files.keys) {
            if (name in folders) throw Refused("a file and a folder of one name")
            var up = name.substringBeforeLast('/', ""); while (up.isNotEmpty()) { if (up in files) throw Refused("a file and a folder of one name"); up = up.substringBeforeLast('/', "") }
        }
        val list = files.remove("files.json") ?: throw Refused("no files.json")
        val tests = OwnList.parse(text(list, 0, list.size)) ?: throw Refused("files.json of another shape")
        if (tests.isEmpty() || tests.size > MOST_FILES || tests.toSet().size != tests.size) throw Refused("1 to $MOST_FILES test files, each once")
        for (test in tests) if (!safe(test) || test.length > MOST_NAME || "code/$test" !in files) throw Refused("a test file that is not in code/")
        return Checked(tests, tar(files.mapKeys { it.key.removePrefix("code/") }))
    }

    private fun paxPath(all: ByteArray, from: Int, size: Int): String? {
        var at = from; val end = from + size; var path: String? = null
        while (at < end) {
            var space = at; while (space < end && all[space] != ' '.code.toByte()) space++
            val length = text(all, at, space - at).toIntOrNull() ?: throw Refused("an extended header that is not taken")
            if (length <= space - at + 2 || at + length > end || all[at + length - 1] != '\n'.code.toByte()) throw Refused("an extended header that is not taken")
            val pair = text(all, space + 1, at + length - 1 - (space + 1)); val key = pair.substringBefore('=')
            when (key) { "path" -> path = pair.substringAfter('='); "mtime", "atime", "ctime" -> Unit; else -> throw Refused("an extended header that is not taken") }
            at += length
        }
        return path
    }

    /** A plain tar: every name whole, as an extended header where it does not fit the old field; no links, no folders, no modes of the sender. */
    fun tar(files: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        fun header(name: ByteArray, size: Int, kind: Char) {
            val h = ByteArray(512)
            name.copyInto(h, 0, 0, minOf(name.size, 100))
            "0000644\u0000".toByteArray().copyInto(h, 100); "0000000\u0000".toByteArray().copyInto(h, 108); "0000000\u0000".toByteArray().copyInto(h, 116)
            (size.toString(8).padStart(11, '0') + "\u0000").toByteArray().copyInto(h, 124); "00000000000\u0000".toByteArray().copyInto(h, 136)
            h[156] = kind.code.toByte(); "ustar\u000000".toByteArray().copyInto(h, 257)
            for (i in 148 until 156) h[i] = ' '.code.toByte()
            (h.sumOf { it.toInt() and 255 }.toString(8).padStart(6, '0') + "\u0000 ").toByteArray().copyInto(h, 148)
            out.write(h)
        }
        fun body(bytes: ByteArray) { out.write(bytes); out.write(ByteArray((512 - bytes.size % 512) % 512)) }
        for ((name, bytes) in files) {
            val raw = name.toByteArray(Charsets.UTF_8)
            if (raw.size > 100) {
                val tail = " path=$name\n".toByteArray(Charsets.UTF_8)
                var n = tail.size + 1; while (n != tail.size + n.toString().length) n = tail.size + n.toString().length
                val record = n.toString().toByteArray() + tail
                header("long".toByteArray(), record.size, 'x'); body(record)
            }
            header(raw, bytes.size, '0'); body(bytes)
        }
        out.write(ByteArray(1024))
        return out.toByteArray()
    }
}

/** `files.json`: `{"v": 1, "files": [paths]}` and nothing else. A reader of its own, so that what is taken is said here and can be tried without a phone. */
internal object OwnList {
    fun parse(s: String): List<String>? {
        var at = 0
        fun skip() { while (at < s.length && s[at] in " \t\r\n") at++ }
        fun eat(c: Char): Boolean { skip(); if (at < s.length && s[at] == c) { at++; return true }; return false }
        fun string(): String? {
            if (!eat('"')) return null
            val out = StringBuilder()
            while (at < s.length) {
                val c = s[at++]
                if (c == '"') return out.toString()
                if (c.code < 32) return null
                if (c != '\\') { out.append(c); continue }
                if (at >= s.length) return null
                when (val e = s[at++]) {
                    '"', '\\', '/' -> out.append(e); 'b' -> out.append('\b'); 'f' -> out.append('\u000c'); 'n' -> out.append('\n'); 'r' -> out.append('\r'); 't' -> out.append('\t')
                    'u' -> { if (at + 4 > s.length) return null; val hex = s.substring(at, at + 4); if (hex.any { it !in "0123456789abcdefABCDEF" }) return null; out.append(hex.toInt(16).toChar()); at += 4 }
                    else -> return null
                }
            }
            return null
        }
        if (!eat('{')) return null
        var v = false; var files: List<String>? = null
        do {
            when (string() ?: return null) {
                "v" -> { if (v || !eat(':') || !eat('1')) return null; v = true }
                "files" -> {
                    if (files != null || !eat(':') || !eat('[')) return null
                    val list = ArrayList<String>()
                    if (!eat(']')) { do { list.add(string() ?: return null); if (list.size > OwnBundle.MOST_FILES) return null } while (eat(',')); if (!eat(']')) return null }
                    files = list
                }
                else -> return null
            }
        } while (eat(','))
        if (!eat('}')) return null
        skip()
        return if (v && at == s.length) files else null
    }
}
