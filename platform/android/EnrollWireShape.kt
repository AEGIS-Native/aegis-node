package aegis.node.platform

/** Pure key-name scan of the enroll envelope. It never builds a string longer
 * than 48 bytes, so the one-time bearer (69 bytes) is never copied into an
 * immutable String. Output is key names plus two closed labels: the envelope
 * status and error.code are printed only as one of the fixed words below
 * (taken from this file, never from the response) or as OTHER. */
internal object EnrollWireShape {
    private val key = Regex("[a-z][a-z0-9_]{0,39}")
    private val statusLabels = listOf("OK", "QUEUED", "REFUSED", "ERROR")
    private val codeLabels = listOf("UNAVAILABLE", "MAX_NODES_REACHED", "NODE_LIMIT", "RATE_LIMITED",
        "INVALID_REQUEST", "UNAUTHORIZED", "FORBIDDEN", "CONFLICT", "NOT_FOUND", "EXPIRED")
    /** The matching constant from [labels], or OTHER; the response text is never returned. */
    private fun closed(v: String?, labels: List<String>): String =
        if (v == null) "OTHER" else labels.firstOrNull { it == v } ?: "OTHER"
    private val wanted = listOf("" to "ENROLL_ENVELOPE", "data" to "ENROLL_DATA",
        "data.node" to "ENROLL_DATA_NODE", "data.credential_record" to "ENROLL_DATA_RECORD")

    /** One line per object, so no line is cut by the CI log filter. */
    fun lines(dispatches: Int, status: Int, body: ByteArray?): List<String> {
        val head = "ENROLL_HTTP call=$dispatches status=$status bytes=${body?.size ?: -1}"
        if (body == null) return listOf(head)
        val keys = HashMap<String, MutableList<String>>()
        var envStatus = "absent"; var error = "absent"
        val path = ArrayList<String>()      // names of open containers; root = ""
        val isObject = ArrayList<Boolean>()  // container kind, parallel to path
        var pending: String? = null          // last key read, waiting for its value
        var expectKey = false
        var i = 0; val n = body.size
        fun at(): String = path.drop(1).joinToString(".")
        fun skipWs() { while (i < n && body[i].toInt().toChar() in " \t\r\n") i++ }
        try {
            while (i < n) {
                when (body[i].toInt().toChar()) {
                    '{' -> { if (path.size == 1 && pending == "error") error = "object"
                        path.add(pending ?: if (path.isEmpty()) "" else "[]"); isObject.add(true); pending = null; expectKey = true; i++ }
                    '[' -> { path.add((pending ?: "") + "[]"); isObject.add(false); pending = null; i++ }
                    '}', ']' -> { if (path.isEmpty()) return listOf("$head json=no")
                        path.removeAt(path.size - 1); isObject.removeAt(isObject.size - 1); pending = null; i++ }
                    ',' -> { expectKey = isObject.lastOrNull() == true; pending = null; i++ }
                    '"' -> {
                        i++; val start = i; var esc = false
                        while (i < n) { val c = body[i].toInt(); if (esc) esc = false else if (c == '\\'.code) esc = true else if (c == '"'.code) break; i++ }
                        if (i >= n) return listOf("$head json=no")
                        val len = i - start; i++
                        val small = if (len <= 48) String(body, start, len, Charsets.UTF_8) else null
                        skipWs()
                        if (expectKey && i < n && body[i] == ':'.code.toByte()) {
                            val name = if (small != null && key.matches(small)) small else "?"
                            if (path.size in 1..3) keys.getOrPut(at()) { ArrayList() }.add(name)
                            pending = name; expectKey = false; i++
                        } else {
                            if (path.size == 1 && pending == "status") envStatus = closed(small, statusLabels)
                            if (at() == "error" && pending == "code") error = "code=" + closed(small, codeLabels)
                            pending = null
                        }
                    }
                    ' ', '\t', '\r', '\n', ':' -> i++
                    else -> {
                        // scalar value: number, true, false or null
                        if (path.size == 1 && pending == "error") error = if (body[i] == 'n'.code.toByte()) "null" else "?"
                        if (path.size == 1 && pending == "status") envStatus = "OTHER"
                        while (i < n && body[i].toInt().toChar() !in ",}] \t\r\n") i++
                        pending = null
                    }
                }
                if (path.isEmpty() && i < n) { skipWs(); if (i < n) return listOf("$head json=no"); }
            }
        } catch (_: Exception) { return listOf("$head json=no") }
        if (path.isNotEmpty() || keys.isEmpty()) return listOf("$head json=no")
        return listOf(head) + wanted.map { (p, tag) ->
            val k = keys[p]
            val list = k?.take(32)?.sorted()?.joinToString(",", "[", "]")?.let { if (k.size > 32) "$it+" else it } ?: "absent"
            if (p == "") "$tag keys=$list status=$envStatus error=$error" else "$tag keys=$list"
        }
    }
}
