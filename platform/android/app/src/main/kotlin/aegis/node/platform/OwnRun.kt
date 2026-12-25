package aegis.node.platform

import java.security.MessageDigest

/** What the Hub said to one call of the own-run queue. */
class OwnAnswer(val status: Int, val sha256: String?, val body: ByteArray) {
    companion object { const val MOST = 2 * 1024 * 1024 }
}

/** Decisions without a phone (own-runs-v1 section 7): one run that the person's own agent sent, from its take to its record. */
internal object OwnPlan {
    const val KIND = "node-files/1"
    const val LOOK_MS = 3_600_000L
    /** All test files together. */
    const val RUN_MS = 600_000L
    /** The Hub holds a take for 40 minutes; the record leaves before that. */
    const val TAKE_MS = 35 * 60_000L
    const val ALIVE_MS = 240_000L
    const val TAIL_BYTES = 3_000
    const val MOST_TRIES = 3
    const val AGAIN_MS = 60_000L
    /** The Hub's door takes 64 KB. */
    const val MOST_CALL = 65_536

    enum class Code { TAKE, AGAIN, NOT_OURS, NO_COMMIT, TOO_LARGE }

    /** What an answer of `run.code` asks for (own-runs-v1 section 6). `status` null: no answer. The words of a final refusal begin with the record's reason. */
    fun code(status: Int?, hashRight: Boolean, body: String): Code = when {
        status == null || status >= 500 || status == 429 -> Code.AGAIN
        status in 200..299 -> if (hashRight) Code.TAKE else Code.AGAIN
        status == 409 -> Code.NOT_OURS
        "COMMIT_NOT_FOUND" in body -> Code.NO_COMMIT
        "REPOSITORY_TOO_LARGE" in body -> Code.TOO_LARGE
        else -> Code.NOT_OURS
    }

    fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /** Why the cage took none of a bundle, as the record's word. */
    fun reason(why: String): String = when {
        "link" in why -> "LINK_REFUSED"
        "MB" in why || "too many entries" in why -> "REPOSITORY_TOO_LARGE"
        "test files" in why -> "TOO_MANY_FILES"
        else -> "PATH_REFUSED"
    }

    /** A key or a run that the Hub refuses: no answer of this kind is a yes. A redirect is none either. */
    fun refused(status: Int?): Boolean = status != null && status !in 200..299 && status != 429 && status < 500

    /** After `run.alive`. No answer is not a no; `goOn` null: the Hub did not say. */
    fun goesOn(status: Int?, goOn: Boolean?): Boolean = !refused(status) && goOn != false

    /** As the Hub takes it: no control signs and none that turn the writing or stand there unseen (run-record.mjs RANGES). */
    private fun seen(code: Int) = !(code in 0x00..0x08 || code in 0x0b..0x1f || code in 0x7f..0x9f || code in 0x200b..0x200f || code in 0x2028..0x202e || code in 0x2060..0x206f || code == 0xfeff || code in 0xe0000..0xe007f)

    /** The end of an output, clean and at most [TAIL_BYTES] bytes of UTF-8, cut between two signs. */
    fun tail(output: String): String {
        val points = output.codePoints().toArray().filter { seen(it) && it !in 0xd800..0xdfff }
        var bytes = 0; var from = points.size
        while (from > 0) { val p = points[from - 1]; bytes += if (p < 0x80) 1 else if (p < 0x800) 2 else if (p < 0x10000) 3 else 4; if (bytes > TAIL_BYTES) break; from-- }
        return buildString { for (p in points.subList(from, points.size)) appendCodePoint(p) }
    }

    fun quote(s: String): String = buildString {
        append('"')
        for (c in s) when (c) {
            '"' -> append("\\\""); '\\' -> append("\\\\"); '\n' -> append("\\n"); '\r' -> append("\\r"); '\t' -> append("\\t")
            else -> if (c.code < 32) append("\\u%04x".format(c.code)) else append(c)
        }
        append('"')
    }
}

/** One run in memory alone: after a restart there is none, and the Hub counts it as lost (OW-STOP). */
internal data class OwnRun(val askId: String, val inputSha256: String, val tests: List<String>, val startedAtMs: Long, val lines: Map<Int, TestsLine> = emptyMap(), val tries: Map<Int, Int> = emptyMap(),
                           val failedOutput: String? = null, val spentMs: Long = 0) {
    fun next(): Int? = if (spentMs >= OwnPlan.RUN_MS || lines.values.any { it.end == CageEnd.OPEN || it.end == CageEnd.FAILED }) null else tests.indices.firstOrNull { it !in lines }

    /** STOPPED (heat, battery) says nothing of the file: it is run again; three times stopped is a cage that does not come to an end. */
    fun ended(file: Int, run: CageRun): OwnRun {
        val spent = spentMs + run.ms
        if (run.end == CageEnd.STOPPED) { val n = (tries[file] ?: 0) + 1; if (n < OwnPlan.MOST_TRIES) return copy(tries = tries + (file to n), spentMs = spent) }
        val end = if (run.end == CageEnd.STOPPED) CageEnd.FAILED else run.end
        val line = TestsLine(file, end, if (end == CageEnd.ENDED) run.code.coerceIn(0, 255) else 0, run.ms.coerceIn(0, 600_000), run.cpuMs.coerceIn(0, 6_000_000), run.peakMb.coerceIn(0, 65_536))
        val bad = end != CageEnd.ENDED || line.code != 0
        return copy(lines = lines + (file to line), spentMs = spent, failedOutput = failedOutput ?: run.output.takeIf { bad })
    }

    /** The record that `run.return` takes. `late`: the take's time is over with files still waiting. */
    fun record(version: String, nowMs: Long): String {
        val done = lines.values.sortedBy { it.file }
        val broken = when { done.any { it.end == CageEnd.OPEN } -> "CAGE_OPEN"; done.any { it.end == CageEnd.FAILED } -> "CAGE_FAILED"; else -> null }
        if (broken != null) return unrun(askId, inputSha256, version, "MACHINE_FAILED", broken, startedAtMs, nowMs)
        val whole = done.size == tests.size
        val right = done.count { it.end == CageEnd.ENDED && it.code == 0 }
        val outcome = if (!whole) "STOPPED_AT_LIMIT" else if (right == done.size) "ENDED_OK" else "ENDED_ERROR"
        val log = failedOutput.orEmpty()
        val cases = done.joinToString(",") { "{\"name\":${OwnPlan.quote(tests[it.file])},\"ok\":${it.end == CageEnd.ENDED && it.code == 0}}" }
        val files = done.joinToString(",") { "{\"path\":${OwnPlan.quote(tests[it.file])},\"end\":\"${it.end.name}\",\"code\":${it.code},\"ms\":${it.ms},\"cpu_ms\":${it.cpuMs},\"peak_mb\":${it.peakMb}}" }
        return head(askId, inputSha256, version, outcome, null) +
            ",\"exit_code\":${when (outcome) { "ENDED_OK" -> "0"; "ENDED_ERROR" -> "1"; else -> "null" }},\"limit\":${if (whole) "null" else "\"time\""}" +
            (if (done.isEmpty()) ",\"tests\":null,\"tests_seen\":null,\"tests_ok\":null" else ",\"tests\":[$cases],\"tests_seen\":${done.size},\"tests_ok\":$right") +
            ",\"log_tail\":${OwnPlan.quote(OwnPlan.tail(log))},\"log_sha256\":\"${OwnPlan.sha256(log.toByteArray())}\",\"log_bytes\":${log.toByteArray().size}" +
            ",\"started_at_ms\":$startedAtMs,\"took_ms\":${(nowMs - startedAtMs).coerceIn(0, 86_400_000)},\"machine\":\"own-phone\",\"files\":[$files]}"
    }

    companion object {
        private fun head(askId: String, input: String, version: String, outcome: String, reason: String?) =
            "{\"v\":\"aegis-pool-record/v1\",\"ask_id\":${OwnPlan.quote(askId)},\"input_sha256\":${OwnPlan.quote(input)},\"kind\":\"${OwnPlan.KIND}\",\"runner_version\":${OwnPlan.quote("phone-runner/$version")}" +
                ",\"outcome\":\"$outcome\",\"reason\":${if (reason == null) "null" else "\"$reason\""}"

        /** Nothing of the project ran, or our cage failed: no test, no log. */
        fun unrun(askId: String, input: String, version: String, outcome: String, reason: String, startedAtMs: Long, nowMs: Long): String =
            head(askId, input, version, outcome, reason) + ",\"exit_code\":null,\"limit\":null,\"tests\":null,\"tests_seen\":null,\"tests_ok\":null,\"log_tail\":\"\",\"log_sha256\":null,\"log_bytes\":0" +
                ",\"started_at_ms\":$startedAtMs,\"took_ms\":${(nowMs - startedAtMs).coerceIn(0, 86_400_000)},\"machine\":\"own-phone\",\"files\":null}"
    }
}
