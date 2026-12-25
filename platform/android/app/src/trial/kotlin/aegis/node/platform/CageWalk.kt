package aegis.node.platform

import android.app.Activity
import android.os.Bundle
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** `cagewalk.args` in the assets (test service): lines `stop_ms=N`, `memory=N`, `par=N`, and `stop_ms:FILE=N` for one file; it is how a hostile run asks to be stopped in its middle. */
/** A walk of ours: files/cage/hub.tar and files/cage/list go in, one line for each file comes out in files/cage/out. `stop_ms`: every run is ended after that time. */
class CageWalk : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val at = File(filesDir, "cage"); val loop = intent.action == "com.google.intent.action.TEST_LOOP"
        if (loop) { at.mkdirs(); for ((from, to) in listOf("cagewalk.tar" to "hub.tar", "cagewalk.list" to "list")) assets.open(from).use { i -> File(at, to).outputStream().use(i::copyTo) } }
        val args = if (loop) runCatching { assets.open("cagewalk.args").bufferedReader().readLines().filter { "=" in it }.associate { it.substringBefore("=").trim() to it.substringAfter("=").trim() } }.getOrDefault(emptyMap()) else emptyMap()
        // `own`: files/cage/own.gz goes in as the bundle of the owner's own agent (OW-UNPACK), read by the cage's own list.
        val own = intent.getBooleanExtra("own", false)
        val tar = File(at, if (own) "own.gz" else "hub.tar"); val stop = args["stop_ms"]?.toIntOrNull() ?: intent.getIntExtra("stop_ms", 0); val memory = args["memory"]?.toIntOrNull() ?: intent.getIntExtra("memory", 512)
        val out = File(at, "out").apply { deleteRecursively(); mkdirs() }; val app = applicationContext
        Thread {
            val one0 = intent.getStringExtra("one")
            val list = if (!own) one0?.let { listOf(it) } ?: File(at, "list").readLines().filter { it.isNotBlank() } else {
                val got = Cage.list(app, tar)
                File(out, "list.txt").writeText("${got?.first ?: got?.second}\n"); android.util.Log.i("CageWalk", "own list ${got?.first ?: got?.second}")
                got?.first.orEmpty()
            }
            val hands = Executors.newFixedThreadPool(args["par"]?.toIntOrNull() ?: intent.getIntExtra("par", 1)); val t = System.currentTimeMillis()
            for (one in list) hands.submit {
                val from = System.currentTimeMillis(); val stopHere = args["stop_ms:$one"]?.toIntOrNull() ?: stop
                val run = runCatching { Cage.run(app, one, tar, memory, own) { stopHere == 0 || System.currentTimeMillis() - from < stopHere } }.getOrElse { CageRun(CageEnd.FAILED, why = "$it") }
                val line = "${run.end} ${run.code} ${run.ms} ${run.cpuMs} ${run.peakMb} ${System.currentTimeMillis() - from} ${run.why}"
                File(out, one.replace('/', '_') + ".txt").writeText("$line\n${run.output}"); android.util.Log.i("CageWalk", "$one $line | ${run.output.take(300).replace("\n", " / ")}")
            }
            hands.shutdown(); hands.awaitTermination(2, TimeUnit.HOURS); File(at, "fin").writeText("${System.currentTimeMillis() - t} ms ${list.size} files\n"); android.util.Log.i("CageWalk", "fin ${list.size}")
            if (loop) runOnUiThread { finish() }
        }.start()
    }
}
