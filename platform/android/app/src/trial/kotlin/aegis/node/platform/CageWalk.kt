package aegis.node.platform

import android.app.Activity
import android.os.Bundle
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** A walk of ours: files/cage/hub.tar and files/cage/list go in, one line for each file comes out in files/cage/out. `stop_ms`: every run is ended after that time. */
class CageWalk : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val at = File(filesDir, "cage"); val loop = intent.action == "com.google.intent.action.TEST_LOOP"
        if (loop) { at.mkdirs(); for ((from, to) in listOf("cagewalk.tar" to "hub.tar", "cagewalk.list" to "list")) assets.open(from).use { i -> File(at, to).outputStream().use(i::copyTo) } }
        val tar = File(at, "hub.tar"); val stop = intent.getIntExtra("stop_ms", 0); val memory = intent.getIntExtra("memory", 512)
        val list = intent.getStringExtra("one")?.let { listOf(it) } ?: File(at, "list").readLines().filter { it.isNotBlank() }
        val out = File(at, "out").apply { deleteRecursively(); mkdirs() }; val app = applicationContext
        Thread {
            val hands = Executors.newFixedThreadPool(intent.getIntExtra("par", 1)); val t = System.currentTimeMillis()
            for (one in list) hands.submit {
                val from = System.currentTimeMillis()
                val run = runCatching { Cage.run(app, one, tar, memory) { stop == 0 || System.currentTimeMillis() - from < stop } }.getOrElse { CageRun(CageEnd.FAILED, why = "$it") }
                val line = "${run.end} ${run.code} ${run.ms} ${run.cpuMs} ${run.peakMb} ${System.currentTimeMillis() - from} ${run.why}"
                File(out, one.replace('/', '_') + ".txt").writeText("$line\n${run.output}"); android.util.Log.i("CageWalk", "$one $line")
            }
            hands.shutdown(); hands.awaitTermination(2, TimeUnit.HOURS); File(at, "fin").writeText("${System.currentTimeMillis() - t} ms ${list.size} files\n"); android.util.Log.i("CageWalk", "fin ${list.size}")
            if (loop) runOnUiThread { finish() }
        }.start()
    }
}
