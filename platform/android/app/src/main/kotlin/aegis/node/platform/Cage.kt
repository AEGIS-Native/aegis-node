package aegis.node.platform

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** How one test file ended. ENDED: by itself, and `code` is its own word. All others are "not run", never "wrong" (PT-SAID). */
internal enum class CageEnd { ENDED, TIME, MEMORY, WALL, STOPPED, OPEN, FAILED }

/** Measured by the cage's service, never taken from what the test wrote. */
internal data class CageRun(val end: CageEnd, val code: Int = 0, val ms: Long = 0, val cpuMs: Long = 0, val peakMb: Int = 0, val why: String = "", val output: String = "")

/** Decisions without a phone, so that a test can read every case. */
internal object CageRules {
    const val WALL_MS = 60_000L
    /** The try-out answers in far less; one that does not is ended, and the file is not run. */
    const val TRYOUT_MS = 10_000L
    /**
     * A run that brings no measurement of its own (stopped, no answer, a cage that died: FAILED without a time) is charged the time it lasted, so that the
     * owner's daily limit sees it.
     */
    fun charged(run: CageRun?, lasted: Long): CageRun = when {
        run == null -> CageRun(CageEnd.FAILED, ms = lasted, cpuMs = lasted, why = "the cage gave no answer")
        run.end == CageEnd.STOPPED || run.end == CageEnd.FAILED && run.ms == 0L -> run.copy(ms = lasted, cpuMs = lasted)
        else -> run
    }
    const val KEPT = 200_000
    /** Calls of the try-out (cage/wallprobe.c): a file of Android must open; executable memory, writing, a program, a process and three kinds of socket must not. The last word is a planted file of the app. */
    fun tryOut(planted: String) = listOf("0", "3", "4", "5", "8", "10", "13", "14", "15", planted)
    /** Every call answered, each of them right. An exit code alone could be one of a file that never began. */
    fun closed(code: Int, said: String, planted: String): Boolean = code == 0 && said.trim().lines().let { l ->
        l.size == tryOut(planted).size && l.all { it.endsWith(" right") } && l.zip(tryOut(planted)).all { (line, call) -> line.startsWith("$call ") } }
    /** Processor time of the children that this process has taken home, in ticks: fields 16 and 17 of /proc/self/stat. The name in brackets may hold anything. */
    fun childTicks(stat: String): Long = stat.substringAfterLast(") ").split(' ').let { it[13].toLong() + it[14].toLong() }
    /** Processor time of one process itself, in ticks: fields 14 and 15 of /proc/PID/stat. */
    fun ownTicks(stat: String): Long = stat.substringAfterLast(") ").split(' ').let { it[11].toLong() + it[12].toLong() }
    /** More than twice the wall time in processor time means many threads at once: the file meets its end, not the owner's heat (GEMINI's 64 threads, 6 cores). */
    const val BUSY_FACTOR = 2L
    fun kilobytes(status: String, name: String): Long = status.lineSequence().firstOrNull { it.startsWith("$name:") }?.filter(Char::isDigit)?.toLongOrNull() ?: 0
    /** A child ended by a signal has 128 and its number. SIGABRT: Node.js met its own limit of memory. SIGKILL: Android took it. SIGSYS: it asked for what our wall ends. */
    fun endOf(code: Int) = when (code) { 134, 137 -> CageEnd.MEMORY; 159 -> CageEnd.WALL; else -> CageEnd.ENDED }
    /** Node's own limit lies below ours, so that a file that needs too much mostly says so itself. */
    fun heapMb(memoryMb: Int) = (memoryMb * 3 / 4).coerceAtLeast(64)
}

/**
 * PT-WALL-ANDROID: a user id of its own for each run, no permission, no net, no file of the app. It tries its own walls first, then gives one test file to
 * Node.js, measures it, and ends. Of what a project sent the service reads nothing; a bundle that the person's own agent sent is looked at here, in this same
 * walled process, before Node.js gets it (OW-UNPACK).
 */
class CageService : Service() {
    @Volatile private var child: Process? = null
    @Volatile private var over = false
    override fun onBind(i: Intent): IBinder = object : Binder() {
        override fun onTransact(code: Int, q: Parcel, r: Parcel?, flags: Int): Boolean = when (code) {
            RUN -> {
                val name = q.readString()!!; val memoryMb = q.readInt(); val planted = q.readString()!!; val own = q.readInt() == 1
                val from = ParcelFileDescriptor.CREATOR.createFromParcel(q); val to = ParcelFileDescriptor.CREATOR.createFromParcel(q)
                val run = try { run(name, memoryMb, planted, own, from, to) } catch (e: Exception) { CageRun(CageEnd.FAILED, why = "${e.javaClass.simpleName} ${e.message}") }
                r!!.apply { writeString(run.end.name); writeInt(run.code); writeLong(run.ms); writeLong(run.cpuMs); writeInt(run.peakMb); writeString(run.why.take(400)) }; true
            }
            LIST -> {
                // The tests of an own bundle, or the word why it is refused. Nothing of it runs here.
                val from = ParcelFileDescriptor.CREATOR.createFromParcel(q)
                try { val got = ParcelFileDescriptor.AutoCloseInputStream(from).use(OwnBundle::read); r!!.writeInt(1); r.writeStringList(got.tests) }
                catch (e: OwnBundle.Refused) { r!!.writeInt(0); r.writeString(e.why.take(200)) }
                catch (e: Throwable) { r!!.writeInt(0); r.writeString(e.javaClass.simpleName) }
                true
            }
            END -> { end(); true }
            else -> super.onTransact(code, q, r, flags)
        }
    }
    override fun onUnbind(i: Intent): Boolean { thread { end() }; return false }

    /** First the child, and only when it is gone, this process: whoever sees this process end knows that nothing is left. */
    @Synchronized private fun end() {
        over = true
        child?.let { it.destroyForcibly(); it.waitFor() }
        android.os.Process.killProcess(android.os.Process.myPid())
    }
    @Synchronized private fun begin(words: List<String>): Process {
        check(!over) { "ended" }
        val lib = applicationInfo.nativeLibraryDir
        return ProcessBuilder(listOf("$lib/${words[0]}") + words.drop(1)).redirectErrorStream(true).apply {
            environment().apply { clear(); put("LD_LIBRARY_PATH", lib); put("TZ", "UTC"); put("LANG", "C.UTF-8") }
            if (words[0] == NODE) environment()["CAGE_FD"] = "0"
        }.start().also { child = it }
    }

    private fun run(name: String, memoryMb: Int, planted: String, own: Boolean, from: ParcelFileDescriptor, to: ParcelFileDescriptor): CageRun {
        val probe = begin(listOf(PROBE) + CageRules.tryOut(planted)); probe.outputStream.close()
        // Its few lines fit into the pipe, so it can be waited for before it is read.
        if (!probe.waitFor(CageRules.TRYOUT_MS, TimeUnit.MILLISECONDS)) { probe.destroyForcibly(); probe.waitFor(); return CageRun(CageEnd.FAILED, why = "the try-out did not end") }
        val said = probe.inputStream.bufferedReader().readText(); val code = probe.exitValue()
        if (!CageRules.closed(code, said, planted)) return CageRun(CageEnd.OPEN, code, why = said.lines().filter { !it.endsWith(" right") }.joinToString("; "))
        // An own bundle is read and written anew before Node.js starts; what was refused never starts it.
        val bundle = if (own) ParcelFileDescriptor.AutoCloseInputStream(from).use(OwnBundle::read) else null
        if (bundle != null && name !in bundle.tests) return CageRun(CageEnd.FAILED, why = "not a test of this bundle")
        val before = CageRules.childTicks(File("/proc/self/stat").readText())
        val js = assets.open("cage.cjs").bufferedReader().use { it.readText() }
        val t0 = SystemClock.elapsedRealtime()
        val node = begin(listOf(NODE, "--max-old-space-size=${CageRules.heapMb(memoryMb)}", "-e", js, "--", name))
        thread { runCatching { if (bundle != null) node.outputStream.use { it.write(bundle.tar) } else ParcelFileDescriptor.AutoCloseInputStream(from).use { i -> node.outputStream.use { i.copyTo(it) } } } }
        val out = thread { runCatching { ParcelFileDescriptor.AutoCloseOutputStream(to).use { o -> pass(node.inputStream, o) } } }
        val pid = Regex("pid=(\\d+)").find(node.toString())!!.groupValues[1]
        var peak = 0L; var end: CageEnd? = null
        while (!node.waitFor(100, TimeUnit.MILLISECONDS)) {
            val status = runCatching { File("/proc/$pid/status").readText() }.getOrDefault("")
            peak = maxOf(peak, CageRules.kilobytes(status, "VmHWM"))
            end = when {
                CageRules.kilobytes(status, "VmRSS") > memoryMb * 1024L -> CageEnd.MEMORY
                SystemClock.elapsedRealtime() - t0 > CageRules.WALL_MS -> CageEnd.TIME
                SystemClock.elapsedRealtime() - t0 > 2_000 && runCatching { CageRules.ownTicks(File("/proc/$pid/stat").readText()) * 1000 / android.system.Os.sysconf(android.system.OsConstants._SC_CLK_TCK) }.getOrDefault(0L) > CageRules.BUSY_FACTOR * (SystemClock.elapsedRealtime() - t0) -> CageEnd.TIME
                else -> continue
            }
            node.destroyForcibly(); node.waitFor(); break
        }
        val ms = SystemClock.elapsedRealtime() - t0
        out.join(2_000)
        val ticks = CageRules.childTicks(File("/proc/self/stat").readText()) - before
        return CageRun(end ?: CageRules.endOf(node.exitValue()), node.exitValue(), ms, ticks * 1000 / android.system.Os.sysconf(android.system.OsConstants._SC_CLK_TCK), (peak / 1024).toInt())
    }
    /** The rest is read and thrown away: a test that writes without end does not stand still, it meets the clock. */
    private fun pass(i: InputStream, o: java.io.OutputStream) {
        val b = ByteArray(8192); var left = CageRules.KEPT
        while (true) { val n = i.read(b); if (n < 0) return; if (left > 0) { o.write(b, 0, minOf(n, left)); left -= n } }
    }

    companion object {
        internal const val RUN = 1
        internal const val END = 2
        internal const val LIST = 3
        private const val NODE = "libaegis_node_js.so"
        private const val PROBE = "libaegis_node_wallprobe.so"
    }
}

/** The side of the app. */
internal object Cage {
    private val number = AtomicInteger()
    /** A file that must not be readable from the cage. It is there and the app can read it, looked at before every run: only then does "no such file" from inside the cage mean a wall. */
    private fun planted(c: Context) = File(c.noBackupFilesDir, "cage-planted").apply { if (!isFile || readText() != PLANTED) writeText(PLANTED); check(readText() == PLANTED) }
    private const val PLANTED = "a file of the app"

    /**
     * One test file, from its start until its process is gone; the caller's thread waits. `archive`: a tar with the project. `clear` is asked ten times a
     * second and must answer at once; at its first no the run ends as STOPPED.
     */
    fun run(c: Context, name: String, archive: File, memoryMb: Int, own: Boolean = false, clear: () -> Boolean): CageRun {
        val secret = runCatching { planted(c).path }.getOrNull() ?: return CageRun(CageEnd.FAILED, why = "no file to try the wall with")
        val up = CountDownLatch(1); val gone = CountDownLatch(1); var cage: IBinder? = null
        val line = object : ServiceConnection {
            override fun onServiceConnected(n: ComponentName, b: IBinder) { cage = b; if (runCatching { b.linkToDeath({ gone.countDown() }, 0) }.isFailure) gone.countDown(); up.countDown() }
            override fun onServiceDisconnected(n: ComponentName) {}
            override fun onNullBinding(n: ComponentName) { up.countDown() }
        }
        val hands = Executors.newFixedThreadPool(2) { Thread(it, "cage").apply { isDaemon = true } }
        val pipe = ParcelFileDescriptor.createPipe()
        var bound = false
        try {
            bound = c.bindIsolatedService(Intent(c, CageService::class.java), Context.BIND_AUTO_CREATE, "cage${number.incrementAndGet()}", hands, line)
            if (!bound || !up.await(20, TimeUnit.SECONDS)) return CageRun(CageEnd.FAILED, why = "Android gave no cage")
            val b = cage ?: return CageRun(CageEnd.FAILED, why = "Android gave no cage")
            val said = hands.submit<String> { ParcelFileDescriptor.AutoCloseInputStream(pipe[0]).use { String(it.readBytes(), Charsets.UTF_8) } }
            var run: CageRun? = null
            val began = SystemClock.elapsedRealtime()
            val call = thread(name = "cage-run", isDaemon = true) { run = ask(b, name, archive, memoryMb, secret, own, pipe[1]) }
            while (call.isAlive) { if (!clear()) break; call.join(100) }
            val stopped = call.isAlive
            // A run that brings no measurement of its own is charged the time it lasted, so that the owner's daily limit sees it.
            val lasted = SystemClock.elapsedRealtime() - began
            // The service ends itself, its child first. Without an answer in five seconds Android is asked to end it, with everything in it.
            runCatching { val q = Parcel.obtain(); try { b.transact(CageService.END, q, null, IBinder.FLAG_ONEWAY) } finally { q.recycle() } }
            if (!gone.await(5, TimeUnit.SECONDS)) { c.unbindService(line); bound = false; if (!gone.await(20, TimeUnit.SECONDS)) return CageRun(CageEnd.FAILED, ms = lasted, cpuMs = lasted, why = "the cage does not end") }
            call.join(2_000)
            val out = runCatching { said.get(2, TimeUnit.SECONDS) }.getOrDefault("")
            return CageRules.charged(if (stopped) CageRun(CageEnd.STOPPED) else run, lasted).copy(output = out)
        } finally { if (bound) runCatching { c.unbindService(line) }; pipe.forEach { runCatching { it.close() } }; hands.shutdown() }
    }
    /** The test files of an own bundle as the cage reads it, or why it takes none of it. Null: Android gave no cage, which says nothing of the bundle. */
    fun list(c: Context, bundle: File): Pair<List<String>?, String>? {
        val up = CountDownLatch(1); var cage: IBinder? = null
        val line = object : ServiceConnection {
            override fun onServiceConnected(n: ComponentName, b: IBinder) { cage = b; up.countDown() }
            override fun onServiceDisconnected(n: ComponentName) {}
            override fun onNullBinding(n: ComponentName) { up.countDown() }
        }
        val hands = Executors.newSingleThreadExecutor { Thread(it, "cage-list").apply { isDaemon = true } }
        var bound = false
        try {
            bound = c.bindIsolatedService(Intent(c, CageService::class.java), Context.BIND_AUTO_CREATE, "cage${number.incrementAndGet()}", hands, line)
            if (!bound || !up.await(20, TimeUnit.SECONDS)) return null
            val b = cage ?: return null
            val q = Parcel.obtain(); val r = Parcel.obtain()
            val said = try {
                ParcelFileDescriptor.open(bundle, ParcelFileDescriptor.MODE_READ_ONLY).use { i -> i.writeToParcel(q, 0); b.transact(CageService.LIST, q, r, 0) }
                if (r.readInt() == 1) ArrayList<String>().also(r::readStringList) to "" else null to (r.readString() ?: "no word")
            } finally { q.recycle(); r.recycle() }
            runCatching { val end = Parcel.obtain(); try { b.transact(CageService.END, end, null, IBinder.FLAG_ONEWAY) } finally { end.recycle() } }
            return said
        } catch (e: Exception) { return null } finally { if (bound) runCatching { c.unbindService(line) }; hands.shutdown() }
    }
    private fun ask(b: IBinder, name: String, archive: File, memoryMb: Int, planted: String, own: Boolean, out: ParcelFileDescriptor): CageRun {
        val q = Parcel.obtain(); val r = Parcel.obtain()
        return try {
            ParcelFileDescriptor.open(archive, ParcelFileDescriptor.MODE_READ_ONLY).use { i ->
                q.writeString(name); q.writeInt(memoryMb); q.writeString(planted); q.writeInt(if (own) 1 else 0); i.writeToParcel(q, 0); out.writeToParcel(q, 0)
                b.transact(CageService.RUN, q, r, 0); out.close()
            }
            CageRun(CageEnd.valueOf(r.readString()!!), r.readInt(), r.readLong(), r.readLong(), r.readInt(), r.readString()!!)
        } catch (e: Exception) { CageRun(CageEnd.FAILED, why = "${e.javaClass.simpleName} ${e.message}") } finally { q.recycle(); r.recycle(); runCatching { out.close() } }
    }
}
