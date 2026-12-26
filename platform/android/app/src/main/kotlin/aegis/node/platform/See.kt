package aegis.node.platform

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Presentation
import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.Image
import android.media.ImageReader
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.net.Uri
import android.net.http.SslError
import android.os.BatteryManager
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.view.View
import android.view.WindowManager
import android.webkit.GeolocationPermissions
import android.webkit.JsPromptResult
import android.webkit.JsResult
import android.webkit.PermissionRequest
import android.webkit.RenderProcessGoneDetail
import android.webkit.SslErrorHandler
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/** SEE from the side of the app: when a run begins and how it is ended (phone-see-v1). */
internal class SeeEnd(val outcome: SeeOutcome, val why: String?)

internal object See {
    // One thread for beginning and ending, never the one that draws: a visit begins only when the one before is gone.
    private val hand = Executors.newSingleThreadExecutor { Thread(it, "see-hand").apply { isDaemon = true } }
    private val one = Semaphore(1)
    /** The hold of the Node's service on the visit; touched only by `hand`. */
    private var hold: Pair<Context, ServiceConnection>? = null

    /**
     * One visit, from its begin to its record; the caller's thread waits. `held`: the Node's service holds the process, without a notice of
     * its own, because Android lets no app begin one from behind. `endNow` is asked five times a second. False: another visit ran, and none was made.
     */
    fun visit(by: Context, held: Boolean, askId: String, address: String, walk: Boolean = false, endNow: () -> SeeEnd? = { null }): Boolean {
        if (!one.tryAcquire(5, TimeUnit.SECONDS)) return false // a visit that was stopped is gone long before
        try {
            val app = by.applicationContext
            if (!hand.submit<Boolean> { start(by, held, askId, address, walk) }.get()) { SeeFiles.bare(app, SeeOutcome.NOT_SEEN, "Android refused the start"); return true }
            val last = SystemClock.elapsedRealtime() + 60_000
            var n = 0
            while (!SeeFiles.recorded(app)) {
                Thread.sleep(200)
                val end = endNow() ?: when {
                    ++n % 5 == 0 && SeeFiles.runs(app) && pid(app) == null -> SeeEnd(SeeOutcome.NOT_SEEN, GONE)
                    SystemClock.elapsedRealtime() > last -> SeeEnd(SeeOutcome.NOT_SEEN, "no record after 60 seconds")
                    else -> null
                } ?: continue
                hand.submit { end(app, end.outcome, end.why) }.get()
                break
            }
            hand.submit { end(app, SeeOutcome.NOT_SEEN, GONE) }.get() // its record is there; the process and the hold go
            return true
        } finally { one.release() }
    }
    /**
     * Stop, and the Node that begins. The window's own thread is not asked: while the browser draws it stands still for up to nine
     * seconds (seen 2026-12-24). The process of the visit is ended from here, whatever it does.
     */
    fun stop(c: Context, outcome: SeeOutcome = SeeOutcome.STOPPED_BY_OWNER, why: String? = null) { val app = c.applicationContext; hand.execute { end(app, outcome, why) } }
    /** The app opens: a visit that went away together with the app gets its record. */
    fun settle(c: Context) {
        val app = c.applicationContext
        hand.execute { if (one.tryAcquire()) try { end(app, SeeOutcome.NOT_SEEN, GONE) } finally { one.release() } }
    }

    private fun start(by: Context, held: Boolean, askId: String, address: String, walk: Boolean): Boolean {
        val app = by.applicationContext
        end(app, SeeOutcome.NOT_SEEN, GONE)
        SeeFiles.ask(app, askId, address)
        val i = Intent(app, SeeService::class.java).putExtra("walk", walk)
        if (!held) return runCatching { app.startForegroundService(i) }.getOrNull() != null
        val line = object : ServiceConnection {
            override fun onServiceConnected(n: ComponentName, b: IBinder) {}
            override fun onServiceDisconnected(n: ComponentName) {}
        }
        hold = by to line // also a refused one has to be let go
        return runCatching { by.bindService(i, line, Context.BIND_AUTO_CREATE) }.getOrDefault(false)
    }
    private fun end(c: Context, outcome: SeeOutcome, why: String?) {
        val pid = pid(c) // before the hold is let go: then the visit ends itself
        hold?.let { (by, line) -> runCatching { by.unbindService(line) } }; hold = null
        runCatching { c.stopService(Intent(c, SeeService::class.java)) } // first, or Android would begin it again
        if (pid != null) {
            Process.killProcess(pid)
            for (i in 1..100) { if (!File("/proc/$pid").exists()) break; Thread.sleep(20) }
            SeeFiles.clean(c)
        }
        // It ran and its process is not there: nobody stopped it.
        if (pid == null && SeeFiles.runs(c)) SeeFiles.bare(c, SeeOutcome.NOT_SEEN, GONE) else SeeFiles.bare(c, outcome, why)
    }
    private fun pid(c: Context): Int? = runCatching { c.getSystemService(ActivityManager::class.java).runningAppProcesses }.getOrNull()?.firstOrNull { it.processName == c.packageName + ":see" }?.pid
    const val GONE = "Android ended the visit"
}

/** What a visit leaves on this phone: the note of what was asked, its record and picture, and the last look that saw something. */
internal object SeeFiles {
    fun folder(c: Context) = File(c.filesDir, "see").apply { mkdirs() }
    /** Everything that a browser keeps here has its name in it, but for one empty folder `textures`; the app itself has no browser. */
    fun clean(c: Context) {
        for (at in listOf(c.dataDir, c.cacheDir)) at.listFiles()?.filter { it.isDirectory && (it.name.contains("webview", ignoreCase = true) || it.name == "app_textures") }?.forEach { it.deleteRecursively() }
    }
    private fun asked(c: Context) = File(folder(c), "asked")
    private fun running(c: Context) = File(folder(c), "running")
    /** By the app, before the process of the visit is there. */
    fun ask(c: Context, askId: String, address: String) { runCatching { File(folder(c), "last").deleteRecursively(); running(c).delete(); asked(c).writeText(SeeNote.write(askId, address)) } }
    /** By the visit, once: a process that Android began again finds nothing to do, and writes what became of the first. */
    fun take(c: Context): Pair<String, String>? {
        if (!asked(c).renameTo(running(c))) { bare(c, SeeOutcome.NOT_SEEN, See.GONE); return null }
        return runCatching { SeeNote.read(running(c).readText()) }.getOrNull()
    }
    fun runs(c: Context) = running(c).exists()
    fun recorded(c: Context) = File(folder(c), "last/record.json").exists()
    fun lastOutcome(c: Context): SeeOutcome? = runCatching { SeeOutcome.valueOf(org.json.JSONObject(File(folder(c), "last/record.json").readText()).getString("outcome")) }.getOrNull()
    /** Whole or not at all; the note of the visit goes with it. A look that saw something also takes the place of the one shown. */
    @Synchronized fun put(c: Context, record: SeeRecord, picture: ByteArray?) {
        runCatching {
            if (record.outcome == SeeOutcome.SEEN) {
                val fresh = File(folder(c), "seen.new"); fresh.deleteRecursively(); check(fresh.mkdirs())
                if (picture != null) File(fresh, "picture.webp").writeBytes(picture)
                File(fresh, "record.json").writeText(record.json())
                val shown = File(folder(c), "seen"); shown.deleteRecursively(); check(fresh.renameTo(shown))
            }
            val out = File(folder(c), "last"); out.deleteRecursively(); check(out.mkdirs())
            if (picture != null) File(out, "picture.webp").writeBytes(picture)
            File(out, "record.new").writeText(record.json()); check(File(out, "record.new").renameTo(File(out, "record.json")))
            asked(c).delete(); running(c).delete()
        }
    }
    /** For a visit that was ended from outside its window: who asked and what for, and no time. Nothing when it wrote its record itself. */
    @Synchronized fun bare(c: Context, outcome: SeeOutcome, why: String?) {
        if (recorded(c)) return // `last` is empty when a visit is asked for, so this one is its own
        val (askId, address) = runCatching { SeeNote.read((if (runs(c)) running(c) else asked(c)).readText()) }.getOrNull() ?: return
        put(c, SeeRecord(askId, address, address, outcome, why, System.currentTimeMillis(), null, null, null, false, emptyList(), emptyList(), emptySet(), 0,
            Build.MANUFACTURER, Build.MODEL, Build.VERSION.RELEASE, WebView.getCurrentWebViewPackage()?.versionName ?: "", 0, 0, "unknown", false, null), null)
    }
}

/**
 * One look at one page, in a process of its own that ends with the look. The page is drawn in a window on a display that exists only
 * in memory: a page that is not shown waits with its drawing, and its times would be false (seen in step 0).
 */
class SeeService : Service() {
    override fun attachBaseContext(base: android.content.Context) = super.attachBaseContext(base.phoneWords())

    private val main = Handler(Looper.getMainLooper())
    private val eyes = HandlerThread("see-picture")
    private val power by lazy { getSystemService(PowerManager::class.java) }
    private var awake: PowerManager.WakeLock? = null
    private var web: WebView? = null
    private var window: Presentation? = null
    private var display: VirtualDisplay? = null
    private var reader: ImageReader? = null
    // Under `times`: the pictures come on their own thread.
    private val times = SeeTimes()
    private var held: Image? = null
    private var given = 0L
    private var ended = false
    /** The Node's service holds this process. */
    private var bound = false

    private var askId = ""; private var address = ""; private var walk: String? = null
    private var width = 0; private var height = 0; private var bytesBefore = 0L
    private var loaded = false; private var moves = 0; private var httpError: Int? = null; private var inUse = false
    private val notLoaded = LinkedHashMap<String, String>()
    private val refused = LinkedHashSet<String>()

    /** Held by the Node's service: its notice stands for both. */
    override fun onBind(i: Intent?): IBinder { bound = true; go(false); return Binder() }
    override fun onStartCommand(i: Intent?, flags: Int, id: Int): Int {
        notice()
        go(i?.getBooleanExtra("walk", false) == true)
        return START_NOT_STICKY
    }

    private fun go(ours: Boolean) {
        if (address.isNotEmpty()) return // one page at a time
        val asked = SeeFiles.take(this)
        if (asked == null) { if (!bound) { stopForeground(STOP_FOREGROUND_REMOVE); stopSelf() }; return }
        askId = asked.first; address = asked.second
        if (BuildConfig.SEE_WALK && ours) walk = runCatching { File(SeeFiles.folder(this), "walk.html").readText() }.getOrNull()
        main.postDelayed({ finish(SeeOutcome.STOPPED_AT_LIMIT, "45 seconds") }, WHOLE_MS)
        // The same for a window whose thread stands still: from a thread that never draws.
        eyes.start()
        Handler(eyes.looper).postDelayed({ SeeFiles.bare(this, SeeOutcome.STOPPED_AT_LIMIT, "45 seconds"); SeeFiles.clean(this); Process.killProcess(Process.myPid()) }, WHOLE_MS + 2_000)
        try { begin() } catch (e: Throwable) { finish(SeeOutcome.NOT_SEEN, e.javaClass.simpleName) }
    }

    private fun notice() {
        val m = getSystemService(NotificationManager::class.java)
        m.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.see_title), NotificationManager.IMPORTANCE_LOW))
        val n = Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_shield).setContentTitle(getString(R.string.see_title))
            .setContentText(getString(R.string.see_notice)).setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTICE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) else startForeground(NOTICE, n)
    }

    private fun begin() {
        if (!SeeAsk.mayOpen(address)) return finish(SeeOutcome.LEFT_THE_LIST, "not on the list")
        blocked()?.let { return finish(SeeOutcome.NOT_SEEN, it) }
        awake = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "aegis:see").apply { acquire(WHOLE_MS + 5_000) }
        SeeFiles.clean(this)
        WebView.setDataDirectorySuffix(SUFFIX)
        WebView.setWebContentsDebuggingEnabled(false)
        inUse = power.isInteractive
        val m = resources.displayMetrics
        width = m.widthPixels; height = m.heightPixels
        val r = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 4)
        r.setOnImageAvailableListener({ picture(it) }, Handler(eyes.looper))
        reader = r
        val d = getSystemService(DisplayManager::class.java).createVirtualDisplay("aegis-see", width, height, m.densityDpi, r.surface, 0)
        display = d
        val p = Presentation(this, d.display)
        // Whoever uses the phone keeps the keyboard, the touch and the screen reader.
        p.window?.addFlags(WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE)
        val v = WebView(p.context)
        v.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        web = v
        shut(v)
        p.setContentView(v)
        p.show()
        window = p
        v.loadUrl(WARM) // the browser is warm before the time begins
        main.postDelayed(tick, TICK_MS)
    }

    /** PS-CLEAN: what a page may not have. Each no is noted, for the one who builds the page. */
    private fun shut(v: WebView) {
        v.settings.apply {
            javaScriptEnabled = true; domStorageEnabled = true
            useWideViewPort = true; loadWithOverviewMode = true // as Chrome lays a page out
            allowFileAccess = false; allowContentAccess = false; setGeolocationEnabled(false)
            setSupportMultipleWindows(true); javaScriptCanOpenWindowsAutomatically = true // asked for, refused below and noted
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        }
        v.setDownloadListener { _, _, _, _, _ -> refused += "download" }
        v.webChromeClient = object : WebChromeClient() {
            override fun onCreateWindow(w: WebView, dialog: Boolean, gesture: Boolean, result: Message): Boolean { refused += "second window"; return false }
            override fun onPermissionRequest(r: PermissionRequest) { refused += "camera, microphone or protected media"; r.deny() }
            override fun onGeolocationPermissionsShowPrompt(origin: String, back: GeolocationPermissions.Callback) { refused += "place"; back.invoke(origin, false, false) }
            override fun onShowFileChooser(w: WebView, back: ValueCallback<Array<Uri>>, p: FileChooserParams): Boolean { refused += "files"; back.onReceiveValue(null); return true }
            override fun onJsAlert(w: WebView, u: String, m: String, r: JsResult): Boolean { r.cancel(); return true }
            override fun onJsConfirm(w: WebView, u: String, m: String, r: JsResult): Boolean { r.cancel(); return true }
            override fun onJsPrompt(w: WebView, u: String, m: String, d: String?, r: JsPromptResult): Boolean { r.cancel(); return true }
            override fun onJsBeforeUnload(w: WebView, u: String, m: String, r: JsResult): Boolean { r.confirm(); return true }
        }
        v.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(w: WebView, r: WebResourceRequest): Boolean {
                val to = r.url.toString()
                if (!r.isForMainFrame) { val web = r.url.scheme == "https"; if (!web) refused += "another app"; return !web }
                if (r.url.scheme != "https" && r.url.scheme != "http") { refused += "another app"; return true }
                if (SeeAsk.mayOpen(to) && ++moves <= SeeAsk.MAX_MOVES) return false
                finish(SeeOutcome.LEFT_THE_LIST, if (moves > SeeAsk.MAX_MOVES) "moved more than ${SeeAsk.MAX_MOVES} times" else "to " + (r.url.host ?: "?"))
                return true
            }
            // Ways that do not ask: a form that is sent, an address that the page sets itself.
            override fun onPageStarted(w: WebView, u: String, icon: Bitmap?) { if (u != WARM && !SeeAsk.mayOpen(u)) finish(SeeOutcome.LEFT_THE_LIST, "to " + (Uri.parse(u).host ?: "?")) }
            override fun onPageFinished(w: WebView, u: String) { if (given == 0L) give(w) else if (u != WARM) loaded = true }
            override fun onReceivedError(w: WebView, r: WebResourceRequest, e: WebResourceError) {
                miss(r.url.toString(), e.description.toString())
                if (r.isForMainFrame && given != 0L) finish(SeeOutcome.NOT_REACHED, e.description.toString())
            }
            override fun onReceivedHttpError(w: WebView, r: WebResourceRequest, e: WebResourceResponse) {
                if (r.isForMainFrame) httpError = e.statusCode else miss(r.url.toString(), "HTTP ${e.statusCode}")
            }
            override fun onReceivedSslError(w: WebView, h: SslErrorHandler, e: SslError) {
                h.cancel(); miss(e.url, "certificate")
                if (!loaded && SeeRecord.cut(e.url) == SeeRecord.cut(address)) finish(SeeOutcome.NOT_REACHED, "certificate")
            }
            override fun onRenderProcessGone(w: WebView, d: RenderProcessGoneDetail): Boolean { finish(SeeOutcome.NOT_SEEN, if (d.didCrash()) "the browser crashed" else "Android took the browser away"); return true }
        }
    }
    private fun miss(u: String, why: String) { if (u.startsWith("http") && notLoaded.size < SeeRecord.MAX_NOT_LOADED) notLoaded.putIfAbsent(SeeRecord.cut(u), why) }

    private fun give(v: WebView) {
        bytesBefore = TrafficStats.getUidRxBytes(Process.myUid())
        synchronized(times) { given = SystemClock.elapsedRealtime() }
        val page = walk
        if (page == null) v.loadUrl(address) else v.loadDataWithBaseURL(address, page, "text/html", "utf-8", null)
    }

    /** On its own thread. The newest picture stays open until the next one comes: at the end it is the picture of the run. */
    private fun picture(r: ImageReader) = synchronized(times) {
        if (ended) return@synchronized
        val img = r.acquireLatestImage() ?: return@synchronized
        val p = img.planes[0]
        val points = IntArray(4096) { n -> p.buffer.getInt((n / 64 * img.height / 64) * p.rowStride + (n % 64 * img.width / 64) * p.pixelStride) }
        if (given == 0L) times.before(points) else times.picture(SystemClock.elapsedRealtime() - given, points)
        held?.close(); held = img
    }

    private val tick = object : Runnable {
        override fun run() {
            if (ended) return
            val now = SystemClock.elapsedRealtime()
            when {
                given != 0L && bytes() > MAX_BYTES -> finish(SeeOutcome.STOPPED_AT_LIMIT, "10 MB")
                heat() >= 2 -> finish(SeeOutcome.STOPPED_AT_LIMIT, "heat")
                given != 0L && synchronized(times) { times.done(now - given, loaded) } ->
                    if (synchronized(times) { times.pictures } == 0) finish(SeeOutcome.NOT_SEEN, "nothing was drawn") else finish(SeeOutcome.SEEN, null)
                else -> main.postDelayed(this, TICK_MS)
            }
        }
    }
    private fun bytes(): Long = (TrafficStats.getUidRxBytes(Process.myUid()) - bytesBefore).coerceAtLeast(0)
    private fun heat(): Int = power.currentThermalStatus
    private fun blocked(): String? {
        val b = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val percent = b?.let { it.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) * 100 / it.getIntExtra(BatteryManager.EXTRA_SCALE, 100).coerceAtLeast(1) } ?: -1
        return seeBlocked(percent, (b?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0) != 0, power.isPowerSaveMode, heat())
    }
    private fun network(): String {
        val c = getSystemService(ConnectivityManager::class.java)
        val n = runCatching { c.getNetworkCapabilities(c.activeNetwork) }.getOrNull() ?: return "unknown"
        return if (n.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) "Wi-Fi" else if (n.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) "mobile data" else "other"
    }

    /** Once, whatever ended it. The record is written before the process goes. */
    private fun finish(outcome: SeeOutcome, why: String?) {
        if (ended) return
        val at = synchronized(times) { ended = true; if (given == 0L) 0L else SystemClock.elapsedRealtime() - given }
        val here = web?.url ?: address
        runCatching { window?.dismiss() }
        runCatching {
            val drawn = if (outcome == SeeOutcome.SEEN || outcome == SeeOutcome.STOPPED_AT_LIMIT) held?.let { shrink(it) } else null
            val record = SeeRecord(askId, address, if (here == WARM) address else here, outcome, why, System.currentTimeMillis(), httpError, times.firstMs,
                times.stoodMs(at), times.stillMoving(at), times.changes, notLoaded.toList(), refused, if (given == 0L) 0 else bytes(),
                Build.MANUFACTURER, Build.MODEL, Build.VERSION.RELEASE, WebView.getCurrentWebViewPackage()?.versionName ?: "", width, height, network(), inUse,
                drawn?.let { MessageDigest.getInstance("SHA-256").digest(it).joinToString("") { b -> "%02x".format(b) } })
            SeeFiles.put(this, record, drawn)
        }
        runCatching { web?.destroy() }; runCatching { display?.release() }; runCatching { held?.close(); reader?.close() }
        stopForeground(STOP_FOREGROUND_REMOVE); stopSelf()
        awake?.let { if (it.isHeld) it.release() }
        // The process holds the page's store open; it ends, and the store goes with it.
        // While somebody holds it Android would begin it again: then the one who holds it ends it.
        if (!bound) main.postDelayed({ leave() }, 200)
    }
    /** At most 400 KB, the first screen as it stood. */
    private fun shrink(img: Image): ByteArray? {
        val p = img.planes[0]; p.buffer.rewind()
        val wide = Bitmap.createBitmap(p.rowStride / p.pixelStride, img.height, Bitmap.Config.ARGB_8888)
        wide.copyPixelsFromBuffer(p.buffer)
        val b = Bitmap.createBitmap(wide, 0, 0, img.width, img.height)
        for (quality in intArrayOf(85, 65, 45, 25, 5)) {
            val o = java.io.ByteArrayOutputStream()
            @Suppress("DEPRECATION") b.compress(Bitmap.CompressFormat.WEBP, quality, o)
            if (o.size() <= MAX_PICTURE) return o.toByteArray()
        }
        return null
    }
    private fun leave() { SeeFiles.clean(this); Process.killProcess(Process.myPid()) }
    /** Ended from outside: whoever did it writes why. */
    override fun onDestroy() { super.onDestroy(); if (address.isNotEmpty()) leave() }

    private companion object {
        const val CHANNEL = "aegis-see"
        const val NOTICE = 0x41454A
        const val SUFFIX = "see"
        const val WARM = "about:blank"
        const val WHOLE_MS = 45_000L
        const val TICK_MS = 200L
        const val MAX_BYTES = 10_000_000L
        const val MAX_PICTURE = 400_000
    }
}
