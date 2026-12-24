package aegis.node.platform

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.BlendMode
import android.graphics.Canvas
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.ComposeShader
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.os.PowerManager
import android.provider.Settings
import android.view.Choreographer
import android.view.View
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

/** Our shield, alive: the emblem and the rings of aegishome.org, drawn as the approved picture (dec:50789).
 * The picture measures 500 by 500; the canvas is scaled to that and every number below is the picture's.
 * Thirty frames a second while a person can see it, twelve at rest, none otherwise; the service draws nothing.
 * The emblem lies on what is behind it by LIGHTEN, so an opaque ground must be drawn in the same layer. */
internal class AegisShieldStageView(context: Context) : View(context) {
    private val motion = StageMotion(StageMode.REST)
    private var seen = false
    private var running = false
    private var lastFrame = 0L

    /** Less than its full size where words are large or a screen is short: the button comes first. */
    var mostPx = Int.MAX_VALUE
        set(value) {
            if (field != value) { field = value; requestLayout() }
        }

    private val fill = Paint(Paint.ANTI_ALIAS_FLAG)
    private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val box = RectF()

    private val halo = glow(0x4EA8FF, 0.36f, 0x1C66E0, 0.14f)
    private val amber = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        shader = RadialGradient(C, C, HALO * CORNER * 0.68f, argb(0xE0A06A, 0.24f), argb(0xE0A06A, 0f), Shader.TileMode.CLAMP)
    }
    private val sweep = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        val beam = SweepGradient(
            C, C,
            // The beam ends at BEAM degrees, far from where the circle closes: at that seam a phone draws white specks.
            intArrayOf(argb(SAPPHIRE, 0f), argb(SAPPHIRE, 0f), argb(SAPPHIRE, 0.08f), argb(ICE, 0.32f), argb(ICE, 0f), argb(ICE, 0f)),
            floatArrayOf(0f, (BEAM - 85) / 360f, (BEAM - 40) / 360f, (BEAM - 6) / 360f, BEAM / 360f, 1f)
        )
        val band = RadialGradient(
            C, C, SWEEP * CORNER, intArrayOf(argb(0, 0f), argb(0, 0f), argb(0, 1f), argb(0, 1f)),
            floatArrayOf(0f, 0.48f, 0.5f, 1f), Shader.TileMode.CLAMP
        )
        shader = ComposeShader(beam, band, BlendMode.DST_IN)
    }
    private val emblem = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG).apply { blendMode = BlendMode.LIGHTEN }
    /** The homepage's own light (aegishome.org, shield-nucleus-glow): its colors, its place in the emblem, 3 s. */
    private val nucleus = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        shader = RadialGradient(
            0f, 0f, NUCLEUS, intArrayOf(argb(0xEBFAFF, 0.92f), argb(0x94DCFF, 0.68f), argb(0x40A8FF, 0.36f), argb(0x1C6CDC, 0.12f), argb(0x1C6CDC, 0f)),
            floatArrayOf(0f, 0.18f / 0.8f, 0.42f / 0.8f, 0.66f / 0.8f, 1f), Shader.TileMode.CLAMP
        )
        blendMode = BlendMode.SCREEN
    }
    private val plain = Paint(Paint.FILTER_BITMAP_FLAG)
    private var filterLight = 1f
    private var filterSaturation = 1f

    private val longMarks = marks { it % 30 == 0 }
    private val shortMarks = marks { it % 30 != 0 }
    private val dots = FloatArray(DOTS * 4).also { a ->
        for (i in 0 until DOTS) {
            val from = i * 2 * PI / DOTS
            val to = from + 2.0 / OUTER
            a[i * 4] = C + OUTER * cos(from).toFloat()
            a[i * 4 + 1] = C + OUTER * sin(from).toFloat()
            a[i * 4 + 2] = C + OUTER * cos(to).toFloat()
            a[i * 4 + 3] = C + OUTER * sin(to).toFloat()
        }
    }

    private val clock = object : Choreographer.FrameCallback {
        override fun doFrame(now: Long) {
            if (!running) return
            if (lastFrame != 0L) motion.step((now - lastFrame) / 1e9f)
            lastFrame = now
            invalidate()
            Choreographer.getInstance().postFrameCallbackDelayed(this, if (motion.onlyBreathes) BREATH_PAUSE_MS else FRAME_PAUSE_MS)
        }
    }

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO // the words beside it say the state
    }

    /** Called every second by the screen; it also notices a power saver or a wish for no motion that came in between. */
    fun setMode(next: StageMode) {
        val changed = motion.mode != next
        if (changed) motion.goTo(next)
        sync(changed)
    }

    private fun sync(changed: Boolean) {
        val move = seen && isAttachedToWindow && motionWanted()
        if (move && !running) {
            running = true
            lastFrame = 0L
            Choreographer.getInstance().postFrameCallback(clock)
        } else if (!move && running) {
            running = false
            Choreographer.getInstance().removeFrameCallback(clock)
        }
        if (!running && (changed || motion.look != StageLook.of(motion.mode))) {
            motion.settle()
            invalidate()
        }
    }

    private fun motionWanted(): Boolean {
        val scale = runCatching {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        }.getOrDefault(1f)
        return scale > 0f && context.getSystemService(PowerManager::class.java)?.isPowerSaveMode != true
    }

    override fun onVisibilityAggregated(isVisible: Boolean) {
        super.onVisibilityAggregated(isVisible)
        seen = isVisible
        sync(changed = false)
    }

    override fun onDetachedFromWindow() {
        running = false
        Choreographer.getInstance().removeFrameCallback(clock)
        super.onDetachedFromWindow()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val most = minOf((LARGEST_DP * resources.displayMetrics.density).toInt(), mostPx)
        val side = min(resolveSize(most, widthMeasureSpec), resolveSize(most, heightMeasureSpec))
        setMeasuredDimension(side, side)
    }

    /** Another size is grown into, not jumped to. */
    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        if (oldw <= 0 || w <= 0 || oldw == w || !motionWanted()) return
        val from = oldw.toFloat() / w
        scaleX = from; scaleY = from
        animate().scaleX(1f).scaleY(1f).setDuration(GROW_MS).start()
    }

    override fun onDraw(canvas: Canvas) {
        val side = min(width, height).toFloat()
        if (side <= 0f) return
        val look = motion.look
        canvas.save()
        canvas.scale(side / (2 * C), side / (2 * C))
        if (first) {
            // The very first picture of the app: only the emblem. Everything else needs work a phone does once, and until
            // that is done the window would stand black between the start picture and this one.
            first = false
            box.set(C - EMBLEM, C - EMBLEM, C + EMBLEM, C + EMBLEM)
            canvas.drawBitmap(emblemOf(context), null, box, plain)
            canvas.restore()
            postInvalidateOnAnimation()
            return
        }

        val breath = StageMotion.swing(motion.halo)
        val haloLight = 0.72f + 0.28f * breath
        scaled(canvas, 0.95f + 0.11f * breath) {
            halo.alpha = byte(haloLight * (1 - look.amber))
            canvas.drawCircle(C, C, HALO, halo)
            if (look.amber > 0f) {
                amber.alpha = byte(haloLight * look.amber)
                canvas.drawCircle(C, C, HALO, amber)
            }
        }
        if (look.sweep > 0f) turned(canvas, motion.sweep * 360f - 90f - BEAM) {
            sweep.alpha = byte(look.sweep)
            canvas.drawCircle(C, C, SWEEP, sweep)
        }

        stroke(ICE, 0.6f, 1.6f)
        canvas.drawLines(longMarks, line)
        stroke(ICE, 0.22f, 1f)
        canvas.drawLines(shortMarks, line)

        if (look.rings > 0f) {
            ring(canvas, motion.ring, SAPPHIRE, 0.4f * look.rings)
            ring(canvas, (motion.ring + 0.5f) % 1f, GOLD_LINE, 0.34f * look.rings)
        }

        turned(canvas, motion.outer * 360f) {
            stroke(LINE, 0.3f, 1f)
            canvas.drawLines(dots, line)
            arc(canvas, OUTER, -90f, 45f, SAPPHIRE, 1f, 2.2f)
            arc(canvas, OUTER, 90f, 45f, ICE, 0.8f, 1.8f)
            dot(canvas, 394f, 106f, 4.5f, ICE, 1f)
            dot(canvas, 106f, 394f, 3.6f, SAPPHIRE, 1f)
        }
        turned(canvas, -motion.inner * 360f) {
            stroke(LINE, 0.22f, 1f)
            canvas.drawCircle(C, C, INNER, line)
            arc(canvas, INNER, -90f, 42.7f, GOLD, 1f, 2f)
            arc(canvas, INNER, 135f, 45f, SAPPHIRE, 0.75f, 1.6f)
            dot(canvas, 368f, 122f, 4f, GOLD, 1f)
        }

        if (look.gold > 0f) {
            line.strokeCap = Paint.Cap.ROUND
            arc(canvas, 190f, motion.gold * 360f, look.arc * 3.6f, GOLD, look.gold, 3f)
            line.strokeCap = Paint.Cap.BUTT
        }

        if (look.signals > 0f) {
            signal(canvas, motion.signal, 110f, 145f, 3.4f, ICE, look.signals)
            signal(canvas, motion.signal + 0.656f, 395f, 340f, 3.4f, SAPPHIRE, look.signals)
            signal(canvas, motion.signal + 0.344f, 385f, 155f, 3f, GOLD, look.signals)
        }

        if (filterLight != look.light || filterSaturation != look.saturation) {
            filterLight = look.light
            filterSaturation = look.saturation
            val matrix = ColorMatrix().apply { setSaturation(look.saturation) }
            matrix.postConcat(ColorMatrix().apply { setScale(look.light, look.light, look.light, 1f) })
            emblem.colorFilter = ColorMatrixColorFilter(matrix)
        }
        val up = FLOAT * StageMotion.swing(motion.floating)
        box.set(C - EMBLEM, C - EMBLEM - up, C + EMBLEM, C + EMBLEM - up)
        canvas.drawBitmap(emblemOf(context), null, box, emblem)
        if (look.nucleus > 0f) {
            val swell = StageMotion.swing(motion.nucleus)
            canvas.translate(C - EMBLEM + 0.503f * 2 * EMBLEM, C - EMBLEM + 0.52f * 2 * EMBLEM - up)
            canvas.scale(0.84f + 0.28f * swell, 0.84f + 0.28f * swell)
            nucleus.alpha = byte(look.nucleus * (0.3f + 0.7f * swell))
            canvas.drawCircle(0f, 0f, NUCLEUS, nucleus)
        }
        canvas.restore()
    }

    private inline fun turned(canvas: Canvas, degrees: Float, draw: () -> Unit) {
        canvas.save()
        canvas.rotate(degrees, C, C)
        draw()
        canvas.restore()
    }

    private inline fun scaled(canvas: Canvas, scale: Float, draw: () -> Unit) {
        canvas.save()
        canvas.scale(scale, scale, C, C)
        draw()
        canvas.restore()
    }

    private fun stroke(rgb: Int, alpha: Float, width: Float) {
        line.color = argb(rgb, alpha)
        line.strokeWidth = width
    }

    private fun arc(canvas: Canvas, radius: Float, from: Float, length: Float, rgb: Int, alpha: Float, width: Float) {
        stroke(rgb, alpha, width)
        box.set(C - radius, C - radius, C + radius, C + radius)
        canvas.drawArc(box, from, length, false, line)
    }

    private fun dot(canvas: Canvas, x: Float, y: Float, radius: Float, rgb: Int, alpha: Float) {
        fill.color = argb(rgb, alpha)
        canvas.drawCircle(x, y, radius, fill)
    }

    private fun ring(canvas: Canvas, phase: Float, rgb: Int, alpha: Float) {
        val t = StageMotion.ease(0f, 0.58f, phase)
        val scale = 0.76f + 0.46f * t
        stroke(rgb, alpha * 0.65f * (1 - t), scale)
        canvas.drawCircle(C, C, 176f * scale, line)
    }

    /** A spark that lights up at the rim and goes out on its way to the middle. */
    private fun signal(canvas: Canvas, phase: Float, x: Float, y: Float, radius: Float, rgb: Int, alpha: Float) {
        val p = phase % 1f
        val scale = 1 - 0.5f * StageMotion.ease(0.42f, 1f, p)
        val light = if (p < 0.25f) StageMotion.ease(0.42f, 1f, p * 4) else 1 - StageMotion.ease(0.42f, 1f, (p - 0.25f) / 0.75f)
        dot(canvas, C + (x - C) * scale, C + (y - C) * scale, radius * scale, rgb, alpha * light)
    }

    companion object {
        const val LARGEST_DP = 330f
        private const val GROW_MS = 350L
        private const val FRAME_PAUSE_MS = 25L // with the wait for the screen's next beat: 33 ms at 60 and at 120 a second
        private const val BREATH_PAUSE_MS = 75L // 12 a second: at rest nothing moves but the light and the slow float
        private const val C = 250f
        private const val CORNER = 1.4142f // a round gradient of a style sheet ends at the corner of its box
        private const val HALO = 210f
        private const val SWEEP = 205f
        private const val EMBLEM = 150f
        private const val FLOAT = 7.6f
        private const val NUCLEUS = 0.24f * 2 * EMBLEM * CORNER * 0.8f // 48 % of the emblem wide, to where its light is nothing
        private const val OUTER = 204f
        private const val INNER = 174f
        private const val DOTS = 107
        private const val BEAM = 220f

        private const val SAPPHIRE = 0x4EA8FF
        private const val ICE = 0x8AD0FF
        private const val GOLD = 0xC8AA6E
        private const val GOLD_LINE = 0xC8AA6E
        private const val LINE = 0x78AAEB

        private var picture: Bitmap? = null
        private var first = true // once in the life of the app

        /** The emblem, its edge faded to nothing in the file itself: the drawing's fade still holds two thirds at the edge,
         * where the emblem's ground is not quite black, and a square would show on a good screen. */
        fun emblemOf(context: Context): Bitmap = picture ?: BitmapFactory
            .decodeResource(context.resources, R.drawable.emblem, BitmapFactory.Options().apply { inScaled = false }).also { picture = it }

        private fun byte(share: Float): Int = (share * 255f + 0.5f).toInt().coerceIn(0, 255)

        private fun argb(rgb: Int, alpha: Float): Int = (byte(alpha) shl 24) or rgb

        private fun glow(near: Int, nearAlpha: Float, far: Int, farAlpha: Float): Paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            shader = RadialGradient(
                C, C, HALO * CORNER * 0.7f, intArrayOf(argb(near, nearAlpha), argb(far, farAlpha), argb(far, 0f)),
                floatArrayOf(0f, 0.4f / 0.7f, 1f), Shader.TileMode.CLAMP
            )
        }

        private fun marks(which: (Int) -> Boolean): FloatArray = (0 until 360 step 6).filter(which).flatMap { a ->
            val x = cos((a - 90) * PI / 180).toFloat()
            val y = sin((a - 90) * PI / 180).toFloat()
            val from = if (a % 30 == 0) 226f else 232f
            listOf(C + x * from, C + y * from, C + x * 240f, C + y * 240f)
        }.toFloatArray()
    }
}
