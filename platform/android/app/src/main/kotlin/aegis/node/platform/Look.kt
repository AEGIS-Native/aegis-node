package aegis.node.platform

import android.content.Context
import android.graphics.BlendMode
import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.RadialGradient
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.fonts.Font
import android.graphics.fonts.FontFamily
import android.graphics.fonts.FontStyle
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Inter for Latin letters and numbers, the phone's own type for everything else (license: app/INTER_FONT_LICENSE.txt). */
internal object Type {
    private val made = mutableMapOf<Int, Typeface>()

    fun of(context: Context, weight: Int): Typeface = made.getOrPut(weight) {
        val file = when (weight) { 700 -> R.font.inter_700; 600 -> R.font.inter_600; else -> R.font.inter_400 }
        Typeface.CustomFallbackBuilder(FontFamily.Builder(Font.Builder(context.resources, file).build()).build())
            .setStyle(FontStyle(weight, FontStyle.FONT_SLANT_UPRIGHT))
            .setSystemFallback("sans-serif")
            .build()
    }

    fun isOurs(face: Typeface?): Boolean = face in made.values
}

/** Size, weight and color of words in one line. */
internal fun TextView.words(size: Float, colorHex: String, weight: Int = 400) {
    textSize = size
    typeface = Type.of(context, weight)
    setTextColor(color(colorHex))
}

internal enum class Lamp { ON, BEFORE, LOST, CHECK }

/** The lamp in the bar: a dot with its light around it. */
internal class LampDot(context: Context) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val light = Paint(Paint.ANTI_ALIAS_FLAG)
    private var shines = true

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO // its word stands beside it
        show(Palette.LAMP_OFF, false)
    }

    fun show(hex: String, shine: Boolean) {
        shines = shine
        paint.color = color(hex)
        val c = context.dpInt(SIDE) / 2f
        val bare = paint.color and 0xFFFFFF
        light.shader = RadialGradient(c, c, c, intArrayOf(bare or (150 shl 24), bare or (60 shl 24), bare), floatArrayOf(0.3f, 0.55f, 1f), Shader.TileMode.CLAMP)
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) = setMeasuredDimension(context.dpInt(SIDE), context.dpInt(SIDE))

    override fun onDraw(canvas: Canvas) {
        val c = width / 2f
        if (shines) canvas.drawCircle(c, c, c, light)
        canvas.drawCircle(c, c, 4.5f * resources.displayMetrics.density, paint)
    }

    private companion object { const val SIDE = 28 }
}

/** The real emblem, small, beside the name. */
internal class EmblemMark(context: Context) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG).apply { blendMode = BlendMode.LIGHTEN }
    private val box = RectF()

    init { importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO }

    override fun onDraw(canvas: Canvas) {
        box.set(0f, 0f, width.toFloat(), height.toFloat())
        canvas.drawBitmap(AegisShieldStageView.emblemOf(context), null, box, paint)
    }
}

/** The same on every page: our emblem, the name, the lamp and its word. */
internal class TopBar(context: Context) : LinearLayout(context) {
    private val dot = LampDot(context)
    private val word = TextView(context).apply { words(13f, Palette.BAR_SUB) }
    private var last: Lamp? = null

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = context.dpInt(68)
        setPadding(context.dpInt(20), context.dpInt(6), context.dpInt(20), context.dpInt(6))
        addView(EmblemMark(context), LayoutParams(context.dpInt(34), context.dpInt(34)).apply { marginEnd = context.dpInt(10) })
        addView(TextView(context).apply {
            text = "AEGIS NODE"
            words(15f, Palette.BAR_TEXT, 600)
            // A name, not a text to read: it grows with large letters only as far as it stays in one line beside the lamp.
            val grown = resources.configuration.fontScale
            if (grown > 1.2f) textSize = 15f * 1.2f / grown
            maxLines = 1
            letterSpacing = 0.16f
        }, LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f))
        addView(dot)
        addView(word)
    }

    fun show(lamp: Lamp) {
        if (lamp == last) return
        last = lamp
        dot.show(when (lamp) { Lamp.ON -> Palette.LAMP_ON; Lamp.CHECK -> Palette.LAMP_CHECK; else -> Palette.LAMP_OFF }, lamp == Lamp.ON || lamp == Lamp.CHECK)
        word.text = context.getString(when (lamp) {
            Lamp.ON -> R.string.lamp_on
            Lamp.BEFORE -> R.string.lamp_before
            Lamp.LOST -> R.string.lamp_lost
            Lamp.CHECK -> R.string.lamp_check
        })
    }
}

/** The white button and the blue light all around it. */
internal class BrightGround(context: Context) : Drawable() {
    private val round = context.dpInt(4).toFloat()
    private val light = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = android.graphics.Color.parseColor(Palette.PRIMARY_LOW)
        setShadowLayer(context.dpInt(28).toFloat(), 0f, 0f, (color(Palette.CONTROL) and 0xFFFFFF) or (61 shl 24))
    }
    private val white = Paint(Paint.ANTI_ALIAS_FLAG)

    override fun onBoundsChange(bounds: Rect) {
        white.shader = LinearGradient(0f, bounds.top.toFloat(), 0f, bounds.bottom.toFloat(), color(Palette.PRIMARY), color(Palette.PRIMARY_LOW), Shader.TileMode.CLAMP)
    }

    override fun draw(canvas: Canvas) {
        val b = RectF(bounds)
        canvas.drawRoundRect(b, round, round, light)
        canvas.drawRoundRect(b, round, round, white)
    }

    override fun setAlpha(alpha: Int) = Unit
    override fun setColorFilter(filter: ColorFilter?) = Unit

    @Deprecated("Deprecated in Java")
    override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
}

/** A page whose shield gives way until the button stands on the screen without scrolling, down to its smallest size. */
internal class StageScroll(context: Context) : ScrollView(context) {
    private var kept = Int.MAX_VALUE
    var stage: AegisShieldStageView? = null
    /** The shield gives way no further than this. */
    var floorDp = SMALLEST_DP
        set(value) {
            if (field != value) { field = value; fitAnew() }
        }
    var button: View? = null
    var events: ScrollView? = null
    /** How much of the window is left under the button before anything is scrolled; negative when it stands below the fold. */
    var onRoom: ((Int) -> Unit)? = null
    var barPx = 0
        set(value) {
            if (field != value) { field = value; kept = Int.MAX_VALUE; requestLayout() }
        }
    private var lastWidth = 0
    private var lastHeight = 0

    /** Other words stand on the page: the shield is fitted to them anew, so it grows back where it had given way to longer ones. */
    fun fitAnew() { kept = Int.MAX_VALUE; requestLayout() }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val shield = stage
        val last = button
        val page = getChildAt(0) as? LinearLayout
        val w = MeasureSpec.getSize(widthMeasureSpec)
        val h = MeasureSpec.getSize(heightMeasureSpec)
        if (w != lastWidth || h != lastHeight) {
            lastWidth = w
            lastHeight = h
            kept = Int.MAX_VALUE // another screen: ask again; between two headlines it never grows back, so that changing numbers do not move it
        }
        shield?.mostPx = kept
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
        if (shield == null || last == null || page == null || h == 0) return
        fun footOf(): Int {
            var foot = page.paddingTop
            for (i in 0 until page.childCount) {
                val v = page.getChildAt(i)
                if (v.visibility == GONE) continue
                val m = v.layoutParams as LinearLayout.LayoutParams
                foot += m.topMargin + (if (m.weight > 0f) 0 else v.measuredHeight) + m.bottomMargin // a filler takes only what is left
                if (v === last) break
            }
            return foot
        }
        var over = footOf() + context.dpInt(12) + barPx - h
        // Fit whole event rows in the spare height. A single line still gets
        // the same button-first shield fitting as the rest of the page.
        events?.let { box ->
            val rows = box.getChildAt(0) as LinearLayout
            val room = box.measuredHeight - over
            var height = rows.paddingTop + rows.paddingBottom
            for (i in 0 until minOf(4, rows.childCount)) {
                val nextRow = height + rows.getChildAt(i).measuredHeight
                if (nextRow > room && i > 0) break
                height = nextRow
            }
            if (box.layoutParams.height != height) {
                box.layoutParams.height = height
                box.forceLayout()
                page.forceLayout()
                super.onMeasure(widthMeasureSpec, heightMeasureSpec)
                over = footOf() + context.dpInt(12) + barPx - h
            }
        }
        val next = (shield.measuredHeight - over).coerceAtLeast(context.dpInt(floorDp))
        if (over > 0 && next < shield.measuredHeight) {
            kept = next
            shield.mostPx = next
            shield.forceLayout()
            page.forceLayout()
            super.onMeasure(widthMeasureSpec, heightMeasureSpec)
        }
        onRoom?.invoke(h - footOf())
    }

    private companion object { const val SMALLEST_DP = 120 }
}

/** Three steps, and where the person stands. */
internal fun stepDots(context: Context, at: Int): LinearLayout = LinearLayout(context).apply {
    gravity = Gravity.CENTER
    importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
    contentDescription = context.getString(R.string.step_of_three, at + 1)
    repeat(3) { i ->
        addView(View(context).apply { setBackgroundColor(color(if (i == at) Palette.LINK else Palette.CARD_LINE)) },
            LinearLayout.LayoutParams(context.dpInt(26), context.dpInt(3)).apply { if (i > 0) marginStart = context.dpInt(6) })
    }
}

internal fun hairline(context: Context): View = View(context).apply {
    setBackgroundColor(color(Palette.HAIRLINE))
    layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, context.dpInt(1).coerceAtLeast(1))
}

/** Use the first requested language, even if Android would select a secondary language.
 * Keep en-IN in English and serve the Simplified set for all Chinese locales. */
internal fun Context.phoneWords(): Context {
    val first = if (android.os.Build.VERSION.SDK_INT >= 33) {
        val manager = getSystemService(android.app.LocaleManager::class.java)
        manager?.applicationLocales?.get(0) ?: manager?.systemLocales?.get(0)
    } else android.content.res.Resources.getSystem().configuration.locales[0]
    val locale = when (first?.language) {
        "ko" -> java.util.Locale.KOREAN
        "zh" -> java.util.Locale.SIMPLIFIED_CHINESE
        "hi" -> java.util.Locale.forLanguageTag("hi")
        else -> java.util.Locale.ENGLISH
    }
    return createConfigurationContext(android.content.res.Configuration().apply { setLocale(locale) })
}
