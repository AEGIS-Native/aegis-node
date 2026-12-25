package aegis.node.platform

import android.app.Activity
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ClipDrawable
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.graphics.drawable.StateListDrawable
import android.view.Gravity
import android.view.View
import android.view.accessibility.AccessibilityEvent
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

internal fun Context.dpInt(v: Int): Int = (v * resources.displayMetrics.density).toInt()

internal fun color(hex: String): Int = Color.parseColor(hex)

internal fun TextView.setTextIfChanged(value: CharSequence) {
    if (text?.toString() != value.toString()) text = value
}

internal fun View.setVisibilityIfChanged(next: Int) {
    if (visibility != next) visibility = next
}

internal fun roundedDrawable(
    fillHex: String,
    radiusDp: Int,
    strokeHex: String? = null,
    strokeDp: Int = 1,
    context: Context
): GradientDrawable = GradientDrawable().apply {
    setColor(color(fillHex))
    cornerRadius = context.dpInt(radiusDp).toFloat()
    if (strokeHex != null) setStroke(context.dpInt(strokeDp).coerceAtLeast(1), color(strokeHex))
}

/** Whatever can be pressed answers the moment it is touched (Founder 3655): a lit ground and a bright edge over it. */
internal fun markPresses(v: View) {
    val lit = android.graphics.drawable.StateListDrawable()
    lit.addState(intArrayOf(android.R.attr.state_pressed), roundedDrawable(Palette.PRESSED, 4, Palette.PRESSED_EDGE, 2, v.context))
    lit.addState(intArrayOf(), android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT))
    v.foreground = lit
}

internal fun makeCardBase(context: Context): LinearLayout = LinearLayout(context).apply {
    orientation = LinearLayout.VERTICAL
    setPadding(context.dpInt(16), context.dpInt(14), context.dpInt(16), context.dpInt(14))
    background = roundedDrawable(Palette.CARD, 4, Palette.CARD_LINE, context = context)
    layoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT
    ).apply { bottomMargin = context.dpInt(14) }
}

/** The one button of a screen: white with a blue light under it; the quiet one, for Stop, is the night with a bright edge. */
internal fun styleMainButton(button: Button, context: Context, quiet: Boolean = false) {
    button.isAllCaps = false
    button.stateListAnimator = null
    button.words(17f, if (quiet) Palette.STOP_TEXT else Palette.ON_PRIMARY, 700)
    button.minimumHeight = context.dpInt(56)
    button.elevation = 0f
    button.background = if (quiet) roundedDrawable(Palette.STOP, 4, Palette.STOP_LINE, context = context) else BrightGround(context)
}

/** A button that can not be pressed now is seen as one. */
internal fun View.setPressable(on: Boolean) {
    isEnabled = on
    alpha = if (on) 1f else 0.45f
}

/** Android's own switch in the drawing's shape: 48 by 28, a knob of 18. */
internal fun shapeSwitch(s: android.widget.Switch) {
    val c = s.context
    // The empty rim is a clear stroke and no inset: a switch makes its track smaller by the insets of its knob.
    fun oval(hex: String) = GradientDrawable().apply {
        shape = GradientDrawable.OVAL
        setColor(color(hex))
        setStroke(c.dpInt(10), Color.TRANSPARENT)
        setSize(c.dpInt(28), c.dpInt(28))
    }
    fun track(fill: String, edge: String) = roundedDrawable(fill, 14, edge, context = c).apply { setSize(c.dpInt(48), c.dpInt(28)) }
    fun states(on: Drawable, off: Drawable) = StateListDrawable().apply {
        addState(intArrayOf(android.R.attr.state_checked), on)
        addState(intArrayOf(), off)
    }
    s.thumbDrawable = states(oval(Palette.PRIMARY), oval(Palette.NOTE))
    s.trackDrawable = states(track(Palette.CONTROL_LOW, Palette.STOP_LINE), track(Palette.CARD, Palette.CARD_LINE))
    s.switchMinWidth = c.dpInt(48)
}

internal fun shapeSlider(s: android.widget.SeekBar) {
    val c = s.context
    s.progressDrawable = LayerDrawable(arrayOf(
        roundedDrawable(Palette.CARD_LINE, 3, context = c),
        ClipDrawable(roundedDrawable(Palette.CONTROL, 3, context = c), Gravity.START, ClipDrawable.HORIZONTAL)
    )).apply {
        setId(0, android.R.id.background)
        setId(1, android.R.id.progress)
    }
    s.thumb = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(color(Palette.CONTROL)); setSize(c.dpInt(20), c.dpInt(20)) }
    s.minHeight = c.dpInt(6)
    s.maxHeight = c.dpInt(6)
    s.splitTrack = false
    s.setPadding(0, 0, 0, 0) // it begins and ends where the words do
    s.thumbOffset = 0
}

internal fun styleSecondaryButton(button: Button, context: Context) {
    button.isAllCaps = false
    button.words(15f, Palette.TEXT, 600)
    button.background = roundedDrawable(Palette.CARD, 4, Palette.CARD_LINE, context = context)
    button.stateListAnimator = null
}

internal fun hideKeyboard(activity: Activity, root: View, focus: View?) {
    val imm = activity.getSystemService(InputMethodManager::class.java)
    val target = focus ?: root
    imm?.hideSoftInputFromWindow(target.windowToken, 0)
}

internal fun showResult(activity: Activity, banner: TextView, msg: String) {
    banner.setTextIfChanged(msg)
    Toast.makeText(activity, msg, Toast.LENGTH_SHORT).show()
}

internal class FoldSection(
    val card: LinearLayout,
    val header: LinearLayout,
    val content: LinearLayout,
    val arrow: TextView,
    val title: String,
    val openDesc: String,
    val closedDesc: String
) {
    var isOpen: Boolean = true
        private set

    fun setOpen(open: Boolean) {
        isOpen = open
        content.visibility = if (open) View.VISIBLE else View.GONE
        arrow.text = if (open) "\u25BE" else "\u25B8"
        header.contentDescription = if (open) openDesc.format(title) else closedDesc.format(title)
    }

    fun toggle() {
        setOpen(!isOpen)
    }
}

internal fun makeFold(
    context: Context,
    title: String,
    startOpen: Boolean,
    onUserToggle: (() -> Unit)? = null
): FoldSection {
    val card = makeCardBase(context)
    val titleView = TextView(context).apply {
        text = title
        words(16f, Palette.TEXT, 600)
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }
    val arrow = TextView(context).apply {
        textSize = 22f
        setTextColor(color(Palette.SUB))
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }
    val header = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = context.dpInt(48)
        isClickable = true
        isFocusable = true
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
    }
    header.addView(titleView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
    header.addView(arrow)
    val content = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, context.dpInt(8), 0, 0)
    }
    card.addView(header)
    card.addView(content)
    val fold = FoldSection(
        card = card,
        header = header,
        content = content,
        arrow = arrow,
        title = title,
        openDesc = context.getString(R.string.fold_open_desc),
        closedDesc = context.getString(R.string.fold_closed_desc)
    )
    fold.setOpen(startOpen)
    header.setOnClickListener {
        fold.toggle()
        onUserToggle?.invoke()
        header.sendAccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED)
    }
    return fold
}

/** The owner's words for a closed pairing code. */
internal fun pairingError(c: android.content.Context, code: String): String = c.getString(when (DevicePairing.errorKey(code)) {
    "pair_error_device_code_invalid" -> R.string.pair_error_device_code_invalid
    "pair_error_device_code_expired" -> R.string.pair_error_device_code_expired
    "pair_error_device_code_expired_or_used" -> R.string.pair_error_device_code_expired_or_used
    "pair_error_device_clock_skew" -> R.string.pair_error_device_clock_skew
    "pair_error_device_proof_invalid" -> R.string.pair_error_device_proof_invalid
    "pair_error_max_nodes_reached" -> R.string.pair_error_max_nodes_reached
    "pair_error_agent_not_yours" -> R.string.pair_error_agent_not_yours
    "pair_error_consent_denied" -> R.string.pair_error_consent_denied
    "pair_error_state_mismatch" -> R.string.pair_error_state_mismatch
    "pair_error_missing_verifier" -> R.string.pair_error_missing_verifier
    "pair_error_return_uri_invalid" -> R.string.pair_error_return_uri_invalid
    "pair_error_network_unavailable" -> R.string.pair_error_network_unavailable
    "pair_error_hub_timeout" -> R.string.pair_error_hub_timeout
    "pair_error_already_paired" -> R.string.pair_error_already_paired
    "pair_error_stop_first" -> R.string.pair_error_stop_first
    "pair_error_hub_check_failed" -> R.string.pair_error_hub_check_failed
    else -> R.string.pair_error_failed
})

/** Once over a finished screen: our type where a view still has the phone's, and Korean lines that break between
 * words, not inside them (Android 13 and later can do it). */
internal fun finishWords(v: android.view.View) {
    if (v is TextView && v.typeface != Typeface.MONOSPACE && !Type.isOurs(v.typeface)) {
        v.typeface = Type.of(v.context, if (v.typeface?.isBold == true) 700 else 400)
    }
    if (android.os.Build.VERSION.SDK_INT >= 33 && v is TextView && v !is android.widget.EditText) {
        v.lineBreakWordStyle = android.graphics.text.LineBreakConfig.LINE_BREAK_WORD_STYLE_PHRASE
    }
    if (v.isClickable && v !is android.widget.SeekBar && v !is android.widget.Switch) markPresses(v)
    if (v is LinearLayout) v.clipChildren = false // the light around the button is wider than the button
    if (v is android.view.ViewGroup) for (i in 0 until v.childCount) finishWords(v.getChildAt(i))
}

/** Android's own page where this app may be allowed to put its new versions in. */
internal fun installPage(c: Context) = android.content.Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, android.net.Uri.parse("package:${c.packageName}"))
