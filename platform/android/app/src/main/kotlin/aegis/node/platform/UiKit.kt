package aegis.node.platform

import android.app.Activity
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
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

internal fun makeCardBase(context: Context): LinearLayout = LinearLayout(context).apply {
    orientation = LinearLayout.VERTICAL
    setPadding(context.dpInt(16), context.dpInt(14), context.dpInt(16), context.dpInt(14))
    background = roundedDrawable(Palette.CARD, 14, Palette.CARD_LINE, context = context)
    layoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT
    ).apply { bottomMargin = context.dpInt(14) }
}

internal fun makeSectionTitle(context: Context, title: String): TextView = TextView(context).apply {
    text = title
    textSize = 15f
    setTypeface(null, Typeface.BOLD)
    setTextColor(color(Palette.LABEL))
    setPadding(0, 0, 0, context.dpInt(8))
}

internal fun makeRecommendedChip(context: Context): TextView = TextView(context).apply {
    text = context.getString(R.string.recommended_badge)
    textSize = 11f
    setTypeface(null, Typeface.BOLD)
    setTextColor(color(Palette.ACCENT))
    background = roundedDrawable(Palette.ACCENT_SOFT, 99, context = context)
    setPadding(context.dpInt(8), context.dpInt(2), context.dpInt(8), context.dpInt(2))
    gravity = Gravity.CENTER
    layoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.WRAP_CONTENT,
        LinearLayout.LayoutParams.WRAP_CONTENT
    ).apply { marginStart = context.dpInt(8) }
    visibility = View.GONE
}

internal fun stylePrimaryButton(button: Button, fillHex: String, textHex: String, context: Context, strokeHex: String? = null) {
    button.isAllCaps = false
    button.setTypeface(null, Typeface.BOLD)
    button.setTextColor(color(textHex))
    button.background = roundedDrawable(fillHex, 12, strokeHex, context = context)
    button.stateListAnimator = null
}

internal fun styleSecondaryButton(button: Button, context: Context) {
    button.isAllCaps = false
    button.setTextColor(color(Palette.TEXT))
    button.background = roundedDrawable(Palette.CARD, 12, Palette.CARD_LINE, context = context)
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
        textSize = 17f
        setTypeface(null, Typeface.BOLD)
        setTextColor(color(Palette.TEXT))
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }
    val arrow = TextView(context).apply {
        textSize = 16f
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

/** A horizontal row: value text grows/shrinks, the Recommended chip sits beside it. */
internal fun makeValueRow(context: Context, valueView: TextView, chip: TextView): LinearLayout =
    LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(valueView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        addView(chip)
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

/** Korean lines break between words, not inside them (Android 13 and later can do it). */
internal fun breakBetweenWords(v: android.view.View) {
    if (android.os.Build.VERSION.SDK_INT < 33) return
    if (v is android.widget.TextView && v !is android.widget.EditText) {
        v.lineBreakWordStyle = android.graphics.text.LineBreakConfig.LINE_BREAK_WORD_STYLE_PHRASE
    }
    if (v is android.view.ViewGroup) for (i in 0 until v.childCount) breakBetweenWords(v.getChildAt(i))
}
