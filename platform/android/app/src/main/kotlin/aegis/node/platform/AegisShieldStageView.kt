package aegis.node.platform

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.Shader
import android.provider.Settings
import android.view.View
import android.view.animation.AccelerateDecelerateInterpolator
import kotlin.math.min

internal data class AegisShieldStageStyle(
    val shieldFillHex: Int,
    val innerRimHex: Int,
    val starFillHex: Int,
    val auraHex: Int,
    val baseAuraAlpha: Float,
    val maxAuraAlpha: Float,
    val warningRingHex: Int?,
    val allowsPulse: Boolean,
    val pulseDurationMs: Long,
    val pulseMinScale: Float,
    val pulseMaxScale: Float
) {
    companion object {
        fun forState(state: NodeUiState): AegisShieldStageStyle = when (state) {
            NodeUiState.RUNNING -> AegisShieldStageStyle(
                shieldFillHex = 0xFF0F1F3D.toInt(),
                innerRimHex = 0xFF7FA0FF.toInt(),
                starFillHex = 0xFFF0C451.toInt(),
                auraHex = 0xFF60A5FA.toInt(),
                baseAuraAlpha = 0.30f,
                maxAuraAlpha = 0.68f,
                warningRingHex = null,
                allowsPulse = true,
                pulseDurationMs = 1150L,
                pulseMinScale = 0.95f,
                pulseMaxScale = 1.07f
            )
            NodeUiState.CHECKING -> AegisShieldStageStyle(
                shieldFillHex = 0xFF0F1F3D.toInt(),
                innerRimHex = 0xFF5C7EE6.toInt(),
                starFillHex = 0xFFF0C451.toInt(),
                auraHex = 0xFF5C7EE6.toInt(),
                baseAuraAlpha = 0.14f,
                maxAuraAlpha = 0.34f,
                warningRingHex = null,
                allowsPulse = true,
                pulseDurationMs = 2100L,
                pulseMinScale = 0.97f,
                pulseMaxScale = 1.03f
            )
            NodeUiState.WAITING, NodeUiState.SUBMITTED -> AegisShieldStageStyle(
                shieldFillHex = 0xFF0F1F3D.toInt(),
                innerRimHex = 0xFF5C7EE6.toInt(),
                starFillHex = 0xFFF0C451.toInt(),
                auraHex = 0xFF38BDF8.toInt(),
                baseAuraAlpha = 0.20f,
                maxAuraAlpha = 0.20f,
                warningRingHex = null,
                allowsPulse = false,
                pulseDurationMs = 0L,
                pulseMinScale = 1.0f,
                pulseMaxScale = 1.0f
            )
            NodeUiState.BLOCKED -> AegisShieldStageStyle(
                shieldFillHex = 0xFF1E293B.toInt(),
                innerRimHex = 0xFFF59E0B.toInt(),
                starFillHex = 0xFFFBBF24.toInt(),
                auraHex = 0xFFF59E0B.toInt(),
                baseAuraAlpha = 0.16f,
                maxAuraAlpha = 0.16f,
                warningRingHex = 0xFFF59E0B.toInt(),
                allowsPulse = false,
                pulseDurationMs = 0L,
                pulseMinScale = 1.0f,
                pulseMaxScale = 1.0f
            )
            NodeUiState.OFF, NodeUiState.PAUSED -> AegisShieldStageStyle(
                shieldFillHex = 0xFF1E293B.toInt(),
                innerRimHex = 0xFF64748B.toInt(),
                starFillHex = 0xFF94A3B8.toInt(),
                auraHex = 0xFF64748B.toInt(),
                baseAuraAlpha = 0.0f,
                maxAuraAlpha = 0.0f,
                warningRingHex = null,
                allowsPulse = false,
                pulseDurationMs = 0L,
                pulseMinScale = 1.0f,
                pulseMaxScale = 1.0f
            )
        }
    }
}

/** Pure Android SDK hero stage rendering the AEGIS Shield with breathing pulse
 * and aura glow when active (dec:48441). Respects reduced-motion settings via
 * NodeLiveStatus.shouldPulse and never owns Start/Stop controls. */
internal class AegisShieldStageView(context: Context) : View(context) {
    private var uiState: NodeUiState = NodeUiState.OFF
    private var style: AegisShieldStageStyle = AegisShieldStageStyle.forState(NodeUiState.OFF)
    private var pulsePhase: Float = 0f
    private var pulseAnimator: ValueAnimator? = null

    private val auraPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.style = Paint.Style.STROKE
    }
    private val shieldPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.style = Paint.Style.FILL
    }
    private val rimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
    }
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.style = Paint.Style.FILL
    }

    private val unitOuterShield = Path().apply {
        moveTo(12f, 2f)
        lineTo(20.5f, 5.6f)
        lineTo(20.5f, 12.1f)
        cubicTo(20.5f, 17.4f, 16.9f, 21f, 12f, 22.6f)
        cubicTo(7.1f, 21f, 3.5f, 17.4f, 3.5f, 12.1f)
        lineTo(3.5f, 5.6f)
        close()
    }
    private val unitInnerRim = Path().apply {
        moveTo(12f, 3.3f)
        lineTo(19.3f, 6.4f)
        lineTo(19.3f, 12.0f)
        cubicTo(19.3f, 16.6f, 16.2f, 19.7f, 12f, 21.2f)
        cubicTo(7.8f, 19.7f, 4.7f, 16.6f, 4.7f, 12.0f)
        lineTo(4.7f, 6.4f)
        close()
    }
    private val unitStar = Path().apply {
        moveTo(12f, 6.8f)
        lineTo(13.42f, 10.15f)
        lineTo(17.05f, 10.46f)
        lineTo(14.28f, 12.84f)
        lineTo(15.12f, 16.38f)
        lineTo(12f, 14.48f)
        lineTo(8.88f, 16.38f)
        lineTo(9.72f, 12.84f)
        lineTo(6.95f, 10.46f)
        lineTo(10.58f, 10.15f)
        close()
    }

    private val drawMatrix = Matrix()
    private val scaledOuter = Path()
    private val scaledInner = Path()
    private val scaledStar = Path()

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    fun setNodeState(nextState: NodeUiState) {
        if (uiState == nextState && style == AegisShieldStageStyle.forState(nextState)) return
        uiState = nextState
        style = AegisShieldStageStyle.forState(nextState)
        syncAnimator()
        invalidate()
    }

    private fun animatorDurationScale(): Float = runCatching {
        Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
    }.getOrDefault(1f)

    private fun syncAnimator() {
        val animate = isAttachedToWindow &&
            style.allowsPulse &&
            NodeLiveStatus.shouldPulse(uiState, animatorDurationScale())
        if (!animate) {
            pulseAnimator?.cancel()
            pulseAnimator = null
            pulsePhase = 0f
            return
        }
        val targetDuration = style.pulseDurationMs.coerceAtLeast(300L)
        val existing = pulseAnimator
        if (existing != null && existing.isRunning && existing.duration == targetDuration) return
        existing?.cancel()
        pulseAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = targetDuration
            repeatMode = ValueAnimator.REVERSE
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
            addUpdateListener { anim ->
                pulsePhase = anim.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        syncAnimator()
    }

    override fun onDetachedFromWindow() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        super.onDetachedFromWindow()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val dp = resources.displayMetrics.density
        val defaultSize = (128f * dp).toInt()
        val w = resolveSize(defaultSize, widthMeasureSpec)
        val h = resolveSize(defaultSize, heightMeasureSpec)
        setMeasuredDimension(w, h)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val minDim = min(width, height).toFloat()
        if (minDim <= 0f) return

        val pulseScale = if (style.allowsPulse) {
            style.pulseMinScale + ((style.pulseMaxScale - style.pulseMinScale) * pulsePhase)
        } else {
            1.0f
        }
        val auraAlpha = style.baseAuraAlpha + ((style.maxAuraAlpha - style.baseAuraAlpha) * pulsePhase)

        if (auraAlpha > 0.01f) {
            val auraRadius = (minDim * 0.48f) * (0.94f + 0.08f * pulsePhase)
            val centerColor = Color.argb(
                (auraAlpha * 255f).toInt().coerceIn(0, 255),
                Color.red(style.auraHex),
                Color.green(style.auraHex),
                Color.blue(style.auraHex)
            )
            auraPaint.shader = RadialGradient(
                cx,
                cy,
                auraRadius.coerceAtLeast(1f),
                intArrayOf(centerColor, Color.TRANSPARENT),
                floatArrayOf(0.25f, 1f),
                Shader.TileMode.CLAMP
            )
            canvas.drawCircle(cx, cy, auraRadius, auraPaint)
        }

        style.warningRingHex?.let { ringColor ->
            ringPaint.color = ringColor
            ringPaint.strokeWidth = (minDim * 0.025f).coerceAtLeast(2f)
            canvas.drawCircle(cx, cy, minDim * 0.42f, ringPaint)
        }

        val shieldSize = (minDim * 0.68f) * pulseScale
        val unitScale = shieldSize / 24f
        drawMatrix.reset()
        drawMatrix.postScale(unitScale, unitScale)
        drawMatrix.postTranslate(cx - (12f * unitScale), cy - (12f * unitScale))

        unitOuterShield.transform(drawMatrix, scaledOuter)
        unitInnerRim.transform(drawMatrix, scaledInner)
        unitStar.transform(drawMatrix, scaledStar)

        shieldPaint.color = style.shieldFillHex
        canvas.drawPath(scaledOuter, shieldPaint)

        rimPaint.color = style.innerRimHex
        rimPaint.strokeWidth = (0.95f * unitScale).coerceAtLeast(1.5f)
        canvas.drawPath(scaledInner, rimPaint)

        starPaint.color = style.starFillHex
        canvas.drawPath(scaledStar, starPaint)
    }
}
