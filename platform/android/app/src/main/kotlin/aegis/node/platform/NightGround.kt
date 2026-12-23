package aegis.node.platform

import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.RadialGradient
import android.graphics.Rect
import android.graphics.Shader
import android.graphics.drawable.Drawable

/** The night every screen stands in, with the light behind the shield (dec:50789). */
internal class NightGround(private val density: Float) : Drawable() {
    private val sky = Paint()
    private val light = Paint()

    override fun onBoundsChange(bounds: Rect) {
        val night = color(Palette.NIGHT)
        sky.shader = LinearGradient(
            0f, bounds.top.toFloat(), 0f, bounds.bottom.toFloat(),
            intArrayOf(color(Palette.NIGHT_TOP), color(Palette.NIGHT_MIDDLE), night), floatArrayOf(0f, 0.6f, 1f), Shader.TileMode.CLAMP
        )
        val glow = color(Palette.NIGHT_LIGHT) and 0xFFFFFF
        light.shader = RadialGradient(0f, 0f, 1f, intArrayOf(glow or (66 shl 24), glow, glow), floatArrayOf(0f, 0.72f, 1f), Shader.TileMode.CLAMP).apply {
            setLocalMatrix(Matrix().apply {
                setScale(420f * density, 380f * density)
                postTranslate(bounds.exactCenterX(), bounds.top + bounds.height() * 0.27f)
            })
        }
    }

    override fun draw(canvas: Canvas) {
        canvas.drawRect(bounds, sky)
        canvas.drawRect(bounds, light)
    }

    override fun setAlpha(alpha: Int) = Unit
    override fun setColorFilter(filter: ColorFilter?) = Unit

    @Deprecated("Deprecated in Java")
    override fun getOpacity(): Int = PixelFormat.OPAQUE
}
