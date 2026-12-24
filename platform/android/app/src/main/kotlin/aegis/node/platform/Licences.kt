package aegis.node.platform

import android.app.Activity
import android.app.Dialog
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowInsets
import android.widget.BaseAdapter
import android.widget.ListView
import android.widget.TextView

/** The open source inside this app, read from the package itself: no net, nothing leaves. The text is long, so only the lines on the screen are drawn. */
internal object Licences {
    /** One piece for each paragraph; a long list of libraries is one piece for each 40 lines. */
    fun pieces(text: String): List<String> = text.split(Regex("\n[ \t]*\n")).flatMap { it.lines().chunked(40) }.map { it.joinToString("\n").trimEnd() }.filter { it.isNotBlank() }

    fun show(activity: Activity) {
        val all = pieces(activity.resources.openRawResource(R.raw.licences).bufferedReader().use { it.readText() })
        val list = ListView(activity).apply {
            divider = null
            clipToPadding = false
            setBackgroundColor(android.graphics.Color.parseColor(Palette.NIGHT))
            contentDescription = activity.getString(R.string.licences_title)
            adapter = object : BaseAdapter() {
                override fun getCount() = all.size
                override fun getItem(n: Int) = all[n]
                override fun getItemId(n: Int) = n.toLong()
                override fun getView(n: Int, old: View?, parent: ViewGroup) = ((old as? TextView) ?: TextView(activity).apply {
                    setPadding(activity.dpInt(20), activity.dpInt(6), activity.dpInt(20), activity.dpInt(6))
                }).apply { words(if (n == 0) 20f else 12.5f, if (n == 0) Palette.HEADLINE else Palette.SUB, if (n == 0) 700 else 400); text = all[n] }
            }
            setOnApplyWindowInsetsListener { v, i -> v.setPadding(0, topOf(i), 0, bottomOf(i)); i }
        }
        Dialog(activity, android.R.style.Theme_Material_NoActionBar).apply { // Back closes it
            window?.night()
            setContentView(list)
            show()
        }
    }

    /** One color to all four edges, as on every other screen. */
    @Suppress("DEPRECATION") private fun Window.night() = android.graphics.Color.parseColor(Palette.NIGHT).let {
        setBackgroundDrawable(android.graphics.drawable.ColorDrawable(it))
        statusBarColor = it
        navigationBarColor = it
    }
    @Suppress("DEPRECATION") private fun topOf(i: WindowInsets) = if (android.os.Build.VERSION.SDK_INT >= 30) i.getInsets(WindowInsets.Type.systemBars()).top else i.systemWindowInsetTop
    @Suppress("DEPRECATION") private fun bottomOf(i: WindowInsets) = if (android.os.Build.VERSION.SDK_INT >= 30) i.getInsets(WindowInsets.Type.systemBars()).bottom else i.systemWindowInsetBottom
}
