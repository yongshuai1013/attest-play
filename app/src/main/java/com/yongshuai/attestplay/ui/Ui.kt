package com.yongshuai.attestplay.ui

import android.app.Activity
import android.graphics.Color
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

object Ui {
    fun root(activity: Activity): LinearLayout {
        val scroll = ScrollView(activity)
        val col = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }
        scroll.addView(col)
        activity.setContentView(scroll)
        return col
    }

    fun text(parent: ViewGroup, s: String, size: Float = 14f, bold: Boolean = false): TextView {
        val tv = TextView(parent.context).apply {
            text = s
            textSize = size
            setTextColor(Color.parseColor("#ECEFF1"))
            if (bold) typeface = android.graphics.Typeface.DEFAULT_BOLD
            setPadding(0, 8, 0, 8)
            setTextIsSelectable(true)
        }
        parent.addView(tv)
        return tv
    }

    fun header(parent: ViewGroup, s: String): TextView = text(parent, s, 18f, bold = true)

    fun button(parent: ViewGroup, s: String, onClick: () -> Unit): Button {
        val b = Button(parent.context).apply {
            text = s
            setOnClickListener { onClick() }
        }
        parent.addView(b)
        return b
    }

    fun divider(parent: ViewGroup) {
        val v = android.view.View(parent.context)
        v.setBackgroundColor(Color.parseColor("#37474F"))
        parent.addView(v, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 2).apply {
            setMargins(0, 16, 0, 16)
        })
    }
}
