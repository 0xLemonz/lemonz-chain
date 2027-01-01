package com.lemonz.cloudminer.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast

/** Copies a plain token to the system clipboard and confirms with a short toast. */
fun copyPlainText(context: Context, label: String, text: String) {
    try {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(context, "کپی شد", Toast.LENGTH_SHORT).show()
    } catch (_: Exception) {
        // Clipboard can be unavailable in rare headless states — never crash the UI.
    }
}
