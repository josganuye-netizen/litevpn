package com.example.litevpn

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object LogStore {
    private const val FILE_NAME = "litevpn.log"
    private const val MAX_BYTES = 32 * 1024L
    private const val KEEP_LINES = 180
    private val fmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    @Synchronized
    fun append(context: Context, tag: String, message: String) {
        try {
            val f = File(context.filesDir, FILE_NAME)
            val ts = fmt.format(Date())
            val clean = message.replace('\r', ' ').trimEnd()
            f.appendText("$ts [$tag] $clean\n")
            if (f.length() > MAX_BYTES) {
                val lines = f.readLines()
                val kept = if (lines.size > KEEP_LINES) lines.takeLast(KEEP_LINES) else lines
                f.writeText(kept.joinToString("\n", postfix = "\n"))
            }
        } catch (_: Throwable) {
        }
    }

    @Synchronized
    fun read(context: Context): String {
        return try {
            val f = File(context.filesDir, FILE_NAME)
            if (!f.exists()) "(belum ada log)" else f.readText().ifBlank { "(log kosong)" }
        } catch (t: Throwable) {
            "(gagal baca log: ${t.message})"
        }
    }

    @Synchronized
    fun clear(context: Context) {
        try {
            val f = File(context.filesDir, FILE_NAME)
            if (f.exists()) f.writeText("")
        } catch (_: Throwable) {
        }
    }

    fun mask(value: String): String {
        val v = value.trim()
        if (v.length <= 10) return if (v.isEmpty()) "(kosong)" else "***"
        return "${v.take(6)}...${v.takeLast(4)}"
    }
}
