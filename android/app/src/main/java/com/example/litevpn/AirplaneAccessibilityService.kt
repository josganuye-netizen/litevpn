package com.example.litevpn

import android.accessibilityservice.AccessibilityService
import android.os.Handler
import android.os.Looper
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo

class AirplaneAccessibilityService : AccessibilityService() {

    private val handler = Handler(Looper.getMainLooper())

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Idle total kalau tidak sedang diminta toggle
        if (!isToggling || waitingToTurnOff) return
        val root = rootInActiveWindow ?: return
        if (tryClickAirplaneTile(root)) {
            if (!waitingToTurnOff) {
                waitingToTurnOff = true
                handler.postDelayed({
                    if (!isToggling) return@postDelayed
                    val r2 = rootInActiveWindow
                    if (r2 != null) tryClickAirplaneTile(r2)
                    handler.postDelayed({
                        performGlobalAction(GLOBAL_ACTION_BACK)
                        isToggling = false
                        waitingToTurnOff = false
                    }, 800)
                }, toggleDelayMs)
            }
        }
    }

    override fun onInterrupt() {
        isToggling = false
        waitingToTurnOff = false
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        super.onDestroy()
    }

    private fun tryClickAirplaneTile(node: AccessibilityNodeInfo): Boolean {
        val label = (node.text?.toString() ?: "") + " " + (node.contentDescription?.toString() ?: "")
        val lower = label.lowercase()
        val match = lower.contains("mode pesawat") || lower.contains("airplane") || lower.contains("flight mode")
        if (match && node.isClickable) {
            return node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        }
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            if (tryClickAirplaneTile(child)) return true
        }
        return false
    }

    companion object {
        @Volatile var instance: AirplaneAccessibilityService? = null
        @Volatile var isToggling = false
        @Volatile private var waitingToTurnOff = false
        @Volatile private var toggleDelayMs = 4000L

        fun isEnabled(): Boolean = instance != null

        fun triggerToggle(delayMs: Long = 4000L): Boolean {
            val svc = instance ?: return false
            if (isToggling) return false
            toggleDelayMs = delayMs
            waitingToTurnOff = false
            isToggling = true
            svc.performGlobalAction(GLOBAL_ACTION_QUICK_SETTINGS)
            // Timeout pengaman kalau tile tidak ketemu
            svc.handler.postDelayed({
                if (isToggling) {
                    isToggling = false
                    waitingToTurnOff = false
                }
            }, delayMs + 8000L)
            return true
        }
    }
}
