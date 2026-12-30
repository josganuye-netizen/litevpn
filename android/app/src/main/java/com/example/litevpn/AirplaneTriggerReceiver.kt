package com.example.litevpn

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class AirplaneTriggerReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_AUTO_AIRPLANE) return
        val prefs = context.getSharedPreferences("litevpn_profile", Context.MODE_PRIVATE)
        val enabled = prefs.getBoolean("auto_airplane_3x", false)
        if (!enabled) {
            resultCode = Activity.RESULT_CANCELED
            resultData = "disabled"
            return
        }
        if (!AirplaneAccessibilityService.isEnabled()) {
            resultCode = Activity.RESULT_CANCELED
            resultData = "a11y_off"
            return
        }
        val triggered = try {
            AirplaneAccessibilityService.triggerToggle(4000L)
        } catch (t: Throwable) {
            resultCode = Activity.RESULT_CANCELED
            resultData = "error:${t.javaClass.simpleName}"
            return
        }
        if (triggered) {
            resultCode = Activity.RESULT_OK
            resultData = "triggered"
        } else {
            resultCode = Activity.RESULT_CANCELED
            resultData = "busy"
        }
    }

    companion object {
        const val ACTION_AUTO_AIRPLANE = "com.example.litevpn.ACTION_AUTO_AIRPLANE"
    }
}
