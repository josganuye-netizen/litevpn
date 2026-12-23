package com.example.litevpn

import android.content.Context
import org.json.JSONObject
import java.util.Locale

data class TunnelProfile(
    val domain: String = "",
    val pubkeyHex: String = "",
    val resolverMode: String = "auto",
    val manualResolver: String = "9.9.9.9",
    val qtype: String = "TXT",
    val preset: String = "balanced",
    val uuid: String = "",
    val wsPath: String = "/ws",
    val wsHost: String = "",
    val tls: Boolean = false
) {
    fun normalizedQtype(): String = qtype.trim().uppercase(Locale.ROOT).ifEmpty { "TXT" }

    fun toCoreJson(resolverAddr: String): String {
        val dns = JSONObject()
            .put("domain", domain.trim())
            .put("pubkey_hex", pubkeyHex.trim())
            .put("resolver", resolverAddr)
            .put("qtype", normalizedQtype())
            .put("mode", "kcp")
            .put("test_handshake_only", false)

        val vless = JSONObject()
            .put("address", "127.0.0.1")
            .put("port", 443)
            .put("uuid", uuid.trim())
            .put("ws_path", if (wsPath.isBlank()) "/" else wsPath.trim())
            .put("ws_host", wsHost.trim())
            .put("tls", tls)

        return JSONObject()
            .put("socks_listen", "127.0.0.1:10808")
            .put("profile", preset)
            .put("dns", dns)
            .put("vless", vless)
            .toString()
    }
}

object ProfileStore {
    private const val PREF = "litevpn_profile"

    fun load(context: Context): TunnelProfile {
        val sp = context.getSharedPreferences(PREF, Context.MODE_PRIVATE)
        return TunnelProfile(
            domain = sp.getString("domain", "") ?: "",
            pubkeyHex = sp.getString("pubkey_hex", "") ?: "",
            resolverMode = sp.getString("resolver_mode", "auto") ?: "auto",
            manualResolver = sp.getString("manual_resolver", "9.9.9.9") ?: "9.9.9.9",
            qtype = sp.getString("qtype", "TXT") ?: "TXT",
            preset = sp.getString("preset", "balanced") ?: "balanced",
            uuid = sp.getString("uuid", "") ?: "",
            wsPath = sp.getString("ws_path", "/ws") ?: "/ws",
            wsHost = sp.getString("ws_host", "") ?: "",
            tls = sp.getBoolean("tls", false)
        )
    }

    fun save(context: Context, p: TunnelProfile) {
        context.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
            .putString("domain", p.domain.trim())
            .putString("pubkey_hex", p.pubkeyHex.trim())
            .putString("resolver_mode", p.resolverMode)
            .putString("manual_resolver", p.manualResolver.trim())
            .putString("qtype", p.normalizedQtype())
            .putString("preset", p.preset)
            .putString("uuid", p.uuid.trim())
            .putString("ws_path", p.wsPath.trim())
            .putString("ws_host", p.wsHost.trim())
            .putBoolean("tls", p.tls)
            .apply()
    }
}
