package com.example.litevpn

import android.content.Context
import org.json.JSONObject
import java.util.Locale

data class TunnelProfile(
    val domain: String = "",
    val pubkeyHex: String = "",
    val resolverMode: String = "auto",
    val manualResolver: String = "",
    val qtype: String = "TXT",
    val preset: String = "balanced",
    val uuid: String = "",
    val wsPath: String = "/ws",
    val wsHost: String = "",
    val tls: Boolean = false,
    val vlessAddress: String = "",
    val vlessPort: Int = 443,
    val sni: String = "",
    val payload: String = "",
    val proxyHost: String = ""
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

        val isDirect = domain.isBlank() && vlessAddress.isNotBlank()
        val safePort = if (vlessPort in 1..65535) vlessPort else 443
        val safePath = wsPath.trim().let {
            when {
                it.isEmpty() -> "/"
                it.startsWith("/") -> it
                else -> "/$it"
            }
        }
        val vless = JSONObject()
            .put("address", if (isDirect) vlessAddress.trim() else "127.0.0.1")
            .put("port", if (isDirect) safePort else 443)
            .put("uuid", uuid.trim())
            .put("ws_path", safePath)
            .put("ws_host", wsHost.trim())
            .put("sni", sni.trim())
            .put("tls", tls)
            .put("payload", payload)
            .put("proxy_host", proxyHost.trim())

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
            manualResolver = sp.getString("manual_resolver", "") ?: "",
            qtype = sp.getString("qtype", "TXT") ?: "TXT",
            preset = sp.getString("preset", "balanced") ?: "balanced",
            uuid = sp.getString("uuid", "") ?: "",
            wsPath = sp.getString("ws_path", "/ws") ?: "/ws",
            wsHost = sp.getString("ws_host", "") ?: "",
            tls = sp.getBoolean("tls", false),
            vlessAddress = sp.getString("vless_address", "") ?: "",
            vlessPort = sp.getInt("vless_port", 443).takeIf { it in 1..65535 } ?: 443,
            sni = sp.getString("sni", "") ?: "",
            payload = sp.getString("payload", "") ?: "",
            proxyHost = sp.getString("proxy_host", "") ?: ""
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
            .putString("vless_address", p.vlessAddress.trim())
            .putInt("vless_port", if (p.vlessPort in 1..65535) p.vlessPort else 443)
            .putString("sni", p.sni.trim())
            .putString("payload", p.payload)
            .putString("proxy_host", p.proxyHost.trim())
            .apply()
    }
}
