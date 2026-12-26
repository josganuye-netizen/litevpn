package com.example.litevpn

import android.net.Uri
import android.util.Base64
import org.json.JSONObject

object LinkExporter {

    /**
     * Export profil ke format link dnstt://pubkey@domain?...
     * Otomatis terbaca oleh LinkImporter (setelah patch '@').
     */
    fun toDnsttLink(p: TunnelProfile): String {
        val host = p.domain.trim()
        val pub = p.pubkeyHex.trim()
        val userPart = if (pub.isNotEmpty()) "${Uri.encode(pub)}@" else ""

        val params = buildList {
            if (p.qtype.isNotBlank()) add("qtype=${Uri.encode(p.qtype.trim())}")
            if (p.manualResolver.isNotBlank()) add("resolver=${Uri.encode(p.manualResolver.trim())}")
            if (p.preset.isNotBlank()) add("preset=${Uri.encode(p.preset.trim())}")
            if (p.uuid.isNotBlank()) add("uuid=${Uri.encode(p.uuid.trim())}")
            if (p.wsHost.isNotBlank()) add("wshost=${Uri.encode(p.wsHost.trim())}")
            if (p.wsPath.isNotBlank()) add("path=${Uri.encode(p.wsPath.trim())}")
        }.joinToString("&")

        val query = if (params.isNotEmpty()) "?$params" else ""
        return "dnstt://$userPart$host$query"
    }

    /**
     * Export profil ke format link vless:// standar (kompatibel Xray / v2rayNG / JOOS LITE VPN).
     */
    fun toVlessLink(p: TunnelProfile, remark: String = "JOOS-LITE"): String {
        val uuid = p.vlessUuid.ifBlank { p.uuid }.trim()
        val addr = p.vlessAddress.trim()
        val port = if (p.vlessPort in 1..65535) p.vlessPort else 80
        val security = if (p.tls) "tls" else "none"
        val path = p.vlessWsPath.ifBlank { p.wsPath }.ifBlank { "/" }
        val host = p.vlessWsHost.ifBlank { p.wsHost }.ifBlank { addr }

        val params = buildList {
            add("encryption=none")
            add("security=$security")
            add("type=ws")
            add("host=${Uri.encode(host)}")
            add("path=${Uri.encode(path)}")
            if (p.sni.isNotBlank()) add("sni=${Uri.encode(p.sni.trim())}")
            if (p.payload.isNotBlank()) add("payload=${Uri.encode(p.payload)}")
        }.joinToString("&")

        return "vless://$uuid@$addr:$port?$params#${Uri.encode(remark)}"
    }

    /**
     * Export profil lengkap (DNSTT + VLESS + Payload) ke JSON untuk disimpan sebagai file .json.
     */
    fun toJson(p: TunnelProfile, pretty: Boolean = true): String {
        val obj = JSONObject().apply {
            put("domain", p.domain)
            put("pubkey", p.pubkeyHex)
            put("resolver", p.manualResolver)
            put("qtype", p.qtype)
            put("preset", p.preset)
            put("uuid", p.uuid)
            put("vless_address", p.vlessAddress)
            put("vless_port", p.vlessPort)
            put("ws_host", p.wsHost)
            put("ws_path", p.wsPath)
            put("vless_uuid", p.vlessUuid)
            put("vless_ws_host", p.vlessWsHost)
            put("vless_ws_path", p.vlessWsPath)
            put("sni", p.sni)
            put("payload", p.payload)
            put("tls", p.tls)
        }
        return if (pretty) obj.toString(2) else obj.toString()
    }

    /**
     * Export profil lengkap ke Base64 satu baris (praktis buat dibagikan via WA/Telegram).
     */
    fun toBase64(p: TunnelProfile): String {
        val raw = toJson(p, pretty = false).toByteArray(Charsets.UTF_8)
        return Base64.encodeToString(raw, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }
}
