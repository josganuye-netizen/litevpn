package com.example.litevpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.UUID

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
    val vlessUuid: String = "",
    val vlessWsPath: String = "/ws",
    val vlessWsHost: String = "",
    val tls: Boolean = false,
    val vlessAddress: String = "",
    val vlessPort: Int = 443,
    val sni: String = "",
    val payload: String = "",
    val proxyHost: String = "",
    val autoPingEnabled: Boolean = true,
    val autoPingIntervalSec: Int = 15,
    val autoPingHost: String = "cp.cloudflare.com",
    val reconnectDelaySec: Int = 3,
    val darkTheme: Boolean = true,
    val activeMode: String = "dnstt",
    val protocol: String = "vless",
    val network: String = "ws",
    val sshHost: String = "",
    val sshPort: Int = 443,
    val sshUser: String = "",
    val sshPassword: String = "",
    val sshMode: String = "wss",
    val sshSni: String = "",
    val sshWsHost: String = "",
    val sshWsPath: String = "/",
    val sshPayload: String = "",
    val sshProxyHost: String = "",
    val sshProxyPort: Int = 0
) {
    fun normalizedQtype(): String = qtype.trim().uppercase(Locale.ROOT).ifEmpty { "TXT" }

    fun normalizedProtocol(): String = protocol.trim().lowercase(Locale.ROOT).let { if (it in setOf("vmess", "trojan", "vless")) it else "vless" }

    fun normalizedNetwork(): String = network.trim().lowercase(Locale.ROOT).let { if (it in setOf("ws", "httpupgrade")) it else "ws" }

    fun toCoreJson(resolverAddr: String): String {
        val dns = JSONObject()
            .put("domain", if (activeMode == "dnstt" || (activeMode == "ssh" && sshMode.trim().lowercase(Locale.ROOT) == "dnstt")) domain.trim() else "")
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
            .put("protocol", normalizedProtocol())
            .put("address", if (isDirect) vlessAddress.trim() else "127.0.0.1")
            .put("port", if (isDirect) safePort else 443)
            .put("uuid", uuid.trim())
            .put("ws_path", safePath)
            .put("ws_host", wsHost.trim())
            .put("sni", sni.trim())
            .put("tls", if (isDirect) tls else false)
            .put("payload", payload)
            .put("proxy_host", proxyHost.trim())
            .put("network", normalizedNetwork())

        val root = JSONObject()
            .put("socks_listen", "127.0.0.1:10808")
            .put("profile", preset)
            .put("dns", dns)
            .put("vless", vless)

        if (activeMode == "ssh" && sshHost.isNotBlank()) {
            val safeSshPort = if (sshPort in 1..65535) sshPort else 443
            val safeSshPath = sshWsPath.trim().let {
                when {
                    it.isEmpty() -> "/"
                    it.startsWith("/") -> it
                    else -> "/$it"
                }
            }
            val ssh = JSONObject()
                .put("host", sshHost.trim())
                .put("port", safeSshPort)
                .put("user", sshUser.trim())
                .put("password", sshPassword)
                .put("mode", sshMode.trim().lowercase(Locale.ROOT).ifEmpty { "wss" })
                .put("sni", sshSni.trim())
                .put("ws_host", sshWsHost.trim())
                .put("ws_path", safeSshPath)
                .put("payload", sshPayload)
                .put("proxy_host", sshProxyHost.trim())
                .put("proxy_port", if (sshProxyPort in 1..65535) sshProxyPort else 0)
            root.put("ssh", ssh)
        }

        return root.toString()
    }
}

data class SavedProfile(
    val id: String,
    val name: String,
    val profile: TunnelProfile,
    val updatedAt: Long = System.currentTimeMillis()
)

object ProfileStore {
    private const val PREF = "litevpn_profile"
    private const val KEY_PROFILES = "saved_profiles_json"
    private const val KEY_ACTIVE_ID = "active_profile_id"

    fun load(context: Context): TunnelProfile {
        val sp = context.getSharedPreferences(PREF, Context.MODE_PRIVATE)
        val interval = sp.getInt("auto_ping_interval_sec", sp.getInt("auto_ping_interval_sec", 30)).coerceIn(5, 300)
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
            vlessUuid = if (sp.contains("vless_uuid")) sp.getString("vless_uuid", "") ?: "" else sp.getString("uuid", "") ?: "",
            vlessWsPath = if (sp.contains("vless_ws_path")) sp.getString("vless_ws_path", "/ws") ?: "/ws" else sp.getString("ws_path", "/ws") ?: "/ws",
            vlessWsHost = if (sp.contains("vless_ws_host")) sp.getString("vless_ws_host", "") ?: "" else sp.getString("ws_host", "") ?: "",
            tls = sp.getBoolean("tls", false),
            vlessAddress = sp.getString("vless_address", "") ?: "",
            vlessPort = sp.getInt("vless_port", 443).takeIf { it in 1..65535 } ?: 443,
            sni = sp.getString("sni", "") ?: "",
            payload = sp.getString("payload", "") ?: "",
            proxyHost = sp.getString("proxy_host", "") ?: "",
            autoPingEnabled = sp.getBoolean("auto_ping_enabled", true),
            autoPingIntervalSec = interval,
            autoPingHost = (sp.getString("auto_ping_host", "cp.cloudflare.com") ?: "cp.cloudflare.com").ifBlank { "cp.cloudflare.com" },
            reconnectDelaySec = sp.getInt("reconnect_delay", 3).coerceIn(1, 30),
            darkTheme = sp.getBoolean("dark_theme", true),
            activeMode = sp.getString("active_mode", "") ?: "",
            protocol = sp.getString("protocol", "vless") ?: "vless",
            sshHost = sp.getString("ssh_host", "") ?: "",
            sshPort = sp.getInt("ssh_port", 443).takeIf { it in 1..65535 } ?: 443,
            sshUser = sp.getString("ssh_user", "") ?: "",
            sshPassword = sp.getString("ssh_password", "") ?: "",
            sshMode = sp.getString("ssh_mode", "wss") ?: "wss",
            sshSni = sp.getString("ssh_sni", "") ?: "",
            sshWsHost = sp.getString("ssh_ws_host", "") ?: "",
            sshWsPath = sp.getString("ssh_ws_path", "/") ?: "/",
            sshPayload = sp.getString("ssh_payload", "") ?: "",
            sshProxyHost = sp.getString("ssh_proxy_host", "") ?: "",
            sshProxyPort = sp.getInt("ssh_proxy_port", 0).takeIf { it in 1..65535 } ?: 0
        )
    }

    fun save(context: Context, p: TunnelProfile) {
        val interval = p.autoPingIntervalSec.coerceIn(5, 300)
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
            .putString("vless_uuid", p.vlessUuid.trim())
            .putString("vless_ws_path", p.vlessWsPath.trim())
            .putString("vless_ws_host", p.vlessWsHost.trim())
            .putBoolean("tls", p.tls)
            .putString("vless_address", p.vlessAddress.trim())
            .putInt("vless_port", if (p.vlessPort in 1..65535) p.vlessPort else 443)
            .putString("sni", p.sni.trim())
            .putString("payload", p.payload)
            .putString("proxy_host", p.proxyHost.trim())
            .putBoolean("auto_ping_enabled", p.autoPingEnabled)
            .putInt("auto_ping_interval_sec", interval)
            .putString("auto_ping_host", p.autoPingHost.trim().ifBlank { "cp.cloudflare.com" })
            .putInt("reconnect_delay", p.reconnectDelaySec.coerceIn(1, 30))
            .putBoolean("dark_theme", p.darkTheme)
            .putString("active_mode", when (p.activeMode) { "xray" -> "xray"; "ssh" -> "ssh"; else -> "dnstt" })
            .putString("protocol", p.normalizedProtocol())
            .putString("ssh_host", p.sshHost.trim())
            .putInt("ssh_port", if (p.sshPort in 1..65535) p.sshPort else 443)
            .putString("ssh_user", p.sshUser.trim())
            .putString("ssh_password", p.sshPassword)
            .putString("ssh_mode", p.sshMode.trim().lowercase(Locale.ROOT).ifEmpty { "wss" })
            .putString("ssh_sni", p.sshSni.trim())
            .putString("ssh_ws_host", p.sshWsHost.trim())
            .putString("ssh_ws_path", p.sshWsPath.trim().ifEmpty { "/" })
            .putString("ssh_payload", p.sshPayload)
            .putString("ssh_proxy_host", p.sshProxyHost.trim())
            .putInt("ssh_proxy_port", if (p.sshProxyPort in 1..65535) p.sshProxyPort else 0)
            .apply()
    }

    fun suggestName(p: TunnelProfile): String {
        val isXray = p.activeMode == "xray" || (p.domain.isBlank() && p.vlessAddress.isNotBlank())
        return when {
            p.activeMode == "ssh" && p.sshHost.isNotBlank() -> {
                val port = if (p.sshPort in 1..65535) p.sshPort else 443
                "SSH ${p.sshMode.uppercase(Locale.ROOT)} • ${p.sshHost.trim()}:$port"
            }
            isXray && p.vlessAddress.isNotBlank() -> {
                val port = if (p.vlessPort in 1..65535) p.vlessPort else 443
                val proto = if (p.tls) "TLS" else "WS"
                "XRAY $proto • ${p.vlessAddress.trim()}:$port"
            }
            p.domain.isNotBlank() -> "DNSTT • ${p.domain.trim()}"
            p.vlessAddress.isNotBlank() -> {
                val port = if (p.vlessPort in 1..65535) p.vlessPort else 443
                "XRAY • ${p.vlessAddress.trim()}:$port"
            }
            else -> "Profil Baru"
        }
    }

    fun summary(p: TunnelProfile): String {
        val isXray = p.activeMode == "xray" || (p.domain.isBlank() && p.vlessAddress.isNotBlank())
        if (p.activeMode == "ssh") {
            val host = p.sshHost.trim().ifBlank { "(kosong)" }
            val port = if (p.sshPort in 1..65535) p.sshPort else 443
            return "SSH ${p.sshMode.uppercase(Locale.ROOT)} • $host:$port"
        }
        return if (isXray) {
            val host = p.vlessAddress.trim().ifBlank { "(kosong)" }
            val port = if (p.vlessPort in 1..65535) p.vlessPort else 443
            val proto = if (p.tls) "TLS" else "WS"
            "XRAY $proto • $host:$port"
        } else {
            val dom = p.domain.trim().ifBlank { "(kosong)" }
            "DNSTT ${p.normalizedQtype()} • $dom"
        }
    }

    fun getActiveProfileId(context: Context): String =
        context.getSharedPreferences(PREF, Context.MODE_PRIVATE).getString(KEY_ACTIVE_ID, "") ?: ""

    fun setActiveProfileId(context: Context, id: String) {
        context.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
            .putString(KEY_ACTIVE_ID, id)
            .apply()
    }

    fun listProfiles(context: Context): List<SavedProfile> {
        val sp = context.getSharedPreferences(PREF, Context.MODE_PRIVATE)
        if (!sp.contains(KEY_PROFILES)) {
            val cur = load(context)
            return if (cur.domain.isNotBlank() || cur.vlessAddress.isNotBlank() || cur.uuid.isNotBlank()) {
                val mode = when {
                    cur.activeMode == "xray" -> "xray"
                    cur.activeMode == "dnstt" -> "dnstt"
                    cur.domain.isBlank() && cur.vlessAddress.isNotBlank() -> "xray"
                    else -> "dnstt"
                }
                val migrated = cur.copy(activeMode = mode)
                val first = SavedProfile(
                    id = UUID.randomUUID().toString(),
                    name = suggestName(migrated),
                    profile = migrated
                )
                saveList(context, listOf(first))
                setActiveProfileId(context, first.id)
                listOf(first)
            } else {
                saveList(context, emptyList())
                emptyList()
            }
        }
        val raw = sp.getString(KEY_PROFILES, "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            val out = ArrayList<SavedProfile>(arr.length())
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val id = obj.optString("id", "").ifBlank { UUID.randomUUID().toString() }
                val pObj = obj.optJSONObject("profile") ?: continue
                val prof = profileFromJson(pObj)
                val name = obj.optString("name", "").ifBlank { suggestName(prof) }
                val updated = obj.optLong("updated_at", System.currentTimeMillis())
                out.add(SavedProfile(id = id, name = name, profile = prof, updatedAt = updated))
            }
            out
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun addProfile(context: Context, name: String, p: TunnelProfile): SavedProfile {
        val list = listProfiles(context).toMutableList()
        val mode = when {
            p.activeMode == "xray" -> "xray"
            p.activeMode == "ssh" -> "ssh"
            p.activeMode == "dnstt" -> "dnstt"
            p.domain.isBlank() && p.vlessAddress.isNotBlank() -> "xray"
            else -> "dnstt"
        }
        val cleanProfile = p.copy(activeMode = mode)
        val entry = SavedProfile(
            id = UUID.randomUUID().toString(),
            name = name.trim().ifEmpty { suggestName(cleanProfile) },
            profile = cleanProfile,
            updatedAt = System.currentTimeMillis()
        )
        list.add(0, entry)
        saveList(context, list)
        setActiveProfileId(context, entry.id)
        save(context, cleanProfile)
        return entry
    }

    fun updateProfile(context: Context, id: String, newName: String, p: TunnelProfile): SavedProfile? {
        val list = listProfiles(context).toMutableList()
        val idx = list.indexOfFirst { it.id == id }
        if (idx < 0) return null
        val cleanProfile = p.copy(activeMode = when (p.activeMode) { "xray" -> "xray"; "ssh" -> "ssh"; else -> "dnstt" })
        val updated = list[idx].copy(
            name = newName.trim().ifEmpty { suggestName(cleanProfile) },
            profile = cleanProfile,
            updatedAt = System.currentTimeMillis()
        )
        list[idx] = updated
        saveList(context, list)
        return updated
    }

    fun renameProfile(context: Context, id: String, newName: String): Boolean {
        val clean = newName.trim()
        if (clean.isEmpty()) return false
        val list = listProfiles(context).toMutableList()
        val idx = list.indexOfFirst { it.id == id }
        if (idx < 0) return false
        list[idx] = list[idx].copy(name = clean, updatedAt = System.currentTimeMillis())
        saveList(context, list)
        return true
    }

    fun deleteProfile(context: Context, id: String): Boolean {
        val list = listProfiles(context).toMutableList()
        val removed = list.removeAll { it.id == id }
        if (!removed) return false
        saveList(context, list)
        if (getActiveProfileId(context) == id) {
            setActiveProfileId(context, "")
            val cur = load(context)
            save(context, TunnelProfile(activeMode = cur.activeMode, darkTheme = cur.darkTheme))
        }
        return true
    }

    private fun saveList(context: Context, list: List<SavedProfile>) {
        val arr = JSONArray()
        for (item in list) {
            arr.put(
                JSONObject()
                    .put("id", item.id)
                    .put("name", item.name)
                    .put("updated_at", item.updatedAt)
                    .put("profile", profileToJson(item.profile))
            )
        }
        context.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
            .putString(KEY_PROFILES, arr.toString())
            .apply()
    }

    private fun profileToJson(p: TunnelProfile): JSONObject = JSONObject()
        .put("domain", p.domain.trim())
        .put("pubkey_hex", p.pubkeyHex.trim())
        .put("resolver_mode", p.resolverMode)
        .put("manual_resolver", p.manualResolver.trim())
        .put("qtype", p.normalizedQtype())
        .put("preset", p.preset)
        .put("uuid", p.uuid.trim())
        .put("ws_path", p.wsPath.trim())
        .put("ws_host", p.wsHost.trim())
        .put("vless_uuid", p.vlessUuid.trim())
        .put("vless_ws_path", p.vlessWsPath.trim())
        .put("vless_ws_host", p.vlessWsHost.trim())
        .put("tls", p.tls)
        .put("vless_address", p.vlessAddress.trim())
        .put("vless_port", if (p.vlessPort in 1..65535) p.vlessPort else 443)
        .put("sni", p.sni.trim())
        .put("payload", p.payload)
        .put("proxy_host", p.proxyHost.trim())
        .put("auto_ping_enabled", p.autoPingEnabled)
        .put("auto_ping_interval_sec", p.autoPingIntervalSec.coerceIn(5, 300))
        .put("auto_ping_host", p.autoPingHost.trim().ifBlank { "cp.cloudflare.com" })
        .put("reconnect_delay", p.reconnectDelaySec.coerceIn(1, 30))
        .put("dark_theme", p.darkTheme)
        .put("active_mode", when (p.activeMode) { "xray" -> "xray"; "ssh" -> "ssh"; else -> "dnstt" })
        .put("protocol", p.normalizedProtocol())
        .put("ssh_host", p.sshHost.trim())
        .put("ssh_port", if (p.sshPort in 1..65535) p.sshPort else 443)
        .put("ssh_user", p.sshUser.trim())
        .put("ssh_password", p.sshPassword)
        .put("ssh_mode", p.sshMode.trim().lowercase(Locale.ROOT).ifEmpty { "wss" })
        .put("ssh_sni", p.sshSni.trim())
        .put("ssh_ws_host", p.sshWsHost.trim())
        .put("ssh_ws_path", p.sshWsPath.trim().ifEmpty { "/" })
        .put("ssh_payload", p.sshPayload)
        .put("ssh_proxy_host", p.sshProxyHost.trim())
        .put("ssh_proxy_port", if (p.sshProxyPort in 1..65535) p.sshProxyPort else 0)

    private fun profileFromJson(o: JSONObject): TunnelProfile = TunnelProfile(
        domain = o.optString("domain", ""),
        pubkeyHex = o.optString("pubkey_hex", ""),
        resolverMode = o.optString("resolver_mode", "auto"),
        manualResolver = o.optString("manual_resolver", ""),
        qtype = o.optString("qtype", "TXT"),
        preset = o.optString("preset", "balanced"),
        uuid = o.optString("uuid", ""),
        wsPath = o.optString("ws_path", "/ws"),
        wsHost = o.optString("ws_host", ""),
        vlessUuid = if (o.has("vless_uuid")) o.optString("vless_uuid", "") else o.optString("uuid", ""),
        vlessWsPath = if (o.has("vless_ws_path")) o.optString("vless_ws_path", "/ws") else o.optString("ws_path", "/ws"),
        vlessWsHost = if (o.has("vless_ws_host")) o.optString("vless_ws_host", "") else o.optString("ws_host", ""),
        tls = o.optBoolean("tls", false),
        vlessAddress = o.optString("vless_address", ""),
        vlessPort = o.optInt("vless_port", 443).takeIf { it in 1..65535 } ?: 443,
        sni = o.optString("sni", ""),
        payload = o.optString("payload", ""),
        proxyHost = o.optString("proxy_host", ""),
        autoPingEnabled = o.optBoolean("auto_ping_enabled", true),
        autoPingIntervalSec = o.optInt("auto_ping_interval_sec", 30).coerceIn(5, 300),
        autoPingHost = o.optString("auto_ping_host", "cp.cloudflare.com").ifBlank { "cp.cloudflare.com" },
        reconnectDelaySec = o.optInt("reconnect_delay", 3).coerceIn(1, 30),
        darkTheme = o.optBoolean("dark_theme", true),
        activeMode = o.optString("active_mode", "dnstt"),
        protocol = o.optString("protocol", "vless"),
        sshHost = o.optString("ssh_host", ""),
        sshPort = o.optInt("ssh_port", 443).takeIf { it in 1..65535 } ?: 443,
        sshUser = o.optString("ssh_user", ""),
        sshPassword = o.optString("ssh_password", ""),
        sshMode = o.optString("ssh_mode", "wss"),
        sshSni = o.optString("ssh_sni", ""),
        sshWsHost = o.optString("ssh_ws_host", ""),
        sshWsPath = o.optString("ssh_ws_path", "/"),
        sshPayload = o.optString("ssh_payload", ""),
        sshProxyHost = o.optString("ssh_proxy_host", ""),
        sshProxyPort = o.optInt("ssh_proxy_port", 0).takeIf { it in 1..65535 } ?: 0
    )
}
