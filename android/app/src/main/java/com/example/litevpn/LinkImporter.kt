package com.example.litevpn

import android.net.Uri
import android.util.Base64
import org.json.JSONObject
import java.util.Locale

data class ImportResult(
    val profile: TunnelProfile,
    val appliedFields: List<String>,
    val detectedFormat: String,
    val error: String? = null
)

object LinkImporter {
    private val hex64 = Regex("^[0-9a-fA-F]{64}$")
    private val uuidRe = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private val hex32 = Regex("^[0-9a-fA-F]{32}$")
    private val ipv4Re = Regex("^(\\d{1,3}\\.){3}\\d{1,3}(:\\d{1,5})?$")
    private val hostPortRe = Regex("^(\\[[0-9a-fA-F:]+\\]|[A-Za-z0-9.-]+):(\\d{1,5})$")

    private fun normalizeResolverWithPort(raw: String): String? {
        val t = raw.trim()
        if (t.isEmpty() || t.contains(" ")) return null
        val m = hostPortRe.matchEntire(t)
        if (m != null) {
            val host = m.groupValues[1]
            val port = m.groupValues[2].toIntOrNull()
            if (port != null && port in 1..65535) return "$host:$port"
            return null
        }
        val clean = ResolverManager.cleanHost(t)
        return if (ipv4Re.matches(clean) || (clean.contains(".") && !clean.contains(" ")) || clean.count { it == ':' } > 1) clean else null
    }
    private val uriRe = Regex("(?i)(?:maxdns|vless|vmess|trojan|dnstt|slowdns)://[^\\s\"'<>]+")
    val knownQtypes = setOf("A", "NS", "CNAME", "SOA", "NULL", "PTR", "MX", "TXT", "AAAA", "SRV", "SVCB", "HTTPS", "ANY", "CAA")

    fun isValidQtype(raw: String): Boolean {
        val s = raw.trim().uppercase(Locale.ROOT)
        if (s.isEmpty()) return false
        if (s in knownQtypes) return true
        val num = s.removePrefix("TYPE").toIntOrNull() ?: return false
        return num in 1..65535
    }

    fun isValidPubkey(raw: String): Boolean = hex64.matches(raw.trim())

    private class BuilderState(var p: TunnelProfile) {
        val applied = linkedSetOf<String>()
        val formats = linkedSetOf<String>()
    }

    fun importText(rawInput: String, base: TunnelProfile): ImportResult {
        val text = rawInput.trim()
        if (text.isEmpty()) {
            return ImportResult(base, emptyList(), "kosong", "Teks/link kosong")
        }

        val state = BuilderState(base)
        when {
            text.startsWith("{") && text.endsWith("}") -> {
                if (parseJson(text, state)) state.formats.add("JSON")
            }
            else -> {
                val matches = uriRe.findAll(text).map { it.value }.toList()
                if (matches.isNotEmpty()) {
                    for (u in matches) parseUri(u, state)
                }
                parseKeyValueLines(text, state)
                if (state.applied.isEmpty() && matches.isEmpty()) {
                    val decoded = tryDecodeBase64(text)
                    if (decoded != null) {
                        if (decoded.trim().startsWith("{")) {
                            if (parseJson(decoded.trim(), state)) state.formats.add("Base64-JSON")
                        } else {
                            val sub = importText(decoded, state.p)
                            state.p = sub.profile
                            state.applied.addAll(sub.appliedFields)
                            if (sub.detectedFormat.isNotEmpty()) state.formats.add("Base64-${sub.detectedFormat}")
                        }
                    }
                }
            }
        }

        return if (state.applied.isEmpty()) {
            ImportResult(
                base,
                emptyList(),
                state.formats.joinToString("+"),
                "Format tidak dikenali atau tidak ada field valid yang cocok"
            )
        } else {
            ImportResult(
                state.p,
                state.applied.toList(),
                state.formats.joinToString("+").ifEmpty { "teks" }
            )
        }
    }

    private fun parseUri(rawUri: String, state: BuilderState) {
        val lower = rawUri.lowercase(Locale.ROOT)
        when {
            lower.startsWith("vless://") -> parseVlessUri(rawUri, state)
            lower.startsWith("vmess://") -> parseVmessUri(rawUri, state)
            lower.startsWith("trojan://") -> parseTrojanUri(rawUri, state)
            lower.startsWith("maxdns://") || lower.startsWith("dnstt://") || lower.startsWith("slowdns://") -> {
                val scheme = rawUri.substringBefore("://").lowercase(Locale.ROOT)
                state.formats.add(scheme)
                val withoutScheme = rawUri.substringAfter("://").substringBefore("#")
                val body = withoutScheme.substringBefore("?")
                val query = withoutScheme.substringAfter("?", "")

                if (body.isNotBlank()) {
                    val decoded = tryDecodeBase64(body)
                    when {
                        decoded != null && decoded.trim().startsWith("{") -> parseJson(decoded.trim(), state)
                        decoded != null && uriRe.containsMatchIn(decoded) -> {
                            uriRe.findAll(decoded).forEach { parseUri(it.value, state) }
                        }
                        decoded != null && (decoded.contains("=") || decoded.contains(":")) -> {
                            if (decoded.contains("&") || !decoded.contains("\n")) parseQuery(decoded, state)
                            parseKeyValueLines(decoded, state)
                        }
                        body.contains("@") || body.contains("%40", ignoreCase = true) -> {
                            val bodyAt = body.replace("%40", "@", ignoreCase = true)
                            val left = safeDecode(bodyAt.substringBefore("@")).trim()
                            val right = safeDecode(bodyAt.substringAfter("@")).trim().substringBefore("/").substringBefore(":")
    if (hex64.matches(left)) {
        applyField("pubkey", left, state)
        if (right.contains(".")) applyField("domain", right, state)
    } else if (hex64.matches(right)) {
        applyField("pubkey", right, state)
        if (left.contains(".")) applyField("domain", left.substringBefore("/").substringBefore(":"), state)
    } else {
        val host = right.ifBlank { left.substringBefore("/") }
        if (host.contains(".")) applyField("domain", host, state)
    }
}
body.contains(".") -> {
    val host = safeDecode(body).trim().substringBefore("/").substringBefore(":")
    applyField("domain", host, state)
}
                    }
                }
                if (query.isNotBlank()) parseQuery(query, state)
            }
        }
    }

    private fun parseVlessUri(rawUri: String, state: BuilderState) {
        try {
            val uri = Uri.parse(rawUri)
            state.formats.add("vless")
            state.p = state.p.copy(protocol = "vless")
            val userInfo = uri.userInfo?.let { safeDecode(it) }.orEmpty()
            if (userInfo.isNotBlank()) {
                val norm = normalizeUuid(userInfo)
                if (norm != null) {
                    state.p = state.p.copy(vlessUuid = norm)
                    state.applied.add("uuid")
                }
            }

            val hostAddr = uri.host?.trim()?.trim('[', ']').orEmpty()
            if (hostAddr.isNotBlank()) applyField("vless_address", hostAddr, state)

            val portVal = if (uri.port in 1..65535) uri.port else 443
            applyField("vless_port", portVal.toString(), state)

            val path = uri.getQueryParameter("path")?.trim().orEmpty()
            val normPath = if (path.isBlank()) "/" else if (path.startsWith("/")) path else "/$path"
            state.p = state.p.copy(vlessWsPath = normPath)
            state.applied.add("ws_path")

            val wsHost = uri.getQueryParameter("host")?.trim().orEmpty()
            val targetHost = if (wsHost.isNotBlank()) wsHost else hostAddr
            if (targetHost.isNotBlank() && !targetHost.contains(" ")) {
                state.p = state.p.copy(vlessWsHost = targetHost)
                state.applied.add("ws_host")
            }

            val sni = (uri.getQueryParameter("sni") ?: uri.getQueryParameter("servername"))?.trim().orEmpty()
            if (sni.isNotBlank()) {
                applyField("sni", sni, state)
            } else {
                state.p = state.p.copy(sni = "")
            }

            val sec = uri.getQueryParameter("security")?.trim()?.ifEmpty { null } ?: "none"
            applyField("security", sec, state)

            val handled = setOf("path", "host", "sni", "servername", "security")
            uri.queryParameterNames.forEach { k ->
                if (k.lowercase(Locale.ROOT) in handled) return@forEach
                val v = uri.getQueryParameter(k) ?: return@forEach
                applyField(k, v, state)
            }
        } catch (_: Throwable) {
        }
    }

    private fun parseVmessUri(rawUri: String, state: BuilderState) {
        val body = rawUri.substringAfter("://").substringBefore("#").trim()
        val decoded = tryDecodeBase64(body)?.trim() ?: return
        state.formats.add("vmess")
        state.p = state.p.copy(protocol = "vmess")
        state.applied.add("protocol")
        if (decoded.startsWith("{")) {
            parseJson(decoded, state)
        }
    }

    private fun parseTrojanUri(rawUri: String, state: BuilderState) {
        try {
            val uri = Uri.parse(rawUri)
            state.formats.add("trojan")
            state.p = state.p.copy(protocol = "trojan")
            state.applied.add("protocol")
            val userInfo = uri.userInfo?.let { safeDecode(it) }.orEmpty()
            if (userInfo.isNotBlank()) applyField("uuid", userInfo, state)

            val hostAddr = uri.host?.trim()?.trim('[', ']').orEmpty()
            if (hostAddr.isNotBlank()) applyField("vless_address", hostAddr, state)

            val portVal = if (uri.port in 1..65535) uri.port else 443
            applyField("vless_port", portVal.toString(), state)

            val path = uri.getQueryParameter("path")?.trim().orEmpty()
            if (path.isNotBlank()) {
                applyField("path", path, state)
            } else {
                state.p = state.p.copy(wsPath = "/")
                state.applied.add("ws_path")
            }

            val wsHost = uri.getQueryParameter("host")?.trim().orEmpty()
            if (wsHost.isNotBlank()) {
                applyField("ws_host", wsHost, state)
            } else if (hostAddr.isNotBlank()) {
                applyField("ws_host", hostAddr, state)
            }

            val sni = (uri.getQueryParameter("sni") ?: uri.getQueryParameter("peer") ?: uri.getQueryParameter("servername"))?.trim().orEmpty()
            if (sni.isNotBlank()) {
                applyField("sni", sni, state)
            } else if (hostAddr.isNotBlank()) {
                applyField("sni", hostAddr, state)
            }

            val sec = uri.getQueryParameter("security")?.trim()?.ifEmpty { null } ?: "tls"
            applyField("security", sec, state)

            val handled = setOf("path", "host", "sni", "peer", "servername", "security")
            uri.queryParameterNames.forEach { k ->
                if (k.lowercase(Locale.ROOT) in handled) return@forEach
                val v = uri.getQueryParameter(k) ?: return@forEach
                applyField(k, v, state)
            }
        } catch (_: Throwable) {}
    }

    private fun parseQuery(query: String, state: BuilderState) {
        query.split('&').forEach { pair ->
            if (!pair.contains('=')) return@forEach
            val k = safeDecode(pair.substringBefore('='))
            val v = safeDecode(pair.substringAfter('='))
            applyField(k, v, state)
        }
    }

    private fun parseJson(raw: String, state: BuilderState): Boolean {
        return try {
            walkJson(JSONObject(raw), state)
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun walkJson(obj: JSONObject, state: BuilderState) {
        val it = obj.keys()
        while (it.hasNext()) {
            val key = it.next()
            val v = obj.opt(key) ?: continue
            when (v) {
                is JSONObject -> walkJson(v, state)
                is String -> {
                    if (uriRe.containsMatchIn(v)) {
                        uriRe.findAll(v).forEach { parseUri(it.value, state) }
                    } else {
                        applyField(key, v, state)
                    }
                }
                is Boolean -> applyField(key, v.toString(), state)
                is Number -> applyField(key, v.toString(), state)
            }
        }
    }

    private fun parseKeyValueLines(text: String, state: BuilderState) {
        val nsMap = linkedMapOf<String, String>()
        val pubMap = linkedMapOf<String, String>()
        val pairs = mutableListOf<Pair<String, String>>()

        text.lines().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty()) return@forEach
            if (line.contains("://")) return@forEach
            val idxColon = line.indexOf(':')
            val idxEq = line.indexOf('=')
            val sep = when {
                idxColon > 0 && (idxEq < 0 || idxColon < idxEq) -> ':'
                idxEq > 0 -> '='
                else -> return@forEach
            }
            val k = line.substringBefore(sep).trim()
            val v = line.substringAfter(sep).trim().trim('"', '\'')
            if (k.length > 28 || v.isBlank()) return@forEach

            val norm = k.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9]"), "")
            when {
                norm.startsWith("ns") && norm.length in 3..8 && norm != "nsdomain" && norm != "nsip" && norm != "nsdomaintunnel" && !v.contains(" ") && v.contains(".") -> {
                    nsMap[norm.removePrefix("ns")] = v
                }
                norm.startsWith("pub") && norm.length in 4..9 && norm != "pubkey" && norm != "pubkeyhex" && norm != "publickey" && norm != "publickey1ft" && hex64.matches(v) -> {
                    pubMap[norm.removePrefix("pub")] = v.lowercase(Locale.ROOT)
                }
                norm == "porttls" -> {
                    val firstPort = v.split(',', ' ').firstOrNull { it.isNotBlank() }?.toIntOrNull()
                    if (firstPort != null && firstPort in 1..65535 && "vless_port" !in state.applied) {
                        state.p = state.p.copy(vlessPort = firstPort, tls = true)
                        state.applied.add("vless_port")
                    }
                }
                else -> pairs.add(k to v)
            }
        }

        pairs.forEach { (k, v) ->
            val norm = k.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9]"), "")
            if (nsMap.isNotEmpty() && norm == "domain") {
                if ("vless_address" !in state.applied && !v.contains(" ") && v.contains(".")) {
                    state.p = state.p.copy(vlessAddress = v, wsHost = v, sni = v)
                    state.applied.add("vless_address")
                }
            } else {
                applyField(k, v, state)
            }
        }

        if (nsMap.isNotEmpty()) {
            val tag = if ("kz" in nsMap) "kz" else nsMap.keys.first()
            nsMap[tag]?.let { ns ->
                state.p = state.p.copy(domain = ns)
                state.applied.add("domain")
            }
            val pub = pubMap[tag] ?: pubMap.values.firstOrNull()
            if (pub != null) {
                state.p = state.p.copy(pubkeyHex = pub)
                state.applied.add("pubkey")
            }
            if ("protocol" !in state.applied) {
                val lowerText = text.lowercase(Locale.ROOT)
                val wsPathLower = state.p.wsPath.lowercase(Locale.ROOT)
                when {
                    lowerText.contains("vmess") || wsPathLower.contains("vmess") -> {
                        state.p = state.p.copy(protocol = "vmess")
                        state.applied.add("protocol")
                    }
                    lowerText.contains("trojan") || wsPathLower.contains("trojan") -> {
                        state.p = state.p.copy(protocol = "trojan")
                        state.applied.add("protocol")
                    }
                }
            }
            state.formats.add("NS:${nsMap.keys.joinToString("/").uppercase(Locale.ROOT)}(sel=${tag.uppercase(Locale.ROOT)})")
        }
    }

    private fun applyField(rawKey: String, rawVal: String, state: BuilderState) {
        val key = rawKey.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9]"), "")
        val valTrim = rawVal.trim()
        if (valTrim.isEmpty()) return

        when (key) {
            "domain", "ns", "nsdomain", "nameserver", "dnsdomain", "serverdomain", "dnsttdomain", "slowdns", "nsdomaintunnel" -> {
                if (!valTrim.contains(" ") && !valTrim.contains("@") && valTrim.contains(".")) {
                    state.p = state.p.copy(domain = valTrim)
                    state.applied.add("domain")
                }
            }
            "pubkeyhex", "pubkey", "pub", "publickey", "pk", "serverkey", "serverpubkey", "dnsttkey", "dnsttpubkey", "slowdnskey", "key", "dnskey", "publickey1ft" -> {
                if (hex64.matches(valTrim)) {
                    state.p = state.p.copy(pubkeyHex = valTrim.lowercase(Locale.ROOT))
                    state.applied.add("pubkey")
                }
            }
            "resolver", "dnsserver", "dnsip", "nameserverip", "udp", "udpdns", "resolverip", "ipresolver", "resolveraddr", "dnsaddr", "dns", "nsip", "dnsresolver" -> {
                val normalized = normalizeResolverWithPort(valTrim)
                if (normalized != null) {
                    state.p = state.p.copy(manualResolver = normalized, resolverMode = "manual")
                    state.applied.add("resolver")
                }
            }
            "qtype", "querytype", "recordtype", "dnstype" -> {
                val rawUpper = valTrim.uppercase(Locale.ROOT)
                val normUpper = when (rawUpper) {
                    "16", "TYPE16" -> "TXT"
                    "44", "TYPE44" -> "SSHFP"
                    "52", "TYPE52" -> "TLSA"
                    "61", "TYPE61" -> "OPENPGPKEY"
                    "64", "TYPE64" -> "SVCB"
                    "65", "TYPE65" -> "HTTPS"
                    else -> rawUpper
                }
                val upper = if (isValidQtype(normUpper)) normUpper else rawUpper
                if (isValidQtype(upper)) {
                    state.p = state.p.copy(qtype = upper)
                    state.applied.add("qtype")
                }
            }
            "preset", "profile" -> {
                val lower = valTrim.lowercase(Locale.ROOT)
                if (lower in setOf("eco", "balanced", "turbo")) {
                    state.p = state.p.copy(preset = lower)
                    state.applied.add("preset")
                }
            }
            "uuid", "id", "userid", "vlessuuid" -> {
                val normalized = normalizeUuid(valTrim)
                if (normalized != null) {
                    state.p = state.p.copy(uuid = normalized)
                    state.applied.add("uuid")
                }
            }
            "path", "wspath" -> {
                val p = if (valTrim.startsWith("/")) valTrim else "/$valTrim"
                state.p = state.p.copy(wsPath = p)
                state.applied.add("ws_path")
            }
            "add", "vlessaddress", "address", "addr", "server", "serveraddress", "serverhost", "vlesshost" -> {
                if (!valTrim.contains(" ")) {
                    state.p = state.p.copy(vlessAddress = valTrim.trim('[', ']'))
                    state.applied.add("vless_address")
                }
            }
            "vlessport", "serverport", "wsport" -> {
                val port = valTrim.toIntOrNull()
                if (port != null && port in 1..65535) {
                    state.p = state.p.copy(vlessPort = port)
                    state.applied.add("vless_port")
                }
            }
            "port" -> {
                val port = valTrim.toIntOrNull()
                if (port != null && port in 1..65535 && port != 53) {
                    state.p = state.p.copy(vlessPort = port)
                    state.applied.add("vless_port")
                }
            }
            "wshost", "host" -> {
                if (!valTrim.contains(" ")) {
                    state.p = state.p.copy(wsHost = valTrim)
                    state.applied.add("ws_host")
                }
            }
            "sni", "servername" -> {
                if (!valTrim.contains(" ")) {
                    state.p = state.p.copy(sni = valTrim)
                    state.applied.add("sni")
                }
            }
            "payload" -> {
                state.p = state.p.copy(payload = rawVal)
                state.applied.add("payload")
            }
            "tls", "ssl", "wss" -> {
                when (valTrim.lowercase(Locale.ROOT)) {
                    "true", "1", "yes", "on", "tls", "wss" -> {
                        state.p = state.p.copy(tls = true)
                        state.applied.add("tls")
                    }
                    "false", "0", "no", "off", "none" -> {
                        state.p = state.p.copy(tls = false)
                        state.applied.add("tls")
                    }
                }
            }
            "security" -> {
                when (valTrim.lowercase(Locale.ROOT)) {
                    "tls", "ssl", "wss" -> {
                        state.p = state.p.copy(tls = true)
                        state.applied.add("tls")
                    }
                    "none", "plain", "false", "0" -> {
                        state.p = state.p.copy(tls = false)
                        state.applied.add("tls")
                    }
                }
            }
        }
    }

    private fun normalizeUuid(raw: String): String? {
        if (uuidRe.matches(raw)) return raw.lowercase(Locale.ROOT)
        if (hex32.matches(raw)) {
            val h = raw.lowercase(Locale.ROOT)
            return "${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20, 32)}"
        }
        return null
    }

    private fun tryDecodeBase64(input: String): String? {
        val clean = input.trim().replace("\n", "").replace("\r", "")
        if (clean.length < 8) return null
        val flagsList = listOf(
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
            Base64.NO_PADDING or Base64.NO_WRAP,
            Base64.URL_SAFE or Base64.NO_WRAP,
            Base64.DEFAULT
        )
        for (flags in flagsList) {
            try {
                val bytes = Base64.decode(clean, flags)
                if (bytes.isEmpty()) continue
                val text = String(bytes, Charsets.UTF_8)
                val printable = text.count { it == '\n' || it == '\r' || it == '\t' || it.code in 32..126 }
                if (printable * 100 / text.length >= 85) return text
            } catch (_: Throwable) {
            }
        }
        return null
    }

    private fun safeDecode(s: String): String {
        return try {
            Uri.decode(s)
        } catch (_: Throwable) {
            s
        }
    }
}
