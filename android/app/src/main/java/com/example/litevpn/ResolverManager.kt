package com.example.litevpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress

data class ResolverResult(
    val address: String,
    val privateDnsActive: Boolean,
    val source: String
)

object ResolverManager {
    private val fallbacks = emptyList<String>()

    fun resolve(
        context: Context,
        mode: String,
        manualIp: String,
        domain: String,
        targetNetwork: Network? = null
    ): ResolverResult {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val physicalNet = targetNetwork ?: findPhysicalNetwork(cm) ?: cm.activeNetwork
        val lp = physicalNet?.let { cm.getLinkProperties(it) }
        val privateDns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            lp?.isPrivateDnsActive == true
        } else {
            false
        }

        val linkDns = lp?.dnsServers
            ?.filterIsInstance<Inet4Address>()
            ?.filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
            ?.mapNotNull { it.hostAddress }
            ?.distinct()
            .orEmpty()

        val (resolvedAddr, source) = when (mode) {
            "manual" -> normalizeManualAddr(manualIp) to "manual"
            "auto_fallback" -> {
                val picked = pickWorking(linkDns + fallbacks, domain)
                "$picked:53" to (if (linkDns.contains(picked)) "auto_fallback(link)" else "auto_fallback(pub)")
            }
            else -> {
                val first = linkDns.firstOrNull()
                if (first != null) "$first:53" to "auto(link)" else ":53" to "auto(none)"
            }
        }

        return ResolverResult(resolvedAddr, privateDns, source)
    }

    @Suppress("DEPRECATION")
    private fun findPhysicalNetwork(cm: ConnectivityManager): Network? {
        var candidate: Network? = null
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return net
            if (candidate == null) candidate = net
        }
        return candidate
    }

    fun cleanHost(raw: String): String {
        val t = raw.trim()
        if (t.startsWith("[") && t.contains("]")) {
            return t.substringAfter("[").substringBefore("]")
        }
        val colonCount = t.count { it == ':' }
        return if (colonCount == 1) t.substringBefore(":") else t
    }

    private fun normalizeManualAddr(raw: String): String {
        var t = raw.trim()
        if (t.isEmpty()) return ":53"
        if (t.startsWith("[") && t.contains("]")) {
            val inner = t.substringAfter("[").substringBefore("]")
            if (inner.any { it == ',' || it == ';' || it.isWhitespace() }) {
                t = inner.trim()
            }
        }
        val parts = t.split(',', ';', ' ', '\t', '\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { normalizeSingleAddr(it) }
            .distinct()
        return if (parts.isEmpty()) ":53" else parts.joinToString(",")
    }

    private fun normalizeSingleAddr(raw: String): String {
        val t = raw.trim()
        if (t.startsWith("[") && t.contains("]")) {
            val host = t.substringAfter("[").substringBefore("]")
            val rest = t.substringAfter("]")
            if (rest.startsWith(":")) {
                val port = rest.drop(1).toIntOrNull()
                if (port != null && port in 1..65535) return "[$host]:$port"
            }
            return "[$host]:53"
        }
        val colonCount = t.count { it == ':' }
        if (colonCount == 1) {
            val host = t.substringBefore(":").trim()
            val port = t.substringAfter(":").trim().toIntOrNull()
            if (port != null && port in 1..65535) return "$host:$port"
            return "$host:53"
        }
        return if (colonCount > 1) "[$t]:53" else "$t:53"
    }

    private fun pickWorking(candidates: List<String>, domain: String): String {
        val query = buildDnsProbe(domain.ifBlank { "example.com" })
        for (ip in candidates.distinct()) {
            if (probeUdp53(ip, query)) return ip
        }
        return candidates.firstOrNull() ?: ""
    }

    private fun probeUdp53(ip: String, query: ByteArray): Boolean {
        return try {
            DatagramSocket().use { sock ->
                sock.soTimeout = 2000
                val addr = InetAddress.getByName(ip)
                sock.send(DatagramPacket(query, query.size, addr, 53))
                val buf = ByteArray(512)
                sock.receive(DatagramPacket(buf, buf.size))
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun buildDnsProbe(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        domain.trim('.').split('.').filter { it.isNotEmpty() }.forEach { label ->
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
        out.write(byteArrayOf(0x00, 0x02, 0x00, 0x01))
        return out.toByteArray()
    }
}
