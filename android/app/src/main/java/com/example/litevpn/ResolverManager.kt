package com.example.litevpn

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress

data class ResolverResult(
    val address: String,
    val privateDnsActive: Boolean
)

object ResolverManager {
    private val fallbacks = listOf("9.9.9.9", "1.1.1.1", "8.8.8.8")

    fun resolve(context: Context, mode: String, manualIp: String, domain: String): ResolverResult {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val net = cm.activeNetwork
        val lp = cm.getLinkProperties(net)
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

        val chosenIp = when (mode) {
            "manual" -> cleanHost(manualIp).ifEmpty { "9.9.9.9" }
            "auto_fallback" -> pickWorking(linkDns + fallbacks, domain)
            else -> linkDns.firstOrNull() ?: "9.9.9.9"
        }

        return ResolverResult("$chosenIp:53", privateDns)
    }

    private fun cleanHost(raw: String): String {
        val t = raw.trim()
        return if (t.contains(":")) t.substringBefore(":") else t
    }

    private fun pickWorking(candidates: List<String>, domain: String): String {
        val query = buildDnsProbe(domain.ifBlank { "example.com" })
        for (ip in candidates.distinct()) {
            if (probeUdp53(ip, query)) return ip
        }
        return candidates.firstOrNull() ?: "9.9.9.9"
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
