package com.example.litevpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import hev.htproxy.TProxyService
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class LiteVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.example.litevpn.START"
        const val ACTION_STOP = "com.example.litevpn.STOP"
        const val ACTION_STATUS = "com.example.litevpn.STATUS"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_PUBKEY = "pubkey_hex"
        const val EXTRA_RESOLVER_MODE = "resolver_mode"
        const val EXTRA_MANUAL_RESOLVER = "manual_resolver"
        const val EXTRA_PRESET = "preset"
        const val EXTRA_UUID = "uuid"
        const val EXTRA_WS_PATH = "ws_path"
        const val EXTRA_WS_HOST = "ws_host"
        const val EXTRA_TLS = "tls"
        const val EXTRA_STATUS_TEXT = "status_text"
        const val EXTRA_RUNNING = "running"

        private const val CH_ID = "litevpn_ch"
        private const val NOTIF_ID = 101
    }

    private val worker = Executors.newSingleThreadExecutor()
    private val running = AtomicBoolean(false)
    @Volatile private var coreProc: Process? = null
    @Volatile private var tunPfd: ParcelFileDescriptor? = null
    @Volatile private var tproxyStarted = false
    @Volatile private var activeProfile: TunnelProfile? = null
    @Volatile private var lastNetworkHandle: Long = -1L
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CH_ID, "LiteVPN", NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn("Terputus")
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val profile = TunnelProfile(
                    domain = intent.getStringExtra(EXTRA_DOMAIN) ?: "",
                    pubkeyHex = intent.getStringExtra(EXTRA_PUBKEY) ?: "",
                    resolverMode = intent.getStringExtra(EXTRA_RESOLVER_MODE) ?: "auto",
                    manualResolver = intent.getStringExtra(EXTRA_MANUAL_RESOLVER) ?: "9.9.9.9",
                    preset = intent.getStringExtra(EXTRA_PRESET) ?: "balanced",
                    uuid = intent.getStringExtra(EXTRA_UUID) ?: "",
                    wsPath = intent.getStringExtra(EXTRA_WS_PATH) ?: "/ws",
                    wsHost = intent.getStringExtra(EXTRA_WS_HOST) ?: "",
                    tls = intent.getBooleanExtra(EXTRA_TLS, false)
                )
                activeProfile = profile
                startForeground(NOTIF_ID, buildNotification("Menghubungkan..."))
                publishStatus("Menghubungkan...", true)
                worker.execute {
                    try {
                        startVpn(profile)
                    } catch (t: Throwable) {
                        stopVpn("Crash: ${t.javaClass.simpleName}: ${t.message}")
                    }
                }
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startVpn(profile: TunnelProfile) {
        stopNativeOnly()
        running.set(true)

        val res = ResolverManager.resolve(this, profile.resolverMode, profile.manualResolver, profile.domain)
        val dnsWarn = if (res.privateDnsActive) " (Peringatan: Private DNS aktif)" else ""
        if (!startCore(profile, res.address)) {
            stopVpn("Core gagal start$dnsWarn")
            return
        }

        if (!running.get()) return

        val pfd = Builder()
            .setSession("LiteVPN")
            .setMtu(1380)
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .addDisallowedApplication(packageName)
            .establish()

        if (pfd == null) {
            stopVpn("Gagal membuat interface TUN")
            return
        }
        tunPfd = pfd

        val yaml = File(cacheDir, "hev.yml")
        yaml.writeText(
            """
            tunnel:
              name: tun0
              mtu: 1380
              ipv4: 10.0.0.2
            socks5:
              port: 10808
              address: 127.0.0.1
              udp: 'udp'
            misc:
              task-stack-size: 32768
              log-level: warn
            """.trimIndent()
        )

        val detachedFd = pfd.detachFd()
        tunPfd = null
        publishStatus("Menjalankan TProxy...", true)
        val ok = TProxyService.TProxyStartService(yaml.absolutePath, detachedFd)
        if (!ok) {
            try { ParcelFileDescriptor.adoptFd(detachedFd).close() } catch (_: Exception) {}
            stopVpn("TProxyStartService mengembalikan false")
            return
        }
        tproxyStarted = true

        registerNetworkWatcher()
        val msg = "Aktif | ${res.address} | ${profile.preset}$dnsWarn"
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(msg))
        publishStatus(msg, true)
    }

    private fun startCore(profile: TunnelProfile, resolverAddr: String): Boolean {
        val bin = File(applicationInfo.nativeLibraryDir, "liblitecore.so")
        if (!bin.exists()) {
            publishStatus("liblitecore.so tidak ditemukan di ${bin.parent}", false)
            return false
        }

        val proc = ProcessBuilder(bin.absolutePath)
            .redirectErrorStream(true)
            .start()
        coreProc = proc

        val json = profile.toCoreJson(resolverAddr)
        proc.outputStream.bufferedWriter().use { it.write(json) }

        var ready = false
        var lastErr = ""
        val reader = proc.inputStream.bufferedReader()
        val startMs = System.currentTimeMillis()
        while (System.currentTimeMillis() - startMs < 15000 && proc.isAlive) {
            if (reader.ready()) {
                val line = reader.readLine() ?: break
                if (line.startsWith("READY ")) {
                    ready = true
                    break
                }
                if (line.startsWith("ERR ")) {
                    lastErr = line
                    break
                }
            } else {
                Thread.sleep(100)
            }
        }

        if (!ready) {
            if (lastErr.isNotEmpty()) publishStatus(lastErr, false)
            killCore()
            return false
        }

        Thread.sleep(200)
        if (!proc.isAlive) {
            val sb = StringBuilder()
            while (reader.ready()) {
                val extra = reader.readLine() ?: break
                if (extra.startsWith("ERR ")) sb.append(extra)
            }
            publishStatus(sb.toString().ifEmpty { "Core berhenti setelah READY" }, false)
            killCore()
            return false
        }

        Thread {
            try {
                while (reader.readLine() != null) {
                    // buang log rutin agar pipe stdout tidak penuh
                }
            } catch (_: Exception) {
            }
        }.start()
        return true
    }

    private fun registerNetworkWatcher() {
        unregisterNetworkWatcher()
        val cm = getSystemService(ConnectivityManager::class.java)
        lastNetworkHandle = -1L
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                if (!running.get()) return
                if (lastNetworkHandle == -1L) {
                    lastNetworkHandle = handle
                    return
                }
                if (handle == lastNetworkHandle) return
                lastNetworkHandle = handle
                val p = activeProfile ?: return
                worker.execute {
                    if (!running.get()) return@execute
                    Thread.sleep(500)
                    killCore()
                    val res = ResolverManager.resolve(this@LiteVpnService, p.resolverMode, p.manualResolver, p.domain)
                    if (startCore(p, res.address)) {
                        val warn = if (res.privateDnsActive) " (Private DNS aktif)" else ""
                        val msg = "Aktif (reconnect) | ${res.address} | ${p.preset}$warn"
                        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(msg))
                        publishStatus(msg, true)
                    } else {
                        stopVpn("Gagal reconnect ke ${res.address}")
                    }
                }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        cm.registerNetworkCallback(req, cb)
        netCallback = cb
    }

    private fun unregisterNetworkWatcher() {
        val cb = netCallback ?: return
        netCallback = null
        try {
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun killCore() {
        val p = coreProc ?: return
        coreProc = null
        try {
            p.destroy()
            if (p.isAlive) p.destroyForcibly()
        } catch (_: Exception) {
        }
    }

    private fun stopNativeOnly() {
        if (tproxyStarted) {
            tproxyStarted = false
            try {
                TProxyService.TProxyStopService()
            } catch (_: Exception) {
            }
        }
        try {
            tunPfd?.close()
        } catch (_: Exception) {
        }
        tunPfd = null
        killCore()
    }

    private fun stopVpn(reason: String) {
        running.set(false)
        unregisterNetworkWatcher()
        stopNativeOnly()
        publishStatus(reason, false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn("Izin VPN dicabut")
        super.onRevoke()
    }

    override fun onDestroy() {
        running.set(false)
        unregisterNetworkWatcher()
        stopNativeOnly()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun publishStatus(text: String, isRunning: Boolean) {
        try {
            File(filesDir, "vpn_status.txt").writeText("${if (isRunning) "1" else "0"}|$text")
        } catch (_: Exception) {
        }
        sendBroadcast(
            Intent(ACTION_STATUS)
                .setPackage(packageName)
                .putExtra(EXTRA_STATUS_TEXT, text)
                .putExtra(EXTRA_RUNNING, isRunning)
        )
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, LiteVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CH_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("LiteVPN")
            .setContentText(text)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "Stop", stopIntent).build())
            .setOngoing(true)
            .build()
    }
}
