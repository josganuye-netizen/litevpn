package com.example.litevpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import hev.htproxy.TProxyService
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class LiteVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.example.litevpn.START"
        const val ACTION_STOP = "com.example.litevpn.STOP"
        const val ACTION_STATUS = "com.example.litevpn.STATUS"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_PUBKEY = "pubkey_hex"
        const val EXTRA_RESOLVER_MODE = "resolver_mode"
        const val EXTRA_MANUAL_RESOLVER = "manual_resolver"
        const val EXTRA_QTYPE = "qtype"
        const val EXTRA_PRESET = "preset"
        const val EXTRA_UUID = "uuid"
        const val EXTRA_WS_PATH = "ws_path"
        const val EXTRA_WS_HOST = "ws_host"
        const val EXTRA_TLS = "tls"
        const val EXTRA_VLESS_ADDRESS = "vless_address"
        const val EXTRA_VLESS_PORT = "vless_port"
        const val EXTRA_SNI = "sni"
        const val EXTRA_PAYLOAD = "payload"
        const val EXTRA_STATUS_TEXT = "status_text"
        const val EXTRA_RUNNING = "running"

        private const val CH_ID = "litevpn_ch"
        private const val NOTIF_ID = 101
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val running = AtomicBoolean(false)
    private val stopRequested = AtomicBoolean(false)
    private val stopInProgress = AtomicBoolean(false)
    private val sessionSeq = AtomicLong(0L)

    @Volatile private var coreProc: java.lang.Process? = null
    @Volatile private var tunPfd: ParcelFileDescriptor? = null
    @Volatile private var tproxyStarted = false
    @Volatile private var activeProfile: TunnelProfile? = null
    @Volatile private var lastNetworkHandle: Long = -1L
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CH_ID, "LiteVPN", NotificationManager.IMPORTANCE_LOW)
        )
        LogStore.append(this, "SVC", "Service dibuat (:vpn pid=${android.os.Process.myPid()})")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                handleStopRequest("Terputus")
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val profile = TunnelProfile(
                    domain = intent.getStringExtra(EXTRA_DOMAIN) ?: "",
                    pubkeyHex = intent.getStringExtra(EXTRA_PUBKEY) ?: "",
                    resolverMode = intent.getStringExtra(EXTRA_RESOLVER_MODE) ?: "auto",
                    manualResolver = intent.getStringExtra(EXTRA_MANUAL_RESOLVER) ?: "",
                    qtype = intent.getStringExtra(EXTRA_QTYPE) ?: "TXT",
                    preset = intent.getStringExtra(EXTRA_PRESET) ?: "balanced",
                    uuid = intent.getStringExtra(EXTRA_UUID) ?: "",
                    wsPath = intent.getStringExtra(EXTRA_WS_PATH) ?: "/ws",
                    wsHost = intent.getStringExtra(EXTRA_WS_HOST) ?: "",
                    tls = intent.getBooleanExtra(EXTRA_TLS, false),
                    vlessAddress = intent.getStringExtra(EXTRA_VLESS_ADDRESS) ?: "",
                    vlessPort = intent.getIntExtra(EXTRA_VLESS_PORT, 443).takeIf { it in 1..65535 } ?: 443,
                    sni = intent.getStringExtra(EXTRA_SNI) ?: "",
                    payload = intent.getStringExtra(EXTRA_PAYLOAD) ?: ""
                )
                val mySeq = sessionSeq.incrementAndGet()
                stopRequested.set(false)
                running.set(true)
                activeProfile = profile
                startForeground(NOTIF_ID, buildNotification("Menghubungkan..."))
                publishStatus("Menghubungkan...", true)
                if (profile.domain.isBlank() && profile.vlessAddress.isNotBlank()) {
                    LogStore.append(
                        this, "SVC",
                        "START mode=direct addr=${profile.vlessAddress}:${profile.vlessPort} " +
                            "host=${profile.wsHost} path=${profile.wsPath} sni=${profile.sni} " +
                            "tls=${profile.tls} payload=${profile.payload.isNotBlank()} " +
                            "preset=${profile.preset} uuid=${LogStore.mask(profile.uuid)}"
                    )
                } else {
                    LogStore.append(
                        this, "SVC",
                        "START domain=${profile.domain} pub=${LogStore.mask(profile.pubkeyHex)} " +
                            "qtype=${profile.normalizedQtype()} mode=${profile.resolverMode} " +
                            "preset=${profile.preset} uuid=${LogStore.mask(profile.uuid)} tls=${profile.tls}"
                    )
                }
                worker.execute {
                    try {
                        startVpn(profile, mySeq)
                    } catch (t: Throwable) {
                        LogStore.append(this, "ERR", "startVpn crash: ${t.javaClass.simpleName}: ${t.message}")
                        handleStopRequest("Crash: ${t.javaClass.simpleName}: ${t.message}")
                    }
                }
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun canContinue(seq: Long): Boolean {
        return running.get() && !stopRequested.get() && sessionSeq.get() == seq
    }

    private fun startVpn(profile: TunnelProfile, seq: Long) {
        stopTProxyWithTimeout()
        closePendingTunPfd()
        killCore()
        if (!canContinue(seq)) return

        val isDirectVless = profile.domain.isBlank() && profile.vlessAddress.isNotBlank()
        val res = if (isDirectVless) {
            LogStore.append(this, "VLESS", "Mode direct: ${profile.vlessAddress}:${profile.vlessPort} (payload=${profile.payload.isNotBlank()})")
            null
        } else {
            val r = ResolverManager.resolve(this, profile.resolverMode, profile.manualResolver, profile.domain)
            val w = if (r.privateDnsActive) " (Private DNS aktif)" else ""
            LogStore.append(this, "DNS", "Terpilih ${r.address} via ${r.source}$w")
            r
        }
        val dnsWarn = if (res?.privateDnsActive == true) " (Private DNS aktif)" else ""

        val (coreOk, coreErr) = startCore(profile, res?.address ?: "", seq)
        if (!canContinue(seq)) {
            killCore()
            return
        }
        if (!coreOk) {
            handleStopRequest("${coreErr.ifEmpty { "Core gagal start" }}$dnsWarn")
            return
        }

        publishStatus("Membuat interface TUN...", true)
        LogStore.append(this, "TUN", "Membuka tun0 mtu=1380")
        val resolverHost = (res?.address ?: "").trim().let {
            when {
                it.startsWith("[") && it.contains("]") -> it.substringAfter("[").substringBefore("]")
                it.count { ch -> ch == ':' } == 1 -> it.substringBefore(":")
                else -> it
            }
        }
        val builder = Builder()
            .setSession("LiteVPN")
            .setMtu(1380)
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
        if (resolverHost.isNotEmpty()) {
            builder.addDnsServer(resolverHost)
        } else {
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("1.0.0.1")
        }
        val pfd = builder
            .addDisallowedApplication(packageName)
            .establish()

        if (pfd == null) {
            handleStopRequest("Gagal membuat interface TUN")
            return
        }
        if (!canContinue(seq)) {
            try { pfd.close() } catch (_: Throwable) {}
            killCore()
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

        if (!canContinue(seq)) {
            try { ParcelFileDescriptor.adoptFd(detachedFd).close() } catch (_: Throwable) {}
            killCore()
            return
        }

        publishStatus("Menjalankan TProxy...", true)
        LogStore.append(this, "TPROXY", "Memanggil TProxyStartService fd=$detachedFd")
        val ok = TProxyService.TProxyStartService(yaml.absolutePath, detachedFd)
        LogStore.append(this, "TPROXY", "TProxyStartService=$ok")
        if (!ok) {
            try { ParcelFileDescriptor.adoptFd(detachedFd).close() } catch (_: Throwable) {}
            handleStopRequest("TProxyStartService mengembalikan false")
            return
        }
        tproxyStarted = true

        if (!canContinue(seq)) {
            stopTProxyWithTimeout()
            killCore()
            return
        }

        registerNetworkWatcher(seq)
        val msg = if (isDirectVless) "Aktif | direct | ${profile.vlessAddress}:${profile.vlessPort}" else "Aktif | ${res?.address} | ${profile.normalizedQtype()} | ${profile.preset}$dnsWarn"
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(msg))
        publishStatus(msg, true)
        LogStore.append(this, "SVC", msg)
    }

    private fun startCore(profile: TunnelProfile, resolverAddr: String, seq: Long): Pair<Boolean, String> {
        val bin = File(applicationInfo.nativeLibraryDir, "liblitecore.so")
        if (!bin.exists()) {
            val msg = "liblitecore.so tidak ditemukan di ${bin.parent}"
            LogStore.append(this, "ERR", msg)
            return false to msg
        }

        val pb = ProcessBuilder(bin.absolutePath).redirectErrorStream(true)
        pb.environment()["LITEVPN_QTYPE"] = profile.normalizedQtype()
        val proc = pb.start()
        coreProc = proc

        val json = profile.toCoreJson(resolverAddr)
        proc.outputStream.bufferedWriter().use { it.write(json) }

        val readyLatch = CountDownLatch(1)
        val readyFlag = AtomicBoolean(false)
        val lastErrRef = AtomicReference("")

        val readerThread = Thread({
            try {
                proc.inputStream.bufferedReader().use { br ->
                    while (true) {
                        val line = br.readLine() ?: break
                        LogStore.append(this, "CORE", line)
                        if (line.startsWith("READY ")) {
                            readyFlag.set(true)
                            readyLatch.countDown()
                        } else if (line.startsWith("ERR ")) {
                            lastErrRef.set(line)
                            readyLatch.countDown()
                        }
                    }
                }
            } catch (t: Throwable) {
                if (canContinue(seq)) {
                    LogStore.append(this, "CORE", "reader closed: ${t.message}")
                }
            } finally {
                readyLatch.countDown()
                val exit = try { proc.exitValue() } catch (_: Throwable) { -1 }
                LogStore.append(this, "CORE", "Core berhenti (exit=$exit)")
                if (coreProc === proc && canContinue(seq)) {
                    val err = lastErrRef.get()
                    handleStopRequest(if (err.isNotEmpty()) err else "Core berhenti (exit=$exit)")
                }
            }
        }, "litecore-log")
        readerThread.isDaemon = true
        readerThread.start()

        val deadline = System.currentTimeMillis() + 15000L
        while (System.currentTimeMillis() < deadline && canContinue(seq) && proc.isAlive) {
            if (readyLatch.await(150, TimeUnit.MILLISECONDS)) {
                if (readyFlag.get() || lastErrRef.get().isNotEmpty()) break
            }
        }

        if (!canContinue(seq)) {
            killCore()
            return false to "Dibatalkan"
        }

        if (!readyFlag.get()) {
            val err = lastErrRef.get().ifEmpty { "Core tidak mencapai READY dalam 15 detik" }
            killCore()
            return false to err
        }

        Thread.sleep(250)
        if (!canContinue(seq)) {
            killCore()
            return false to "Dibatalkan"
        }
        if (!proc.isAlive) {
            val err = lastErrRef.get().ifEmpty { "Core berhenti tepat setelah READY" }
            killCore()
            return false to err
        }
        return true to ""
    }

    private fun registerNetworkWatcher(seq: Long) {
        unregisterNetworkWatcher()
        val cm = getSystemService(ConnectivityManager::class.java)
        lastNetworkHandle = -1L
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                if (!canContinue(seq)) return
                if (lastNetworkHandle == -1L) {
                    lastNetworkHandle = handle
                    return
                }
                if (handle == lastNetworkHandle) return
                lastNetworkHandle = handle
                val p = activeProfile ?: return
                LogStore.append(this@LiteVpnService, "NET", "Jaringan fisik berubah (handle=$handle), reconnect...")
                worker.execute {
                    if (!canContinue(seq)) return@execute
                    Thread.sleep(500)
                    if (!canContinue(seq)) return@execute
                    killCore()
                    val res = ResolverManager.resolve(
                        this@LiteVpnService,
                        p.resolverMode,
                        p.manualResolver,
                        p.domain,
                        network
                    )
                    LogStore.append(this@LiteVpnService, "NET", "Reconnect resolver=${res?.address} (${res?.source})")
                    val (ok, err) = startCore(p, res?.address ?: "", seq)
                    if (!canContinue(seq)) {
                        killCore()
                        return@execute
                    }
                    if (ok) {
                        val warn = if (res?.privateDnsActive == true) " (Private DNS aktif)" else ""
                        val msg = "Aktif (reconnect) | ${res?.address} | ${p.normalizedQtype()} | ${p.preset}$warn"
                        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(msg))
                        publishStatus(msg, true)
                    } else {
                        handleStopRequest("Reconnect gagal: ${err.ifEmpty { res?.address ?: "" }}")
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
        } catch (_: Throwable) {
        }
    }

    private fun killCore() {
        val p = coreProc ?: return
        coreProc = null
        try {
            p.destroy()
            if (!p.waitFor(150, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly()
                p.waitFor(300, TimeUnit.MILLISECONDS)
            }
        } catch (_: Throwable) {
            try { p.destroyForcibly() } catch (_: Throwable) {}
        } finally {
            try { p.inputStream.close() } catch (_: Throwable) {}
            try { p.errorStream.close() } catch (_: Throwable) {}
            try { p.outputStream.close() } catch (_: Throwable) {}
        }
    }

    private fun closePendingTunPfd() {
        val p = tunPfd ?: return
        tunPfd = null
        try { p.close() } catch (_: Throwable) {}
    }

    private fun stopTProxyWithTimeout() {
        if (!tproxyStarted) return
        tproxyStarted = false
        val t = Thread({
            try {
                val stopped = TProxyService.TProxyStopService()
                val stillRunning = try { TProxyService.TProxyIsRunning() } catch (_: Throwable) { false }
                LogStore.append(this, "TPROXY", "TProxyStopService=$stopped isRunning=$stillRunning")
            } catch (e: Throwable) {
                LogStore.append(this, "TPROXY", "Stop err: ${e.javaClass.simpleName}: ${e.message}")
            }
        }, "tproxy-stop")
        t.isDaemon = true
        t.start()
        try {
            t.join(2000)
            if (t.isAlive) {
                LogStore.append(this, "TPROXY", "TProxyStopService timeout >2s, paksa matikan :vpn")
            }
        } catch (_: InterruptedException) {
        }
    }

    private fun handleStopRequest(reason: String) {
        val mySeq = sessionSeq.incrementAndGet()
        stopRequested.set(true)
        running.set(false)
        unregisterNetworkWatcher()
        publishStatus("Memutuskan...", false)
        LogStore.append(this, "STOP", "Mulai stop: $reason")

        if (!stopInProgress.compareAndSet(false, true)) return

        val stopThread = Thread({
            try {
                killCore()
                stopTProxyWithTimeout()
                closePendingTunPfd()
                publishStatus(reason, false)
                LogStore.append(this, "STOP", "Selesai: $reason")
                mainHandler.post {
                    try {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        getSystemService(NotificationManager::class.java).cancel(NOTIF_ID)
                        stopSelf()
                    } catch (_: Throwable) {
                    }
                }
            } finally {
                stopInProgress.set(false)
            }
            try { Thread.sleep(400) } catch (_: InterruptedException) {}
            if (sessionSeq.get() == mySeq && !running.get()) {
                LogStore.append(this, "STOP", "Exit proses :vpn pid=${android.os.Process.myPid()}")
                android.os.Process.killProcess(android.os.Process.myPid())
            }
        }, "litevpn-stop")
        stopThread.isDaemon = false
        stopThread.start()
    }

    override fun onRevoke() {
        LogStore.append(this, "SVC", "onRevoke() dipanggil sistem")
        handleStopRequest("Izin VPN dicabut")
        super.onRevoke()
    }

    override fun onDestroy() {
        running.set(false)
        stopRequested.set(true)
        unregisterNetworkWatcher()
        killCore()
        stopTProxyWithTimeout()
        closePendingTunPfd()
        worker.shutdownNow()
        LogStore.append(this, "SVC", "onDestroy() selesai")
        super.onDestroy()
    }

    private fun publishStatus(text: String, isRunning: Boolean) {
        try {
            File(filesDir, "vpn_status.txt").writeText("${if (isRunning) "1" else "0"}|$text")
        } catch (_: Throwable) {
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
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, LiteVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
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
