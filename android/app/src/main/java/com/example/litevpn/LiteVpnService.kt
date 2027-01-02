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
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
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
        const val ACTION_PING = "com.example.litevpn.PING"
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
        const val EXTRA_PROXY_HOST = "proxy_host"
        const val EXTRA_PROTOCOL = "protocol"
        const val EXTRA_ACTIVE_MODE = "active_mode"
        const val EXTRA_SSH_HOST = "ssh_host"
        const val EXTRA_SSH_PORT = "ssh_port"
        const val EXTRA_SSH_USER = "ssh_user"
        const val EXTRA_SSH_PASSWORD = "ssh_password"
        const val EXTRA_SSH_MODE = "ssh_mode"
        const val EXTRA_SSH_SNI = "ssh_sni"
        const val EXTRA_SSH_WS_HOST = "ssh_ws_host"
        const val EXTRA_SSH_WS_PATH = "ssh_ws_path"
        const val EXTRA_SSH_PAYLOAD = "ssh_payload"
        const val EXTRA_SSH_PROXY_HOST = "ssh_proxy_host"
        const val EXTRA_SSH_PROXY_PORT = "ssh_proxy_port"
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
    @Volatile private var activeLabel: String = ""
    @Volatile private var activeIsDirect: Boolean = false
    private val pingInFlight = AtomicBoolean(false)
    private val pingGen = AtomicLong(0L)
    @Volatile private var lastNetworkHandle: Long = -1L
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CH_ID, "JOOS LITE VPN", NotificationManager.IMPORTANCE_LOW)
        )
        LogStore.append(this, "SVC", "Service dibuat (:vpn pid=${android.os.Process.myPid()})")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                handleStopRequest("Terputus")
                return START_NOT_STICKY
            }
            ACTION_PING -> {
                if (running.get() && !stopRequested.get()) {
                    val seq = sessionSeq.get()
                    val label = activeLabel.ifEmpty { "tunnel" }
                    val isDirect = activeIsDirect
                    LogStore.append(this, "PING", "Manual ping diminta...")
                    startPingThread(seq, label, isDirect, manual = true, periodic = false)
                }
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
                    payload = intent.getStringExtra(EXTRA_PAYLOAD) ?: "",
                    proxyHost = intent.getStringExtra(EXTRA_PROXY_HOST) ?: "",
                    protocol = intent.getStringExtra(EXTRA_PROTOCOL) ?: "vless",
                    activeMode = intent.getStringExtra(EXTRA_ACTIVE_MODE) ?: "dnstt",
                    sshHost = intent.getStringExtra(EXTRA_SSH_HOST) ?: "",
                    sshPort = intent.getIntExtra(EXTRA_SSH_PORT, 443).takeIf { it in 1..65535 } ?: 443,
                    sshUser = intent.getStringExtra(EXTRA_SSH_USER) ?: "",
                    sshPassword = intent.getStringExtra(EXTRA_SSH_PASSWORD) ?: "",
                    sshMode = intent.getStringExtra(EXTRA_SSH_MODE) ?: "wss",
                    sshSni = intent.getStringExtra(EXTRA_SSH_SNI) ?: "",
                    sshWsHost = intent.getStringExtra(EXTRA_SSH_WS_HOST) ?: "",
                    sshWsPath = intent.getStringExtra(EXTRA_SSH_WS_PATH) ?: "/",
                    sshPayload = intent.getStringExtra(EXTRA_SSH_PAYLOAD) ?: "",
                    sshProxyHost = intent.getStringExtra(EXTRA_SSH_PROXY_HOST) ?: "",
                    sshProxyPort = intent.getIntExtra(EXTRA_SSH_PROXY_PORT, 0).takeIf { it in 1..65535 } ?: 0
                )
                val mySeq = sessionSeq.incrementAndGet()
                stopRequested.set(false)
                running.set(true)
                activeProfile = profile
                sessionStartedAt = System.currentTimeMillis()
                startForeground(NOTIF_ID, buildNotification("Menghubungkan..."))
                publishStatus("Menghubungkan...", true)
                if (profile.activeMode == "ssh" && profile.sshHost.isNotBlank()) {
                    LogStore.append(
                        this, "SVC",
                        "START mode=ssh/${profile.sshMode} addr=${profile.sshHost}:${profile.sshPort} " +
                            "user=${profile.sshUser} sni=${profile.sshSni} host=${profile.sshWsHost} path=${profile.sshWsPath} proxy=${profile.sshProxyHost}:${profile.sshProxyPort}"
                    )
                } else if (profile.domain.isBlank() && profile.vlessAddress.isNotBlank()) {
                    LogStore.append(
                        this, "SVC",
                        "START mode=direct addr=${profile.vlessAddress}:${profile.vlessPort} " +
                            "host=${profile.wsHost} path=${profile.wsPath} sni=${profile.sni} proxy=${profile.proxyHost} " +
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

        val isSshDnstt = profile.activeMode == "ssh" && profile.sshHost.isNotBlank() && profile.sshMode.trim().lowercase(java.util.Locale.ROOT) == "dnstt"
        val isDirectVless = (profile.activeMode == "ssh" && profile.sshHost.isNotBlank() && !isSshDnstt) || (profile.domain.isBlank() && profile.vlessAddress.isNotBlank())
        val res = if (isDirectVless) {
            if (profile.activeMode == "ssh" && profile.sshHost.isNotBlank()) {
                LogStore.append(this, "SSH", "Mode ${profile.sshMode}: ${profile.sshHost}:${profile.sshPort} (payload=${profile.sshPayload.isNotBlank()})")
            } else {
                LogStore.append(this, "VLESS", "Mode direct: ${profile.vlessAddress}:${profile.vlessPort} (payload=${profile.payload.isNotBlank()})")
            }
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
            .setSession("JOOS LITE VPN")
            .setMtu(1380)
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
        val isSshMode = profile.activeMode == "ssh" && profile.sshHost.isNotBlank()
        val useMapDns = isSshMode || profile.activeMode == "dnstt"
        if (useMapDns) {
            builder.addDnsServer("198.18.0.2")
            LogStore.append(this, "TUN", "DNS mapdns aktif: 198.18.0.2 (mode ${profile.activeMode})")
        } else {
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("1.0.0.1")
        }
        val bypassRaw = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
            .getString("bypass_apps", "") ?: ""
        val bypassList = bypassRaw.split(',', '\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != packageName }
            .distinct()
        var bypassedCount = 0
        for (pkg in bypassList) {
            try {
                builder.addDisallowedApplication(pkg)
                bypassedCount++
            } catch (_: Throwable) {
            }
        }
        if (bypassedCount > 0) {
            LogStore.append(this, "TUN", "Bypass aktif untuk $bypassedCount aplikasi")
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

        val mapDnsBlock = if (useMapDns) (
            "mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 100.64.0.0\n  netmask: 255.192.0.0\n  cache-size: 10000\n\n"
        ) else ""
        val yaml = File(cacheDir, "hev.yml")
        yaml.writeText(
            "tunnel:\n  name: tun0\n  mtu: 1380\n  ipv4: 10.0.0.2\n\n" +
            "socks5:\n  port: 10808\n  address: 127.0.0.1\n  udp: 'udp'\n\n" +
            mapDnsBlock +
            "misc:\n  task-stack-size: 86016\n  connect-timeout: 10000\n  tcp-read-write-timeout: 60000\n  udp-read-write-timeout: 15000\n  max-session-count: 1000\n  log-level: warn\n"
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

        val label = if (isDirectVless) {
            directLabel(profile)
        } else {
            dnsttLabel(res?.address, profile, dnsWarn)
        }
        activeLabel = label
        activeIsDirect = isDirectVless
        registerNetworkWatcher(seq)
        val checkMsg = "Memeriksa koneksi... | $label"
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(checkMsg))
        publishStatus(checkMsg, true)
        LogStore.append(this, "SVC", "Tunnel siap (cek ping) | $label")
        startPingThread(seq, label, isDirectVless, manual = false, periodic = isDirectVless)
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

        val sp = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
        val adblockEnabled = sp.getBoolean("adblock_enabled", false)
        val xrayNet = (sp.getString("xray_network", "ws") ?: "ws").trim().lowercase(java.util.Locale.ROOT)
        val baseJson = profile.toCoreJson(resolverAddr)
        val json = try {
            val obj = org.json.JSONObject(baseJson)
            obj.put("adblock", adblockEnabled)
            val vObj = obj.optJSONObject("vless")
            if (vObj != null && xrayNet in setOf("ws", "httpupgrade")) {
                vObj.put("network", xrayNet)
            } else if (vObj != null && xrayNet == "grpc") {
                vObj.put("network", "ws")
            }
            obj.toString()
        } catch (_: Throwable) {
            baseJson
        }
        proc.outputStream.bufferedWriter().use { it.write(json) }

        val readyLatch = CountDownLatch(1)
        val readyFlag = AtomicBoolean(false)
        val lastErrRef = AtomicReference("")

        val readerThread = Thread({
            try {
                val coreTsRe = Regex("""^\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+""")
                var lastDropAt = 0L
                proc.inputStream.bufferedReader().use { br ->
                    while (true) {
                        val line = br.readLine() ?: break
                        val clean = line.replaceFirst(coreTsRe, "")
                        val nowMs = System.currentTimeMillis()
                        val skip = when {
                            clean.startsWith("begin stream ") -> true
                            clean.startsWith("dnstt tx ") -> true
                            clean.startsWith("dnstt rx ") -> true
                            clean.startsWith("dnstt drop ") -> (nowMs - lastDropAt < 30_000L).also { if (!it) lastDropAt = nowMs }
                            else -> false
                        }
                        if (!skip) LogStore.append(this, "CORE", clean)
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
                    val isSshDnstt = p.activeMode == "ssh" && p.sshHost.isNotBlank() && p.sshMode.trim().lowercase(java.util.Locale.ROOT) == "dnstt"
                    val isDirect = (p.activeMode == "ssh" && p.sshHost.isNotBlank() && !isSshDnstt) || (p.domain.isBlank() && p.vlessAddress.isNotBlank())
                    val res = if (isDirect) {
                        LogStore.append(this@LiteVpnService, "NET", "Reconnect direct ${p.vlessAddress}:${p.vlessPort}")
                        null
                    } else {
                        val r = ResolverManager.resolve(
                            this@LiteVpnService,
                            p.resolverMode,
                            p.manualResolver,
                            p.domain,
                            network
                        )
                        LogStore.append(this@LiteVpnService, "NET", "Reconnect resolver=${r.address} (${r.source})")
                        r
                    }
                    val (ok, err) = startCore(p, res?.address ?: "", seq)
                    if (!canContinue(seq)) {
                        killCore()
                        return@execute
                    }
                    if (ok) {
                        val warn = if (res?.privateDnsActive == true) " (Private DNS aktif)" else ""
                        val label = if (isDirect) directLabel(p) else dnsttLabel(res?.address, p, warn)
                        activeLabel = label
                        activeIsDirect = isDirect
                        val msg = "Memeriksa koneksi... (reconnect) | $label"
                        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(msg))
                        publishStatus(msg, true)
                        startPingThread(seq, label, isDirect, manual = false, periodic = isDirect)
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

    private data class PingResult(val ok: Boolean, val ms: Long, val code: Int, val detail: String)

    private fun directLabel(p: TunnelProfile): String {
        if (p.activeMode == "ssh") {
            return "ssh | ${p.sshHost}:${p.sshPort} | ${p.sshMode}"
        }
        val tag = when {
            p.payload.isNotBlank() -> "payload"
            p.tls -> "tls"
            else -> "ws"
        }
        return "direct | ${p.vlessAddress}:${p.vlessPort} | $tag"
    }

    private fun dnsttLabel(addr: String?, p: TunnelProfile, warn: String): String {
        return "${addr ?: "-"} | ${p.normalizedQtype()} | ${p.preset}$warn"
    }

    private fun sleepCancelable(totalMs: Long, seq: Long, myGen: Long): Boolean {
        var left = totalMs
        while (left > 0) {
            if (!canContinue(seq) || pingGen.get() != myGen) return false
            val step = if (left > 500L) 500L else left
            try {
                Thread.sleep(step)
            } catch (_: InterruptedException) {
                return false
            }
            left -= step
        }
        return canContinue(seq) && pingGen.get() == myGen
    }

    private fun updateRunningStatus(seq: Long, msg: String) {
        if (!canContinue(seq)) return
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(msg))
        publishStatus(msg, true)
    }

    @Volatile private var lastAutoRestartAt: Long = 0L
    @Volatile private var lastAutoAirplaneAt = 0L
    @Volatile private var sessionStartedAt: Long = 0L

    private fun requestAutoAirplaneToggle(): String {
        val latch = java.util.concurrent.CountDownLatch(1)
        val statusRef = java.util.concurrent.atomic.AtomicReference("no_reply")
        val intent = android.content.Intent(this, AirplaneTriggerReceiver::class.java).apply {
            action = AirplaneTriggerReceiver.ACTION_AUTO_AIRPLANE
        }
        val resultReceiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(ctx: android.content.Context?, i: android.content.Intent?) {
                val st = when {
                    resultCode == android.app.Activity.RESULT_OK -> "triggered"
                    !resultData.isNullOrBlank() -> resultData
                    else -> "canceled"
                }
                statusRef.set(st)
                latch.countDown()
            }
        }
        return try {
            sendOrderedBroadcast(
                intent,
                null,
                resultReceiver,
                null,
                android.app.Activity.RESULT_CANCELED,
                "no_reply",
                null
            )
            latch.await(2L, java.util.concurrent.TimeUnit.SECONDS)
            statusRef.get()
        } catch (t: Throwable) {
            "error:${t.javaClass.simpleName}"
        }
    }

    private fun readRamSummary(): String {
        return try {
            val rssLine = java.io.File("/proc/self/status").useLines { lines ->
                lines.firstOrNull { it.startsWith("VmRSS:") }
            }
            val rssKb = rssLine
                ?.substringAfter(":")
                ?.trim()
                ?.split(Regex("\\s+"))
                ?.firstOrNull()
                ?.toLongOrNull()
            val rssMb = if (rssKb != null) "${rssKb / 1024}MB" else "?"
            val rt = Runtime.getRuntime()
            val heapMb = (rt.totalMemory() - rt.freeMemory()) / (1024L * 1024L)
            "VmRSS=$rssMb heap=${heapMb}MB"
        } catch (t: Throwable) {
            "error:${t.javaClass.simpleName}"
        }
    }

    private fun triggerAutoRestart(seq: Long) {
        val p = activeProfile ?: return
        worker.execute {
            if (!canContinue(seq)) return@execute
            LogStore.append(this@LiteVpnService, "NET", "Auto-restart core dimulai... | ${readRamSummary()}")
            killCore()
            val isSshDnstt = p.activeMode == "ssh" && p.sshHost.isNotBlank() && p.sshMode.trim().lowercase(java.util.Locale.ROOT) == "dnstt"
            val isDirect = (p.activeMode == "ssh" && p.sshHost.isNotBlank() && !isSshDnstt) || (p.domain.isBlank() && p.vlessAddress.isNotBlank())
            val cm = getSystemService(ConnectivityManager::class.java)
            val net = cm?.activeNetwork
            val res = if (isDirect) {
                LogStore.append(this@LiteVpnService, "NET", "Auto-restart direct ${p.vlessAddress}:${p.vlessPort}")
                null
            } else if (net != null) {
                val r = ResolverManager.resolve(
                    this@LiteVpnService,
                    p.resolverMode,
                    p.manualResolver,
                    p.domain,
                    net
                )
                LogStore.append(this@LiteVpnService, "NET", "Auto-restart resolver=${r.address} (${r.source})")
                r
            } else {
                null
            }
            val (ok, err) = startCore(p, res?.address ?: "", seq)
            if (!canContinue(seq)) {
                killCore()
                return@execute
            }
            if (ok) {
                val warn = if (res?.privateDnsActive == true) " (Private DNS aktif)" else ""
                val label = if (isDirect) directLabel(p) else dnsttLabel(res?.address, p, warn)
                activeLabel = label
                activeIsDirect = isDirect
                val msg = "Memeriksa koneksi... (auto-restart) | $label"
                getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(msg))
                publishStatus(msg, true)
                startPingThread(seq, label, isDirect, manual = false, periodic = isDirect)
            } else {
                handleStopRequest("Auto-restart gagal: ${err.ifEmpty { res?.address ?: "" }}")
            }
        }
    }

    private fun startPingThread(seq: Long, label: String, isDirect: Boolean, manual: Boolean, periodic: Boolean) {
        val myGen = if (manual) pingGen.get() else pingGen.incrementAndGet()
        val prefs = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
        val defaultTimeoutSec = if (isDirect) 5 else 10
        val timeoutSec = prefs.getInt("custom_timeout_sec", defaultTimeoutSec).coerceIn(3, 120)
        val timeoutMs = timeoutSec * 1000
        val autoPingEnabled = prefs.getBoolean("auto_ping_enabled", true)
        val autoPingIntervalMs = prefs.getInt("auto_ping_interval_sec", 30).coerceIn(5, 300) * 1000L
        val pingHost = (prefs.getString("auto_ping_host", "cp.cloudflare.com") ?: "cp.cloudflare.com").trim().ifBlank { "cp.cloudflare.com" }
        val runPeriodic = !manual && autoPingEnabled
        val t = Thread({
            if (!pingInFlight.compareAndSet(false, true)) {
                if (manual) {
                    LogStore.append(this, "PING", "Ping lain masih berjalan")
                }
                return@Thread
            }
            var lastOk: Boolean? = null
            var lastLogAt = 0L
            var failStreak = 0
            var timeoutStreak = 0
            try {
                if (!canContinue(seq)) return@Thread
                var res = probeSocks5HttpPing(pingHost, "/generate_204", timeoutMs)
                if (!res.ok && !manual && canContinue(seq) && pingGen.get() == myGen) {
                    try { Thread.sleep(800L) } catch (_: InterruptedException) { return@Thread }
                    if (canContinue(seq) && pingGen.get() == myGen) {
                        res = probeSocks5HttpPing(pingHost, "/generate_204", timeoutMs)
                    }
                }
                if (!canContinue(seq)) return@Thread
                if (res.ok) {
                    LogStore.append(this, "PING", "OK ${res.ms} ms (${res.detail})")
                    updateRunningStatus(seq, "Aktif • ${res.ms} ms | $label")
                } else {
                    LogStore.append(this, "PING", "GAGAL (${res.detail})")
                    updateRunningStatus(seq, "Gagal konek (${res.detail}) | $label")
                }
                if (manual) LogStore.append(this, "MEM", readRamSummary())
                failStreak = if (!manual && !res.ok) 1 else 0
                timeoutStreak = if (!manual && !res.ok && res.detail.contains("timeout", ignoreCase = true)) 1 else 0
                timeoutStreak = if (!manual && !res.ok && res.detail.contains("timeout", ignoreCase = true)) 1 else 0
                lastOk = res.ok
                lastLogAt = System.currentTimeMillis()
            } finally {
                pingInFlight.set(false)
            }

            if (!runPeriodic) return@Thread
            while (sleepCancelable(autoPingIntervalMs, seq, myGen)) {
                if (!pingInFlight.compareAndSet(false, true)) continue
                try {
                    val res = probeSocks5HttpPing(pingHost, "/generate_204", timeoutMs)
                    if (!canContinue(seq) || pingGen.get() != myGen) return@Thread
                    val now = System.currentTimeMillis()
                    if (res.ok) {
                        failStreak = 0
                        timeoutStreak = 0
                        updateRunningStatus(seq, "Aktif • ${res.ms} ms | $label")
                        run {
                            LogStore.append(this, "PING", "OK ${res.ms} ms (${res.detail})")
                            lastLogAt = now
                        }
                    } else {
                        failStreak += 1
                        updateRunningStatus(seq, "Gagal konek (${res.detail}) | $label")
                        run {
                            LogStore.append(this, "PING", "GAGAL ${failStreak}/3 (${res.detail})")
                            lastLogAt = now
                        }
                        val isTimeout = res.detail.contains("timeout", ignoreCase = true)
                        timeoutStreak = if (isTimeout) timeoutStreak + 1 else 0
                        if (timeoutStreak >= 3 && now - lastAutoAirplaneAt >= 60_000L) {
                            val airStatus = requestAutoAirplaneToggle()
                            if (!canContinue(seq) || pingGen.get() != myGen) return@Thread
                            if (airStatus == "triggered") {
                                lastAutoAirplaneAt = now
                                lastAutoRestartAt = now
                                failStreak = 0
                                timeoutStreak = 0
                                updateRunningStatus(seq, "Mode pesawat otomatis... | $label")
                                LogStore.append(this, "AIRPLANE", "Ping timeout 3x beruntun -> Mode Pesawat Otomatis dipicu")
                                lastLogAt = now
                                continue
                            } else if (airStatus != "disabled") {
                                LogStore.append(this, "AIRPLANE", "Mode Pesawat dilewati ($airStatus), lanjut auto-restart core...")
                            }
                        }
                        if (failStreak >= 3 && now - lastAutoRestartAt >= 30_000L) {
                            lastAutoRestartAt = now
                            failStreak = 0
                            LogStore.append(this, "PING", "Gagal 3x berturut-turut, memicu auto-restart core...")
                            triggerAutoRestart(seq)
                            return@Thread
                        }
                    }
                    lastOk = res.ok
                } finally {
                    pingInFlight.set(false)
                }
            }
        }, if (manual) "litevpn-ping-manual" else "litevpn-ping")
        t.isDaemon = true
        t.start()
    }

    private fun probeSocks5HttpPing(host: String, path: String, timeoutMs: Int): PingResult {
        val t0 = System.nanoTime()
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", 10808), 2000)
                s.soTimeout = timeoutMs
                val out = s.getOutputStream()
                val inp = DataInputStream(BufferedInputStream(s.getInputStream()))

                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                val auth = ByteArray(2)
                inp.readFully(auth)
                if ((auth[0].toInt() and 0xFF) != 0x05 || (auth[1].toInt() and 0xFF) != 0x00) {
                    return PingResult(false, -1, 0, "SOCKS auth gagal")
                }

                val hostBytes = host.toByteArray(Charsets.US_ASCII)
                val req = ByteArray(4 + 1 + hostBytes.size + 2)
                req[0] = 0x05
                req[1] = 0x01
                req[2] = 0x00
                req[3] = 0x03
                req[4] = hostBytes.size.toByte()
                System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
                req[5 + hostBytes.size] = 0x00
                req[6 + hostBytes.size] = 0x50
                out.write(req)
                out.flush()

                val hdr = ByteArray(4)
                inp.readFully(hdr)
                val rep = hdr[1].toInt() and 0xFF
                if (rep != 0x00) {
                    return PingResult(false, -1, 0, "SOCKS rep=0x${rep.toString(16)}")
                }
                val skipLen = when (hdr[3].toInt() and 0xFF) {
                    0x01 -> 6
                    0x04 -> 18
                    0x03 -> inp.readUnsignedByte() + 2
                    else -> return PingResult(false, -1, 0, "SOCKS atyp invalid")
                }
                inp.readFully(ByteArray(skipLen))

                val httpReq = "GET $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\nUser-Agent: JOOS-LITE-VPN-Ping\r\n\r\n"
                out.write(httpReq.toByteArray(Charsets.US_ASCII))
                out.flush()

                val sb = StringBuilder()
                while (sb.length < 256) {
                    val b = inp.read()
                    if (b == -1 || b == '\n'.code) break
                    if (b != '\r'.code) sb.append(b.toChar())
                }
                val statusLine = sb.toString().trim()
                if (statusLine.isEmpty()) {
                    return PingResult(false, -1, 0, "EOF kosong")
                }
                val code = statusLine.split(Regex("\\s+")).getOrNull(1)?.toIntOrNull() ?: 0
                val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                if (code == 204 || code == 200) {
                    PingResult(true, ms, code, "HTTP $code")
                } else {
                    PingResult(false, ms, code, statusLine.take(32))
                }
            }
        } catch (_: SocketTimeoutException) {
            PingResult(false, -1, 0, "timeout")
        } catch (_: EOFException) {
            PingResult(false, -1, 0, "EOF")
        } catch (t: Throwable) {
            PingResult(false, -1, 0, "${t.javaClass.simpleName}: ${t.message ?: ""}".take(42))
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
        val isActive = text.startsWith("Aktif") && sessionStartedAt > 0L
        val nb = Notification.Builder(this, CH_ID)
            .setSmallIcon(R.drawable.ic_stat_joos)
            .setContentTitle("JOOS LITE VPN")
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "Stop", stopIntent).build())
            .setOngoing(true)
        if (isActive) {
            nb.setShowWhen(true)
                .setWhen(sessionStartedAt)
                .setUsesChronometer(true)
        } else {
            nb.setContentText(text)
        }
        return nb.build()
    }
}
