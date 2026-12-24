package com.example.litevpn

import android.graphics.drawable.GradientDrawable

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.util.Locale

class MainActivity : Activity() {

    private val reqVpn = 100
    private val reqNotif = 101

    private lateinit var etDomain: EditText
    private lateinit var etPubkey: EditText
    private lateinit var spResolverMode: Spinner
    private lateinit var etManualResolver: EditText
    private lateinit var spQtype: Spinner
    private lateinit var etQtype: EditText
    private lateinit var spPreset: Spinner
    private lateinit var etUuid: EditText
    private lateinit var etWsPath: EditText
    private lateinit var etWsHost: EditText
    private lateinit var etVlessAddress: EditText
    private lateinit var etVlessPort: EditText
    private lateinit var etSni: EditText
    private lateinit var etPayload: EditText
    private lateinit var cbTls: CheckBox
    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView
    private lateinit var logScroll: ScrollView

    private val resolverModes = listOf("auto", "auto_fallback", "manual")
    private val qtypePresets = listOf("TXT", "NULL", "CNAME", "A", "AAAA", "MX", "NS", "PTR", "SRV", "SOA", "ANY", "Custom")
    private val presets = listOf("eco", "balanced", "turbo")

    private val uiHandler = Handler(Looper.getMainLooper())
    private var lastLogText = ""
    private var ignoreQtypeSpinner = false

    private val refreshTask = object : Runnable {
        override fun run() {
            readSavedStatus()
            refreshLog()
            uiHandler.postDelayed(this, 1000L)
        }
    }

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val txt = intent?.getStringExtra(LiteVpnService.EXTRA_STATUS_TEXT) ?: return
            updateStatusText(txt)
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val d = resources.displayMetrics.density
        val pad = (14 * d).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }

        fun label(text: String) = TextView(this).apply {
            this.text = text
            setPadding(0, (6 * d).toInt(), 0, 0)
        }

        fun input(hint: String, value: String) = EditText(this).apply {
            this.hint = hint
            setText(value)
            isSingleLine = true
        }

        val saved = ProfileStore.load(this)

        tvStatus = TextView(this).apply {
            text = "Status: Terputus"
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, 0, 0, (8 * d).toInt())
        }

        val topButtons = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val btnStart = Button(this).apply {
            text = "Start VPN"
            setOnClickListener { onStartClicked() }
        }
        val btnStop = Button(this).apply {
            text = "Stop VPN"
            setOnClickListener { onStopClicked() }
        }
        topButtons.addView(btnStart, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        topButtons.addView(btnStop, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        val btnImport = Button(this).apply {
            text = "Impor Link (maxdns / vless / dnstt / JSON)"
            setOnClickListener { showImportDialog() }
        }

        etDomain = input("NS domain (mis. ns.domainmu.example)", saved.domain)
        etPubkey = input("Pubkey hex (64 karakter)", saved.pubkeyHex)
        spResolverMode = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, resolverModes)
            setSelection(resolverModes.indexOf(saved.resolverMode).coerceAtLeast(0))
        }
        etManualResolver = input("IP resolver manual (mis. 112.215.198.248:53)", saved.manualResolver)

        spQtype = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, qtypePresets)
            onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                    if (ignoreQtypeSpinner) {
                        ignoreQtypeSpinner = false
                        return
                    }
                    val sel = qtypePresets[pos]
                    if (sel != "Custom") {
                        etQtype.setText(sel)
                    } else {
                        etQtype.requestFocus()
                    }
                }
                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
        }
        etQtype = input("Custom QType (mis. TXT, NULL, CNAME, atau 10)", saved.normalizedQtype())

        spPreset = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, presets)
            setSelection(presets.indexOf(saved.preset).coerceAtLeast(1))
        }
        etUuid = input("VLESS UUID", saved.uuid)
        etWsPath = input("WS path (mis. /ws)", saved.wsPath)
        etWsHost = input("WS Host / SNI", saved.wsHost)
        cbTls = CheckBox(this).apply {
            text = "Aktifkan TLS (WSS)"
            isChecked = saved.tls
        }
        etVlessAddress = input("VLESS Address (Direct, kosongkan jika DNSTT)", saved.vlessAddress)
        etVlessPort = input("VLESS Port (Direct, default 443)", saved.vlessPort.toString())
        etSni = input("SNI (opsional, untuk Direct TLS)", saved.sni)
        etPayload = input("Custom Payload (opsional, mis. GET /ws HTTP/1.1[crlf]...)", saved.payload).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 3
        }

        applyQtypeToUi(saved.normalizedQtype())

        val logHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, (10 * d).toInt(), 0, (4 * d).toInt())
        }
        val btnRefreshLog = Button(this).apply {
            text = "Refresh"
            setOnClickListener { refreshLog(forceScroll = true) }
        }
        val btnCopyLog = Button(this).apply {
            text = "Salin Log"
            setOnClickListener {
                val cm = getSystemService(ClipboardManager::class.java)
                cm.setPrimaryClip(ClipData.newPlainText("LiteVPN Log", LogStore.read(this@MainActivity)))
                Toast.makeText(this@MainActivity, "Log disalin", Toast.LENGTH_SHORT).show()
            }
        }
        val btnClearLog = Button(this).apply {
            text = "Hapus Log"
            setOnClickListener {
                LogStore.clear(this@MainActivity)
                lastLogText = ""
                refreshLog()
            }
        }
        logHeader.addView(btnRefreshLog, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        logHeader.addView(btnCopyLog, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        logHeader.addView(btnClearLog, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        tvLog = TextView(this).apply {
            text = "(belum ada log)"
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#C8D6DE"))
            val lp = (8 * d).toInt()
            setPadding(lp, lp, lp, lp)
        }
        logScroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#11161A"))
            addView(tvLog, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            setOnTouchListener { v, event ->
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE ->
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                        v.parent?.requestDisallowInterceptTouchEvent(false)
                }
                false
            }
        }

        val wrap = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        listOf(
            tvStatus,
            topButtons,
            btnImport,
            label("DNSTT Domain"), etDomain,
            label("DNSTT Pubkey (Hex 64 karakter)"), etPubkey,
            label("Mode Resolver"), spResolverMode,
            label("IP Resolver Manual"), etManualResolver,
            label("DNS QType Preset"), spQtype,
            label("Custom QType (nama atau angka 1-65535)"), etQtype,
            label("Preset RAM / KCP"), spPreset,
            label("VLESS UUID"), etUuid,
            label("WS Path"), etWsPath,
            label("WS Host / SNI"), etWsHost,
            cbTls,
            label("Log Live (otomatis refresh saat layar terbuka)"),
            logHeader
        ).forEach { root.addView(it, wrap) }

        root.addView(logScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (220 * d).toInt()))

        setContentView(ScrollView(this).apply { addView(root) })
        applyModTheme()

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), reqNotif)
        }
    }

    override fun onStart() {
        super.onStart()
        val f = IntentFilter(LiteVpnService.ACTION_STATUS)
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(statusReceiver, f, RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(statusReceiver, f)
        }
        uiHandler.removeCallbacks(refreshTask)
        uiHandler.post(refreshTask)
    }

    override fun onStop() {
        uiHandler.removeCallbacks(refreshTask)
        try { unregisterReceiver(statusReceiver) } catch (_: Throwable) {}
        super.onStop()
    }

    private fun applyQtypeToUi(qtype: String) {
        val norm = qtype.trim().uppercase(Locale.ROOT).ifEmpty { "TXT" }
        val idx = qtypePresets.indexOf(norm)
        ignoreQtypeSpinner = true
        spQtype.setSelection(if (idx >= 0) idx else qtypePresets.indexOf("Custom"))
        etQtype.setText(norm)
    }

    private fun applyProfileToUi(p: TunnelProfile) {
        etDomain.setText(p.domain)
        etPubkey.setText(p.pubkeyHex)
        spResolverMode.setSelection(resolverModes.indexOf(p.resolverMode).coerceAtLeast(0))
        etManualResolver.setText(p.manualResolver)
        applyQtypeToUi(p.normalizedQtype())
        spPreset.setSelection(presets.indexOf(p.preset).coerceAtLeast(1))
        etUuid.setText(p.uuid)
        etWsPath.setText(p.wsPath)
        etWsHost.setText(p.wsHost)
        cbTls.isChecked = p.tls
        etVlessAddress.setText(p.vlessAddress)
        etVlessPort.setText(p.vlessPort.toString())
        etSni.setText(p.sni)
        etPayload.setText(p.payload)
    }

    private fun showImportDialog() {
        val inputBox = EditText(this).apply {
            hint = "Tempel link maxdns://, vless://, dnstt://, JSON, atau teks bot..."
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 5
            maxLines = 10
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Impor Link / Konfigurasi")
            .setView(inputBox)
            .setNeutralButton("Tempel", null)
            .setPositiveButton("Impor") { _, _ ->
                val raw = inputBox.text.toString()
                val res = LinkImporter.importText(raw, currentProfile())
                if (res.error != null) {
                    LogStore.append(this, "IMPORT", "Gagal: ${res.error}")
                    Toast.makeText(this, res.error, Toast.LENGTH_LONG).show()
                } else {
                    applyProfileToUi(res.profile)
                    ProfileStore.save(this, res.profile)
                    val msg = "Diimpor (${res.detectedFormat}): ${res.appliedFields.joinToString(", ")}"
                    LogStore.append(this, "IMPORT", msg)
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
                refreshLog(forceScroll = true)
            }
            .setNegativeButton("Batal", null)
            .create()

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener {
                val cm = getSystemService(ClipboardManager::class.java)
                val txt = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
                if (txt.isNotBlank()) {
                    inputBox.setText(txt)
                    inputBox.setSelection(txt.length)
                } else {
                    Toast.makeText(this, "Clipboard kosong", Toast.LENGTH_SHORT).show()
                }
            }
        }
        dialog.show()
    }

    private fun updateStatusText(msg: String) {
        tvStatus.text = "Status: $msg"
        val lower = msg.lowercase(Locale.ROOT)
        val color = when {
            lower.startsWith("aktif") -> Color.parseColor("#6BE08B")
            lower.contains("menghubungkan") || lower.contains("memutuskan") || lower.contains("membuat") || lower.contains("menjalankan") ->
                Color.parseColor("#F3C969")
            lower.contains("err") || lower.contains("gagal") || lower.contains("crash") || lower.contains("dicabut") ->
                Color.parseColor("#FF7A7A")
            else -> Color.parseColor("#DCE3E8")
        }
        tvStatus.setTextColor(color)
    }

    private fun readSavedStatus() {
        val f = File(filesDir, "vpn_status.txt")
        if (!f.exists()) return
        try {
            val raw = f.readText()
            updateStatusText(raw.substringAfter("|", raw))
        } catch (_: Throwable) {
        }
    }

    private fun refreshLog(forceScroll: Boolean = false) {
        val txt = LogStore.read(this)
        if (txt != lastLogText || forceScroll) {
            val changed = txt != lastLogText
            lastLogText = txt
            tvLog.text = txt
            if (changed || forceScroll) {
                logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
            }
        }
    }

    private fun currentProfile(): TunnelProfile = TunnelProfile(
        domain = etDomain.text.toString().trim(),
        pubkeyHex = etPubkey.text.toString().trim(),
        resolverMode = resolverModes[spResolverMode.selectedItemPosition],
        manualResolver = etManualResolver.text.toString().trim(),
        qtype = etQtype.text.toString().trim().uppercase(Locale.ROOT).ifEmpty { "TXT" },
        preset = presets[spPreset.selectedItemPosition],
        uuid = etUuid.text.toString().trim(),
        wsPath = etWsPath.text.toString().trim(),
        wsHost = etWsHost.text.toString().trim(),
        tls = cbTls.isChecked,
        vlessAddress = etVlessAddress.text.toString().trim(),
        vlessPort = etVlessPort.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 443,
        sni = etSni.text.toString().trim(),
        payload = etPayload.text.toString()
    )

    private fun onStartClicked() {
        val p = currentProfile()
        if (p.domain.isBlank() && p.vlessAddress.isBlank()) {
            Toast.makeText(this, "Isi DNSTT Domain atau VLESS Address", Toast.LENGTH_SHORT).show()
            return
        }
        if (!LinkImporter.isValidPubkey(p.pubkeyHex)) {
            val msg = "Pubkey harus 64 karakter hex (bukan UUID)"
            LogStore.append(this, "UI", msg)
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            refreshLog(forceScroll = true)
            return
        }
        if (!LinkImporter.isValidQtype(p.qtype)) {
            val msg = "QType tidak valid: ${p.qtype} (contoh: TXT, NULL, CNAME, atau 1-65535)"
            LogStore.append(this, "UI", msg)
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            refreshLog(forceScroll = true)
            return
        }
        if (p.uuid.isBlank()) {
            LogStore.append(this, "UI", "Peringatan: VLESS UUID kosong")
        }

        ProfileStore.save(this, p)
        LogStore.append(this, "UI", "Tombol Start VPN ditekan (qtype=${p.normalizedQtype()})")
        val prep = VpnService.prepare(this)
        if (prep != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prep, reqVpn)
        } else {
            launchService(p)
        }
    }

    private fun onStopClicked() {
        LogStore.append(this, "UI", "Tombol Stop VPN ditekan")
        updateStatusText("Memutuskan...")
        try {
            startService(Intent(this, LiteVpnService::class.java).setAction(LiteVpnService.ACTION_STOP))
        } catch (t: Throwable) {
            LogStore.append(this, "UI", "Stop service err: ${t.message}")
            updateStatusText("Gagal stop: ${t.message}")
        }
        refreshLog(forceScroll = true)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == reqVpn && resultCode == RESULT_OK) {
            launchService(currentProfile())
        }
    }

    private fun launchService(p: TunnelProfile) {
        val i = Intent(this, LiteVpnService::class.java)
            .setAction(LiteVpnService.ACTION_START)
            .putExtra(LiteVpnService.EXTRA_DOMAIN, p.domain)
            .putExtra(LiteVpnService.EXTRA_PUBKEY, p.pubkeyHex)
            .putExtra(LiteVpnService.EXTRA_RESOLVER_MODE, p.resolverMode)
            .putExtra(LiteVpnService.EXTRA_MANUAL_RESOLVER, p.manualResolver)
            .putExtra(LiteVpnService.EXTRA_QTYPE, p.normalizedQtype())
            .putExtra(LiteVpnService.EXTRA_PRESET, p.preset)
            .putExtra(LiteVpnService.EXTRA_UUID, p.uuid)
            .putExtra(LiteVpnService.EXTRA_WS_PATH, p.wsPath)
            .putExtra(LiteVpnService.EXTRA_WS_HOST, p.wsHost)
            .putExtra(LiteVpnService.EXTRA_TLS, p.tls)
            .putExtra(LiteVpnService.EXTRA_VLESS_ADDRESS, p.vlessAddress)
            .putExtra(LiteVpnService.EXTRA_VLESS_PORT, p.vlessPort)
            .putExtra(LiteVpnService.EXTRA_SNI, p.sni)
            .putExtra(LiteVpnService.EXTRA_PAYLOAD, p.payload)
        startForegroundService(i)
    }

    private fun applyModTheme() {
        val bgColor = Color.parseColor("#0B1020")
        val cardColor = Color.parseColor("#151D30")
        val strokeColor = Color.parseColor("#2B3A55")
        val startColor = Color.parseColor("#10B981")
        val stopColor = Color.parseColor("#EF4444")
        val importColor = Color.parseColor("#6366F1")
        val accentText = Color.parseColor("#38BDF8")

        window.decorView.setBackgroundColor(bgColor)
        window.statusBarColor = Color.parseColor("#080C18")
        window.navigationBarColor = Color.parseColor("#080C18")

        fun rounded(color: Int, stroke: Int = 0, radius: Float = 24f) = GradientDrawable().apply {
            setColor(color)
            cornerRadius = radius
            if (stroke != 0) setStroke(2, stroke)
        }

        fun styleTree(v: android.view.View) {
            when (v) {
                is android.widget.Button -> {
                    val t = v.text.toString().uppercase()
                    v.isAllCaps = true
                    v.setTextColor(Color.WHITE)
                    v.elevation = 6f
                    when {
                        "START" in t -> v.background = rounded(startColor, Color.parseColor("#34D399"), 28f)
                        "STOP" in t -> v.background = rounded(stopColor, Color.parseColor("#F87171"), 28f)
                        "IMPOR" in t || "IMPORT" in t -> v.background = rounded(importColor, Color.parseColor("#818CF8"), 28f)
                        else -> v.background = rounded(Color.parseColor("#1E293B"), strokeColor, 22f)
                    }
                }
                is EditText -> {
                    v.background = rounded(cardColor, strokeColor, 20f)
                    v.setTextColor(Color.parseColor("#F1F5F9"))
                    v.setHintTextColor(Color.parseColor("#64748B"))
                    v.setPadding(28, 22, 28, 22)
                }
                is CheckBox -> {
                    v.setTextColor(Color.parseColor("#E2E8F0"))
                }
                is android.widget.TextView -> {
                    val t = v.text.toString()
                    if (t.startsWith("Status:")) {
                        v.setTextColor(if ("Terhubung" in t || "Aktif" in t) Color.parseColor("#34D399") else Color.parseColor("#FBBF24"))
                    } else if (t == "LiteVPN") {
                        v.setTextColor(accentText)
                    }
                }
                is android.view.ViewGroup -> {
                    for (i in 0 until v.childCount) styleTree(v.getChildAt(i))
                }
            }
        }
        window.decorView.post { styleTree(window.decorView) }
    }

}
