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
    private lateinit var etProxyHost: EditText
    private lateinit var btnPayloadToggle: TextView
    private lateinit var btnProxyToggle: TextView
    private fun isPayloadToggleOn(): Boolean =
        getSharedPreferences("litevpn_profile", MODE_PRIVATE).getBoolean("payload_toggle_on", true)
    private fun setPayloadToggleOn(on: Boolean) {
        getSharedPreferences("litevpn_profile", MODE_PRIVATE).edit().putBoolean("payload_toggle_on", on).apply()
    }
    private fun isProxyToggleOn(): Boolean =
        getSharedPreferences("litevpn_profile", MODE_PRIVATE).getBoolean("proxy_toggle_on", true)
    private fun setProxyToggleOn(on: Boolean) {
        getSharedPreferences("litevpn_profile", MODE_PRIVATE).edit().putBoolean("proxy_toggle_on", on).apply()
    }
    private lateinit var cardPayload: LinearLayout
    private lateinit var tvPayloadSub: TextView
    private lateinit var cardProxy: LinearLayout
    private lateinit var tvProxySub: TextView
    private var activeTab = "dnstt"
    private var activeProtocol = "vless"
    private var dnsttUuidBuf = ""
    private var dnsttWsPathBuf = ""
    private var dnsttWsHostBuf = ""
    private var xrayUuidBuf = ""
    private var xrayWsPathBuf = ""
    private var xrayWsHostBuf = ""
    private lateinit var btnTabDnstt: android.widget.Button
    private lateinit var btnTabXray: android.widget.Button
    private lateinit var btnTabSsh: android.widget.Button
    private var sshContainer: android.widget.LinearLayout? = null
    private lateinit var etSshHost: android.widget.EditText
    private lateinit var etSshPort: android.widget.EditText
    private lateinit var etSshUser: android.widget.EditText
    private lateinit var etSshPassword: android.widget.EditText
    private lateinit var etSshMode: android.widget.EditText
    private lateinit var etSshSni: android.widget.EditText
    private lateinit var etSshWsHost: android.widget.EditText
    private lateinit var etSshWsPath: android.widget.EditText
    private lateinit var etSshPayload: android.widget.EditText
    private var sshPayloadEnabled: Boolean = true
    private lateinit var etSshProxyHost: android.widget.EditText
    private lateinit var etSshProxyPort: android.widget.EditText
    private lateinit var dnsttContainer: android.widget.LinearLayout
    private lateinit var dnsttExtraContainer: android.widget.LinearLayout
    private lateinit var xrayContainer: android.widget.LinearLayout
    private lateinit var xrayExtraContainer: android.widget.LinearLayout
    private lateinit var cbTls: CheckBox
    private lateinit var tlsBox: LinearLayout
    private lateinit var tvTlsPill: TextView
    private lateinit var sharedVlessContainer: LinearLayout
    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView
    private lateinit var logScroll: ScrollView

    private val resolverModes = listOf("auto", "auto_fallback", "manual")
    private val qtypePresets = listOf("TXT", "HTTPS", "SVCB", "OPENPGPKEY", "TLSA", "SSHFP", "NULL", "CNAME", "A", "AAAA", "MX", "NS", "PTR", "SRV", "SOA", "ANY", "Custom")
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
        actionBar?.hide()

        val d = resources.displayMetrics.density
        val padH = (10 * d).toInt()
        val padV = (8 * d).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padH, padV, padH, padV)
        }

        fun label(text: String) = TextView(this).apply {
            this.text = text
            textSize = 10.5f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding((2 * d).toInt(), (3 * d).toInt(), 0, (1 * d).toInt())
        }

        fun input(hint: String, value: String) = EditText(this).apply {
            this.hint = hint
            setText(value)
            isSingleLine = true
            textSize = 12f
            minimumHeight = 0
            minHeight = 0
        }

        val saved = ProfileStore.load(this)

        tvStatus = TextView(this).apply {
            text = "Status: Terputus"
            textSize = 12.5f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, 0, 0, (4 * d).toInt())
            setOnClickListener { triggerManualPing() }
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
        val btnProfiles = android.widget.Button(this).apply {
            text = "★"
            tag = "profiles_btn"
            setOnClickListener { showProfileManagerDialog() }
        }
        topButtons.addView(btnProfiles, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.45f))
        topButtons.addView(btnStart, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        topButtons.addView(btnStop, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val btnSettings = android.widget.Button(this).apply {
            text = "⚙"
            tag = "settings_btn"
            setOnClickListener { showSettingsDialog() }
        }
        topButtons.addView(btnSettings, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.45f))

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
            setSelection(presets.indexOf(saved.preset).let { if (it >= 0) it else 1 })
        }
        dnsttUuidBuf = saved.uuid
        dnsttWsPathBuf = saved.wsPath
        dnsttWsHostBuf = saved.wsHost
        xrayUuidBuf = saved.vlessUuid
        xrayWsPathBuf = saved.vlessWsPath
        xrayWsHostBuf = saved.vlessWsHost
        etUuid = input("VLESS UUID", saved.uuid)
        etWsPath = input("WS path (mis. /ws)", if (saved.wsPath == "/ws") "" else saved.wsPath)
        etWsHost = input("WS Host / SNI", saved.wsHost)
        cbTls = CheckBox(this).apply {
            text = "Aktifkan TLS (WSS)"
            isChecked = saved.tls
        }
        etVlessAddress = input("VLESS Address (Direct, kosongkan jika DNSTT)", saved.vlessAddress)
        etVlessPort = input("VLESS Port (Direct, default 443)", if (saved.vlessPort == 443) "" else saved.vlessPort.toString())
        etSni = input("SNI (opsional, untuk Direct TLS)", saved.sni)
        etPayload = input("Custom Payload (opsional, mis. GET /ws HTTP/1.1[crlf]...)", saved.payload).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 3
        }
        etProxyHost = input("Proxy Host (opsional, mis. host atau host:port)", saved.proxyHost)
        val vlessSectionHeader = android.widget.TextView(this).apply {
            text = "DIRECT VLESS WS & CUSTOM PAYLOAD"
            tag = "section"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
        }
        val btnUseDirect = android.widget.Button(this).apply {
            text = "Pakai Mode Direct (Kosongkan DNSTT)"
            tag = "mode_btn"
            setOnClickListener {
                etDomain.setText("")
                etPubkey.setText("")
                etVlessAddress.requestFocus()
                android.widget.Toast.makeText(
                    this@MainActivity,
                    "Mode Direct aktif — isi Address, Port, UUID & Payload",
                    android.widget.Toast.LENGTH_SHORT
                ).show()
            }
        }
        etVlessPort.inputType = InputType.TYPE_CLASS_NUMBER
        etPayload.gravity = android.view.Gravity.TOP or android.view.Gravity.START
        etPayload.minLines = 4
        etPayload.typeface = Typeface.MONOSPACE

        val payloadChipRow = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
        }
        fun addChip(title: String, onTap: () -> Unit) {
            val b = android.widget.Button(this).apply {
                text = title
                tag = "chip"
                setOnClickListener { onTap() }
            }
            payloadChipRow.addView(
                b,
                android.widget.LinearLayout.LayoutParams(
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
        }
        fun insertTag(t: String) {
            val start = etPayload.selectionStart.coerceAtLeast(0)
            val end = etPayload.selectionEnd.coerceAtLeast(0)
            etPayload.text.replace(minOf(start, end), maxOf(start, end), t)
        }
        listOf("[host]", "[host_port]", "[proxy_host]", "[proxy_port]", "[proxy]", "[port]", "[sni]", "[path]", "[ua]", "[protocol]", "[netData]", "[raw]", "[crlf]", "[lfcr]", "[split]", "[delay_split]", "[instant_split]", "[ws_key]")
            .forEach { t -> addChip(t) { insertTag(t) } }
        addChip("Template WS") {
            etPayload.setText("GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")
        }
        addChip("Template Split") {
            etPayload.setText("GET / [protocol][crlf]Host: [sni][crlf][crlf][split]GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")
        }
        addChip("Hapus") {
            etPayload.setText("")
        }
        val payloadChipScroll = android.widget.HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            addView(payloadChipRow)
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
                cm.setPrimaryClip(ClipData.newPlainText("JOOS LITE VPN Log", LogStore.read(this@MainActivity)))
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
            textSize = 10.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#C8D6DE"))
            val lp = (7 * d).toInt()
            setPadding(lp, lp, lp, lp)
        }
        logScroll = ScrollView(this).apply {
            background = roundedCard("#0D1321", "#1E293B", 8, 1f)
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
            // btnImport dipindah ke menu Settings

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
            vlessSectionHeader,
            btnUseDirect,
            label("VLESS Address (Direct / Bug Host / IP)"), etVlessAddress,
            label("VLESS Port (Direct)"), etVlessPort,
            label("SNI (TLS / ServerName)"), etSni,
            label("Proxy Host (opsional, host atau host:port)"), etProxyHost,
            label("Custom Payload (Tag Cepat & Multi-Segmen)"), payloadChipScroll, etPayload,
            label("Log Live"),
            logHeader
        ).forEach { root.addView(it, wrap) }

        root.addView(logScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, (240 * d).toInt()))

        val tabRow = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
        }
        btnTabDnstt = android.widget.Button(this).apply {
            text = "DNSTT"
            tag = "tab_dnstt"
            setOnClickListener { switchTab("dnstt") }
        }
        btnTabXray = android.widget.Button(this).apply {
            text = "XRAY / VLESS"
            tag = "tab_xray"
            setOnClickListener { switchTab("xray") }
        }
        btnTabSsh = android.widget.Button(this).apply {
            text = "SSH"
            tag = "tab_ssh"
            setOnClickListener { switchTab("ssh") }
        }
        tabRow.addView(btnTabXray, android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        tabRow.addView(btnTabSsh, android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        tabRow.addView(btnTabDnstt, android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        dnsttContainer = android.widget.LinearLayout(this).apply { orientation = android.widget.LinearLayout.VERTICAL }
        dnsttExtraContainer = android.widget.LinearLayout(this).apply { orientation = android.widget.LinearLayout.VERTICAL }
        xrayContainer = android.widget.LinearLayout(this).apply { orientation = android.widget.LinearLayout.VERTICAL }

        // Pisahkan view milik DNSTT vs XRAY dari root sebelum logHeader/logScroll
        var mode = "top"
        val toMoveDnstt = mutableListOf<View>()
        val toMoveXray = mutableListOf<View>()
        for (i in 0 until root.childCount) {
            val child = root.getChildAt(i)
            val txt = (child as? android.widget.TextView)?.text?.toString() ?: ""
            if (txt.startsWith("DNSTT Domain")) mode = "dnstt"
            else if (txt.startsWith("VLESS UUID") || child.tag == "section") mode = "xray"
            else if (txt.startsWith("Log Live")) mode = "bottom"

            if (mode == "dnstt") toMoveDnstt.add(child)
            else if (mode == "xray") toMoveXray.add(child)
        }
        toMoveDnstt.forEach { root.removeView(it) }
        val dGap = dpPx(6); val usedD = mutableSetOf<View>()
        fun takeD(v: View?): View? = if (v == null || v in usedD || v.parent != null) null else v.also { usedD.add(it) }
        fun findD(pre: String): View? = toMoveDnstt.firstOrNull { (it as? TextView)?.let { tv -> tv !is EditText && tv.text?.toString()?.startsWith(pre) == true } == true }
        fun wrapSp(sp: Spinner): View {
            val dSp = isDarkTheme()
            val spBgHex = if (dSp) "#111827" else "#FFFFFF"
            val spBorderHex = if (dSp) "#243248" else "#CBD5E1"
            val spTextHex = if (dSp) "#F1F5F9" else "#0F172A"
            sp.adapter?.let { oldA ->
                val pos = sp.selectedItemPosition.coerceAtLeast(0); val lst = sp.onItemSelectedListener
                val items = (0 until oldA.count).map { oldA.getItem(it)?.toString() ?: "" }
                sp.onItemSelectedListener = null
                sp.adapter = object : ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
                    override fun getView(i: Int, cv: View?, pr: ViewGroup): View = (super.getView(i, cv, pr) as TextView).apply {
                        textSize = 12f; setTextColor(Color.parseColor(spTextHex)); maxLines = 1
                        ellipsize = android.text.TextUtils.TruncateAt.END
                        setPadding(dpPx(8), 0, dpPx(22), 0); gravity = android.view.Gravity.CENTER_VERTICAL
                    }
                    override fun getDropDownView(i: Int, cv: View?, pr: ViewGroup): View = (super.getDropDownView(i, cv, pr) as TextView).apply {
                        textSize = 12f; setTextColor(Color.parseColor(spTextHex))
                        setBackgroundColor(Color.parseColor(spBgHex)); setPadding(dpPx(12), dpPx(10), dpPx(12), dpPx(10))
                    }
                }
                if (sp === spQtype) ignoreQtypeSpinner = true
                sp.setSelection(pos, false); sp.onItemSelectedListener = lst
            }
            sp.minimumHeight = dpPx(34); sp.setPadding(0, 0, 0, 0); sp.background = null
            sp.setPopupBackgroundDrawable(roundedCard(spBgHex, spBorderHex, 8, 1f))
            return android.widget.FrameLayout(this).apply {
                background = roundedCard(spBgHex, spBorderHex, 8, 1f); minimumHeight = dpPx(34)
                addView(sp, android.widget.FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dpPx(34)))
                addView(TextView(this@MainActivity).apply {
                    text = "▾"; textSize = 11f; setTextColor(Color.parseColor("#64748B"))
                    isClickable = false; isFocusable = false; setPadding(0, 0, dpPx(9), 0); gravity = android.view.Gravity.CENTER_VERTICAL
                }, android.widget.FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT, android.view.Gravity.END or android.view.Gravity.CENTER_VERTICAL))
            }
        }
        fun colD(lbl: View?, fld: View?, w: Float, me: Int = 0) = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, w).apply { rightMargin = me }
            val mw = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            takeD(lbl)?.let { addView(it, mw) }; fld?.let { addView(it, mw) }
        }
        etDomain.hint = "ns.domainmu.example"; etPubkey.hint = "64 karakter hex"
        etManualResolver.hint = "112.215.198.248:53"; etQtype.hint = "TXT / NULL / 10"
        takeD(findD("DNSTT Domain")?.also { (it as? TextView)?.apply { text = "Domain (NS)"; maxLines = 1 } })?.let { dnsttContainer.addView(it) }
        takeD(etDomain)?.let { dnsttContainer.addView(it) }
        takeD(findD("DNSTT Pubkey")?.also { (it as? TextView)?.apply { text = "Pubkey (Hex 64)"; maxLines = 1 } })?.let { dnsttContainer.addView(it) }
        takeD(etPubkey)?.let { dnsttContainer.addView(it) }
        val resolverRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            addView(colD(findD("Mode Resolver")?.also { (it as? TextView)?.maxLines = 1 }, takeD(spResolverMode)?.let { wrapSp(it as Spinner) }, 1f, dGap))
            addView(colD(findD("IP Resolver Manual")?.also { (it as? TextView)?.maxLines = 1 }, takeD(etManualResolver), 1.3f, 0))
        }
        dnsttExtraContainer.addView(resolverRow)
        dnsttExtraContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            addView(colD(findD("DNS QType Preset")?.also { (it as? TextView)?.apply { text = "QType Preset"; maxLines = 1 } }, takeD(spQtype)?.let { wrapSp(it as Spinner) }, 1f, dGap))
            addView(colD(findD("Custom QType")?.also { (it as? TextView)?.apply { text = "Custom QType"; maxLines = 1 } }, takeD(etQtype), 1.3f, 0))
        })
        takeD(findD("Preset RAM")?.also { (it as? TextView)?.maxLines = 1 })?.let { dnsttExtraContainer.addView(it) }
        takeD(spPreset)?.let { dnsttExtraContainer.addView(wrapSp(it as Spinner), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)) }
        toMoveDnstt.forEach { takeD(it)?.let { rem -> dnsttContainer.addView(rem) } }
        toMoveXray.forEach { root.removeView(it) }
        val usedXray = mutableSetOf<View>()
        fun takeView(v: View?): View? {
            if (v == null || v in usedXray || v.parent != null) return null
            usedXray.add(v)
            return v
        }
        fun findXrayText(prefix: String): View? = toMoveXray.firstOrNull { child ->
            val tv = child as? android.widget.TextView
            tv != null && tv !is android.widget.EditText && tv.text?.toString()?.startsWith(prefix) == true
        }
        fun findTlsRow(): View? = toMoveXray.firstOrNull { child ->
            if ((child as? android.widget.TextView)?.text?.toString()?.startsWith("Aktifkan TLS") == true) true
            else if (child is android.view.ViewGroup) {
                (0 until child.childCount).any { j ->
                    (child.getChildAt(j) as? android.widget.TextView)?.text?.toString()?.startsWith("Aktifkan TLS") == true
                }
            } else false
        }
        fun addPair(lbl: View?, field: View?) {
            takeView(lbl)?.let { xrayContainer.addView(it) }
            takeView(field)?.let { xrayContainer.addView(it) }
        }
        fun makeCol(lbl: View?, field: View?, weight: Float, marginEndPx: Int = 0): android.widget.LinearLayout =
            android.widget.LinearLayout(this).apply {
                orientation = android.widget.LinearLayout.VERTICAL
                layoutParams = android.widget.LinearLayout.LayoutParams(
                    0, android.widget.LinearLayout.LayoutParams.WRAP_CONTENT, weight
                ).apply { rightMargin = marginEndPx }
                takeView(lbl)?.let { addView(it) }
                takeView(field)?.let { addView(it) }
            }

        // Sembunyikan banner & tombol mode direct yang redundan di tab Xray
        takeView(findXrayText("DIRECT VLESS"))
        takeView(findXrayText("Pakai Mode Direct"))

        fun makeSectionHeader(title: String, tagName: String? = null): LinearLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dpPx(4); bottomMargin = dpPx(2) }
            addView(TextView(this@MainActivity).apply {
                text = title
                if (tagName != null) tag = tagName
                textSize = 10.5f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#6366F1"))
                setPadding(dpPx(2), dpPx(1), 0, dpPx(2))
            })
            addView(View(this@MainActivity).apply {
                setBackgroundColor(Color.parseColor("#6366F1"))
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dpPx(1))
            })
        }
        val mwFull = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        etVlessAddress.hint = "domain / IP"; etVlessPort.hint = "port"
        etWsHost.hint = "domain host"; etWsPath.hint = "path"; etSni.hint = "otomatis"

        // Section 1: Server Settings (satu kolom rapi)
        xrayContainer.addView(makeSectionHeader("Server Settings"))
        takeView(findXrayText("VLESS Address")?.also { (it as? TextView)?.apply { text = "Server Address"; maxLines = 1 } })?.let { xrayContainer.addView(it, mwFull) }
        takeView(etVlessAddress)?.let { xrayContainer.addView(it, mwFull) }
        takeView(findXrayText("VLESS Port")?.also { (it as? TextView)?.apply { text = "Server Port"; maxLines = 1 } })?.let { xrayContainer.addView(it, mwFull) }
        takeView(etVlessPort)?.let { xrayContainer.addView(it, mwFull) }
        // Section 2: UUID, Host Header, Path (sinkron Xray & DNSTT)
        sharedVlessContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(makeSectionHeader("WS & Backend Settings", "shared_hdr"))
            takeView(findXrayText("VLESS UUID")?.also { (it as? TextView)?.text = "UUID" })?.let { addView(it, mwFull) }
            takeView(etUuid)?.let { addView(it, mwFull) }
            takeView(findXrayText("WS Host")?.also { (it as? TextView)?.apply { text = "Host Header"; maxLines = 1 } })?.let { addView(it, mwFull) }
            takeView(etWsHost)?.let { addView(it, mwFull) }
            takeView(findXrayText("WS Path")?.also { (it as? TextView)?.apply { text = "Path"; maxLines = 1 } })?.let { addView(it, mwFull) }
            takeView(etWsPath)?.let { addView(it, mwFull) }
        }

        // Lanjutan XRAY: Server Name (SNI), TLS / WSS, Payload & Proxy
        xrayExtraContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        takeView(findXrayText("SNI (TLS")?.also { (it as? TextView)?.apply { text = "Server Name (SNI)"; maxLines = 1 } })?.let { xrayExtraContainer.addView(it, mwFull) }
        takeView(etSni)?.let { xrayExtraContainer.addView(it, mwFull) }

        tlsBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER
            minimumHeight = dpPx(32)
            setPadding(dpPx(10), 0, dpPx(10), 0)
            isClickable = true
            isFocusable = true
            setOnClickListener {
                cbTls.isChecked = !cbTls.isChecked
                updateTlsBoxUi()
            }
            takeView(findTlsRow())?.let { v ->
                v.visibility = View.GONE
                addView(v)
            }
            tvTlsPill = TextView(this@MainActivity).apply {
                textSize = 11.5f
                typeface = Typeface.DEFAULT_BOLD
                gravity = android.view.Gravity.CENTER
                maxLines = 1
            }
            addView(tvTlsPill, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        updateTlsBoxUi()
        xrayExtraContainer.addView(label("TLS / WSS").apply { maxLines = 1 }, mwFull)
        xrayExtraContainer.addView(tlsBox, mwFull)

        // Baris kartu Payload & Proxy (ketuk untuk edit)
        takeView(findXrayText("Proxy Host"))
        takeView(etProxyHost)
        takeView(findXrayText("Custom Payload"))
        takeView(payloadChipScroll)
        takeView(etPayload)
        xrayExtraContainer.addView(buildPayloadProxyCards())

        // Sisanya (jika ada) tetap ditambahkan agar tidak hilang
        toMoveXray.forEach { takeView(it)?.let { rem -> xrayContainer.addView(rem) } }

        val logIdx = (0 until root.childCount).firstOrNull { i ->
            ((root.getChildAt(i) as? android.widget.TextView)?.text?.toString() ?: "").startsWith("Log Live")
        }
        val insertAt = logIdx ?: (if (root.childCount > 2) 3 else root.childCount)
        root.addView(tabRow, insertAt)
        root.addView(dnsttContainer, insertAt + 1)
        root.addView(xrayContainer, insertAt + 2)
        root.addView(sharedVlessContainer, insertAt + 3)
        root.addView(xrayExtraContainer, insertAt + 4)
        root.addView(dnsttExtraContainer, insertAt + 5)

        // Default tab mengikuti mode terakhir yang tersimpan
        val initialTab = when {
            saved.activeMode == "xray" -> "xray"
            saved.activeMode == "dnstt" -> "dnstt"
            saved.domain.isBlank() && saved.vlessAddress.isNotBlank() -> "xray"
            else -> "dnstt"
        }
        switchTab(initialTab, persist = false, saveCurrent = false)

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
        val raw = qtype.trim().uppercase(Locale.ROOT).ifEmpty { "TXT" }
        val norm = when (raw) {
            "16", "TYPE16" -> "TXT"
            "44", "TYPE44" -> "SSHFP"
            "52", "TYPE52" -> "TLSA"
            "61", "TYPE61" -> "OPENPGPKEY"
            "64", "TYPE64" -> "SVCB"
            "65", "TYPE65" -> "HTTPS"
            else -> raw
        }
        val idx = qtypePresets.indexOf(norm)
        ignoreQtypeSpinner = true
        spQtype.setSelection(if (idx >= 0) idx else qtypePresets.indexOf("Custom").coerceAtLeast(0))
        etQtype.setText(norm)
    }

    private fun applyProfileToUi(p: TunnelProfile) {
        etDomain.setText(p.domain)
        etPubkey.setText(p.pubkeyHex)
        spResolverMode.setSelection(resolverModes.indexOf(p.resolverMode).coerceAtLeast(0))
        etManualResolver.setText(p.manualResolver)
        applyQtypeToUi(p.normalizedQtype())
        spPreset.setSelection(presets.indexOf(p.preset).let { if (it >= 0) it else 1 })
        dnsttUuidBuf = p.uuid
        dnsttWsPathBuf = p.wsPath
        dnsttWsHostBuf = p.wsHost
        xrayUuidBuf = p.vlessUuid
        xrayWsPathBuf = p.vlessWsPath
        xrayWsHostBuf = p.vlessWsHost
        if (activeTab == "xray") {
            etUuid.setText(xrayUuidBuf)
            etWsPath.setText(xrayWsPathBuf)
            etWsHost.setText(xrayWsHostBuf)
        } else {
            etUuid.setText(dnsttUuidBuf)
            etWsPath.setText(dnsttWsPathBuf)
            etWsHost.setText(dnsttWsHostBuf)
        }
        cbTls.isChecked = p.tls
        updateTlsBoxUi()
        etVlessAddress.setText(p.vlessAddress)
        etVlessPort.setText(if (p.vlessAddress.isBlank() && p.vlessPort == 443) "" else p.vlessPort.toString())
        etSni.setText(p.sni)
        etPayload.setText(p.payload)
        etProxyHost.setText(p.proxyHost)
        activeProtocol = p.normalizedProtocol()
        updatePayloadProxyCards()
    }

    private fun showImportDialog() {
        if (isVpnLocked()) {
            toastLocked()
            return
        }
        val dlgWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dpPx(16), dpPx(8), dpPx(16), 0)
        }
        val inputBox = EditText(this).apply {
            hint = "Tempel link maxdns://, vless://, dnstt://, JSON, atau teks bot..."
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 5
            maxLines = 10
        }
        val cbClearOld = CheckBox(this).apply {
            text = "Kosongkan field lama sebelum impor"
            isChecked = false
            textSize = 12f
        }
        val cbSaveList = CheckBox(this).apply {
            text = "Simpan juga ke daftar Kelola Profil"
            isChecked = true
            textSize = 12f
        }
        dlgWrap.addView(inputBox, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        dlgWrap.addView(cbClearOld, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpPx(6) })
        dlgWrap.addView(cbSaveList, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dpPx(2) })
        val dialog = themedDialog(this)
            .setTitle("Impor Link / Konfigurasi")
            .setView(dlgWrap)
            .setNeutralButton("Tempel", null)
            .setPositiveButton("Impor") { _, _ ->
                val raw = inputBox.text.toString()
                val baseProfile = if (cbClearOld.isChecked) {
                    TunnelProfile(activeMode = activeTab, darkTheme = isDarkTheme())
                } else {
                    currentProfile()
                }
                val res = LinkImporter.importText(raw, baseProfile)
                if (res.error != null) {
                    LogStore.append(this, "IMPORT", "Gagal: ${res.error}")
                    Toast.makeText(this, res.error, Toast.LENGTH_LONG).show()
                } else {
                    val hasDnstt = res.appliedFields.any { it in setOf("domain", "pubkey", "resolver", "qtype") }
                    val hasVless = res.appliedFields.any { it in setOf("vless_address", "vless_port", "sni", "payload") }
                    val fmt = res.detectedFormat.lowercase(Locale.ROOT)
                    val targetTab = when {
                        hasDnstt && !hasVless -> "dnstt"
                        hasVless && !hasDnstt -> "xray"
                        hasDnstt && ("domain" in res.appliedFields || "pubkey" in res.appliedFields) -> "dnstt"
                        ("vless" in fmt || "vmess" in fmt || "trojan" in fmt) && "dnstt" !in fmt && "maxdns" !in fmt && "slowdns" !in fmt -> "xray"
                        "dnstt" in fmt || "maxdns" in fmt || "slowdns" in fmt -> "dnstt"
                        else -> activeTab
                    }
                    val prefs = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
                    val syncedProfile = if (targetTab == "xray") {
                        val isVlessUri = fmt.startsWith("vless") || raw.trim().startsWith("vless://", ignoreCase = true)
                        fun pickXray(field: String, vlessVal: String, baseVlessVal: String, sharedVal: String, baseSharedVal: String): String = when {
                            vlessVal != baseVlessVal -> vlessVal
                            sharedVal != baseSharedVal -> sharedVal
                            isVlessUri -> vlessVal.ifBlank { sharedVal }
                            field in res.appliedFields -> sharedVal
                            else -> vlessVal.ifBlank { sharedVal }
                        }
                        res.profile.copy(
                            uuid = baseProfile.uuid,
                            wsHost = baseProfile.wsHost,
                            wsPath = baseProfile.wsPath,
                            vlessUuid = pickXray("uuid", res.profile.vlessUuid, baseProfile.vlessUuid, res.profile.uuid, baseProfile.uuid),
                            vlessWsHost = pickXray("ws_host", res.profile.vlessWsHost, baseProfile.vlessWsHost, res.profile.wsHost, baseProfile.wsHost),
                            vlessWsPath = pickXray("ws_path", res.profile.vlessWsPath, baseProfile.vlessWsPath, res.profile.wsPath, baseProfile.wsPath)
                        )
                    } else {
                        res.profile
                    }
                    val finalProfile = syncedProfile.copy(
                        activeMode = targetTab,
                        darkTheme = isDarkTheme(),
                        autoPingEnabled = prefs.getBoolean("auto_ping_enabled", true),
                        autoPingIntervalSec = prefs.getInt("auto_ping_interval_sec", prefs.getInt("auto_ping_interval", 30)).coerceIn(5, 300),
                        autoPingHost = (prefs.getString("auto_ping_host", "cp.cloudflare.com") ?: "cp.cloudflare.com").ifBlank { "cp.cloudflare.com" },
                        reconnectDelaySec = prefs.getInt("reconnect_delay", 3).coerceIn(1, 30)
                    )
                    applyProfileToUi(finalProfile)
                    if (cbSaveList.isChecked) {
                        val saved = ProfileStore.addProfile(this, ProfileStore.suggestName(finalProfile), finalProfile)
                        ProfileStore.setActiveProfileId(this, saved.id)
                    } else {
                        ProfileStore.save(this, finalProfile)
                        ProfileStore.setActiveProfileId(this, "")
                    }
                    switchTab(targetTab, persist = true, saveCurrent = false)
                    val msg = "Diimpor (${res.detectedFormat}) -> tab ${targetTab.uppercase(Locale.ROOT)}: ${res.appliedFields.joinToString(", ")}"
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

    private var vpnStarting: Boolean = false

    private fun isVpnLocked(statusMsg: String? = null): Boolean {
        val raw = try { File(filesDir, "vpn_status.txt").readText() } catch (_: Throwable) { "" }
        if (raw.startsWith("1|")) return true
        if (vpnStarting) return true
        val lower = (statusMsg ?: if (::tvStatus.isInitialized) tvStatus.text.toString().substringAfter("Status:", "") else "")
            .trim()
            .lowercase(Locale.ROOT)
        return lower.startsWith("aktif") ||
            lower.contains("memeriksa") ||
            lower.contains("menghubungkan") ||
            lower.contains("memutuskan") ||
            lower.contains("membuat") ||
            lower.contains("menjalankan")
    }

    private fun toastLocked() {
        Toast.makeText(this, "Matikan VPN dulu sebelum mengubah konfigurasi", Toast.LENGTH_SHORT).show()
    }

    private fun applyFormLock(locked: Boolean) {
        val dimAlpha = if (locked) 0.55f else 1f
        fun walk(v: View) {
            if (::cardPayload.isInitialized && v === cardPayload) {
                v.isEnabled = !locked
                v.isClickable = !locked
                v.isFocusable = !locked
                v.alpha = dimAlpha
                return
            }
            if (::cardProxy.isInitialized && v === cardProxy) {
                v.isEnabled = !locked
                v.isClickable = !locked
                v.isFocusable = !locked
                v.alpha = dimAlpha
                return
            }
            if (::tlsBox.isInitialized && v === tlsBox) {
                v.isEnabled = !locked
                v.isClickable = !locked
                v.isFocusable = !locked
                v.alpha = dimAlpha
                if (::cbTls.isInitialized) {
                    cbTls.isEnabled = !locked
                    cbTls.isClickable = !locked
                    cbTls.alpha = 1f
                }
                return
            }
            when (v) {
                is EditText -> {
                    v.isEnabled = !locked
                    v.isFocusable = !locked
                    v.isFocusableInTouchMode = !locked
                    v.isClickable = !locked
                    v.isLongClickable = !locked
                    v.isCursorVisible = !locked
                    if (locked) v.clearFocus()
                    v.alpha = dimAlpha
                }
                is android.widget.Spinner -> {
                    v.isEnabled = !locked
                    v.isClickable = !locked
                    v.isFocusable = !locked
                    v.alpha = dimAlpha
                }
                is CheckBox -> {
                    v.isEnabled = !locked
                    v.isClickable = !locked
                    v.alpha = dimAlpha
                }
                is android.widget.Button -> {
                    val t = v.text.toString().uppercase(Locale.ROOT)
                    val tag = v.tag?.toString()
                    if (tag == "tab_dnstt" || tag == "tab_xray" || tag == "tab_ssh" || (tag != "chip" && tag != "settings_btn" && "START" in t)) {
                        v.isEnabled = !locked
                        v.isClickable = !locked
                        v.alpha = dimAlpha
                    }
                }
                is ViewGroup -> {
                    for (i in 0 until v.childCount) walk(v.getChildAt(i))
                }
            }
        }
        window.decorView.post { walk(window.decorView) }
    }

    private fun updateStatusText(msg: String) {
        tvStatus.text = "Status: $msg"
        val lower = msg.lowercase(Locale.ROOT)
        val raw = try { File(filesDir, "vpn_status.txt").readText() } catch (_: Throwable) { "" }
        if (raw.startsWith("1|")) {
            vpnStarting = false
        } else if (lower.contains("terputus") || lower.contains("gagal") || lower.contains("err") || lower.contains("crash") || lower.contains("dicabut")) {
            vpnStarting = false
        }
        val color = when {
            lower.startsWith("aktif") -> Color.parseColor("#6BE08B")
            lower.contains("menghubungkan") || lower.contains("memutuskan") || lower.contains("membuat") || lower.contains("menjalankan") ->
                Color.parseColor("#F3C969")
            lower.contains("err") || lower.contains("gagal") || lower.contains("crash") || lower.contains("dicabut") ->
                Color.parseColor("#FF7A7A")
            else -> Color.parseColor(if (isDarkTheme()) "#CBD5E1" else "#475569")
        }
        tvStatus.setTextColor(color)
        applyFormLock(isVpnLocked(msg))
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
            val filtered = txt.lineSequence().filterNot { line ->
                val u = line.uppercase(Locale.ROOT)
                ("[WARNING]" in u && ("IS DEPRECATED" in u || "MIGRATE TO XHTTP" in u)) ||
                ("[WARNING]" in u && "CORE: XRAY" in u && "STARTED" in u)
            }.joinToString("\n")
            val sb = android.text.SpannableStringBuilder(filtered)
            var lineStart = 0
            val nLen = filtered.length
            while (lineStart < nLen) {
                val nl = filtered.indexOf('\n', lineStart)
                val lineEnd = if (nl == -1) nLen else nl
                val line = filtered.substring(lineStart, lineEnd)
                val upper = line.uppercase(Locale.ROOT)
                val lineColor = when {
                    "[ERR]" in upper || "GAGAL" in upper || "TIMEOUT" in upper -> "#F87171"
                    "[WARNING]" in upper || "WARN" in upper -> "#FBBF24"
                    "ERROR" in upper -> "#F87171"
                    " OK " in upper || "READY" in upper || "AKTIF" in upper -> "#4ADE80"
                    else -> null
                }
                if (lineColor != null) {
                    sb.setSpan(
                        android.text.style.ForegroundColorSpan(Color.parseColor(lineColor)),
                        lineStart, lineEnd,
                        android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                } else {
                    val tagStart = line.indexOf('[')
                    val tagEnd = if (tagStart >= 0) line.indexOf(']', tagStart) else -1
                    if (tagStart >= 0 && tagEnd > tagStart) {
                        sb.setSpan(
                            android.text.style.ForegroundColorSpan(Color.parseColor("#38BDF8")),
                            lineStart + tagStart, lineStart + tagEnd + 1,
                            android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                        )
                    }
                }
                if (nl == -1) break
                lineStart = nl + 1
            }
            tvLog.text = sb
            if (changed || forceScroll) {
                logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
            }
        }
    }

    private fun currentProfile(): TunnelProfile {
        val prefs = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
        return TunnelProfile(
            domain = etDomain.text.toString().trim(),
            pubkeyHex = etPubkey.text.toString().trim(),
            resolverMode = resolverModes[spResolverMode.selectedItemPosition.coerceIn(0, resolverModes.lastIndex)],
            manualResolver = etManualResolver.text.toString().trim(),
            qtype = etQtype.text.toString().trim().uppercase(Locale.ROOT).ifEmpty { "TXT" },
            preset = presets[spPreset.selectedItemPosition.coerceIn(0, presets.lastIndex)],
            uuid = if (activeTab == "xray") dnsttUuidBuf.trim() else etUuid.text.toString().trim(),
            wsPath = if (activeTab == "xray") dnsttWsPathBuf.trim() else etWsPath.text.toString().trim(),
            wsHost = if (activeTab == "xray") dnsttWsHostBuf.trim() else etWsHost.text.toString().trim(),
            vlessUuid = if (activeTab == "xray") etUuid.text.toString().trim() else xrayUuidBuf.trim(),
            vlessWsPath = if (activeTab == "xray") etWsPath.text.toString().trim() else xrayWsPathBuf.trim(),
            vlessWsHost = if (activeTab == "xray") etWsHost.text.toString().trim() else xrayWsHostBuf.trim(),
            tls = cbTls.isChecked,
            vlessAddress = etVlessAddress.text.toString().trim(),
            vlessPort = etVlessPort.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 443,
            sni = etSni.text.toString().trim(),
            payload = if (isPayloadToggleOn()) etPayload.text.toString() else "",
            proxyHost = if (isProxyToggleOn()) etProxyHost.text.toString().trim() else "",
            autoPingEnabled = prefs.getBoolean("auto_ping_enabled", true),
            autoPingIntervalSec = prefs.getInt("auto_ping_interval_sec", prefs.getInt("auto_ping_interval", 30)).coerceIn(5, 300),
            autoPingHost = (prefs.getString("auto_ping_host", "cp.cloudflare.com") ?: "cp.cloudflare.com").ifBlank { "cp.cloudflare.com" },
            reconnectDelaySec = prefs.getInt("reconnect_delay", 3).coerceIn(1, 30),
            darkTheme = isDarkTheme(),
            activeMode = activeTab,
            sshHost = if (::etSshHost.isInitialized) etSshHost.text.toString().trim() else "",
            sshPort = if (::etSshPort.isInitialized) etSshPort.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 443 else 443,
            sshUser = if (::etSshUser.isInitialized) etSshUser.text.toString().trim() else "",
            sshPassword = if (::etSshPassword.isInitialized) etSshPassword.text.toString() else "",
            sshMode = if (::etSshMode.isInitialized) etSshMode.text.toString().trim().lowercase(Locale.ROOT).ifEmpty { "wss" } else "wss",
            sshSni = if (::etSshSni.isInitialized) etSshSni.text.toString().trim() else "",
            sshWsHost = if (::etSshWsHost.isInitialized) etSshWsHost.text.toString().trim() else "",
            sshWsPath = if (::etSshWsPath.isInitialized) etSshWsPath.text.toString().trim().ifEmpty { "/" } else "/",
            sshPayload = if (sshPayloadEnabled && ::etSshPayload.isInitialized) etSshPayload.text.toString() else "",
            sshProxyHost = if (::etSshProxyHost.isInitialized) etSshProxyHost.text.toString().trim() else "",
            sshProxyPort = if (::etSshProxyPort.isInitialized) etSshProxyPort.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 0 else 0,
            protocol = activeProtocol
        )
    }

    private fun onStartClicked() {
        if (isVpnLocked()) {
            toastLocked()
            return
        }
        val p = currentProfile()
        val isXrayTab = activeTab == "xray"
        val isSshTab = activeTab == "ssh"
        if (isSshTab) {
            if (p.sshHost.isBlank()) {
                Toast.makeText(this, "Isi SSH Host / IP", Toast.LENGTH_SHORT).show()
                return
            }
            if (p.sshUser.isBlank()) {
                Toast.makeText(this, "Isi Username SSH", Toast.LENGTH_SHORT).show()
                return
            }
        } else if (isXrayTab) {
            if (p.vlessAddress.isBlank()) {
                Toast.makeText(this, "Isi VLESS Address", Toast.LENGTH_SHORT).show()
                return
            }
        } else if (p.domain.isBlank() && p.vlessAddress.isBlank()) {
            Toast.makeText(this, "Isi DNSTT Domain atau VLESS Address", Toast.LENGTH_SHORT).show()
            return
        }
        val isDirectVless = isSshTab || isXrayTab || (p.domain.isBlank() && p.vlessAddress.isNotBlank())
        if (!isDirectVless) {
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
        }
        val activeUuid = if (isXrayTab) p.vlessUuid else p.uuid
        if (activeUuid.isBlank()) {
            run { if (activeTab != "ssh") LogStore.append(this, "UI", "Peringatan: VLESS UUID kosong") }
        }

        ProfileStore.save(this, p)
        val startLog = when {
            isSshTab -> "Tombol Start VPN ditekan (mode=ssh/${p.sshMode} ${p.sshHost}:${p.sshPort})"
            isDirectVless -> "Tombol Start VPN ditekan (mode=direct ${p.vlessAddress}:${p.vlessPort} tls=${p.tls})"
            else -> "Tombol Start VPN ditekan (mode=dnstt qtype=${p.normalizedQtype()})"
        }
        LogStore.append(this, "UI", startLog)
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
        vpnStarting = true
        applyFormLock(true)
        val i = Intent(this, LiteVpnService::class.java)
            .setAction(LiteVpnService.ACTION_START)
            .putExtra(LiteVpnService.EXTRA_DOMAIN, if (activeTab == "xray") "" else p.domain)
            .putExtra(LiteVpnService.EXTRA_PUBKEY, if (activeTab == "xray") "" else p.pubkeyHex)
            .putExtra(LiteVpnService.EXTRA_RESOLVER_MODE, p.resolverMode)
            .putExtra(LiteVpnService.EXTRA_MANUAL_RESOLVER, p.manualResolver)
            .putExtra(LiteVpnService.EXTRA_QTYPE, if (activeTab == "xray") "" else p.normalizedQtype())
            .putExtra(LiteVpnService.EXTRA_PRESET, p.preset)
            .putExtra(LiteVpnService.EXTRA_UUID, if (activeTab == "xray") p.vlessUuid else p.uuid)
            .putExtra(LiteVpnService.EXTRA_WS_PATH, if (activeTab == "xray") p.vlessWsPath else p.wsPath)
            .putExtra(LiteVpnService.EXTRA_WS_HOST, if (activeTab == "xray") p.vlessWsHost else p.wsHost)
            .putExtra(LiteVpnService.EXTRA_TLS, if (activeTab == "xray") p.tls else false)
            .putExtra(LiteVpnService.EXTRA_VLESS_ADDRESS, p.vlessAddress)
            .putExtra(LiteVpnService.EXTRA_VLESS_PORT, p.vlessPort)
            .putExtra(LiteVpnService.EXTRA_SNI, p.sni)
            .putExtra(LiteVpnService.EXTRA_PAYLOAD, p.payload)
            .putExtra(LiteVpnService.EXTRA_PROXY_HOST, p.proxyHost)
            .putExtra(LiteVpnService.EXTRA_PROTOCOL, p.normalizedProtocol())
            .putExtra(LiteVpnService.EXTRA_ACTIVE_MODE, activeTab)
            .putExtra(LiteVpnService.EXTRA_SSH_HOST, p.sshHost)
            .putExtra(LiteVpnService.EXTRA_SSH_PORT, p.sshPort)
            .putExtra(LiteVpnService.EXTRA_SSH_USER, p.sshUser)
            .putExtra(LiteVpnService.EXTRA_SSH_PASSWORD, p.sshPassword)
            .putExtra(LiteVpnService.EXTRA_SSH_MODE, p.sshMode)
            .putExtra(LiteVpnService.EXTRA_SSH_SNI, p.sshSni)
            .putExtra(LiteVpnService.EXTRA_SSH_WS_HOST, p.sshWsHost)
            .putExtra(LiteVpnService.EXTRA_SSH_WS_PATH, p.sshWsPath)
            .putExtra(LiteVpnService.EXTRA_SSH_PAYLOAD, p.sshPayload)
            .putExtra(LiteVpnService.EXTRA_SSH_PROXY_HOST, p.sshProxyHost)
            .putExtra(LiteVpnService.EXTRA_SSH_PROXY_PORT, p.sshProxyPort)
        startForegroundService(i)
    }

    private fun triggerManualPing() {
        val statusRaw = try { File(filesDir, "vpn_status.txt").readText() } catch (_: Throwable) { "" }
        if (!statusRaw.startsWith("1|")) {
            Toast.makeText(this, "VPN belum aktif", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            startService(Intent(this, LiteVpnService::class.java).setAction(LiteVpnService.ACTION_PING))
            Toast.makeText(this, "Mengecek ping tunnel...", Toast.LENGTH_SHORT).show()
        } catch (t: Throwable) {
            LogStore.append(this, "UI", "Ping err: ${t.message}")
            Toast.makeText(this, "Gagal ping: ${t.message}", Toast.LENGTH_SHORT).show()
        }
        refreshLog(forceScroll = true)
    }

    private fun showProfileManagerDialog() {
        val ctx = this
        val prefs = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
        fun dp(v: Int): Int = dpPx(v)
        fun showSaveNewProfileDialog() {
            val cur = currentProfile()
            val wrap = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(18), dp(12), dp(18), dp(4))
            }
            val lbl = TextView(ctx).apply {
                text = "Nama akun server (${ProfileStore.summary(cur)})"
                textSize = 12f
                setPadding(0, 0, 0, dp(4))
            }
            val etName = EditText(ctx).apply {
                hint = "mis. Kozel SG TLS"
                setText(ProfileStore.suggestName(cur))
                setSelection(0, text.length)
                isSingleLine = true
            }
            wrap.addView(lbl)
            wrap.addView(etName)
            themedDialog(ctx)
                .setTitle("Simpan Profil Baru")
                .setView(wrap)
                .setPositiveButton("Simpan") { _, _ ->
                    val name = etName.text.toString().trim().ifEmpty { ProfileStore.suggestName(cur) }
                    ProfileStore.addProfile(ctx, name, cur)
                    Toast.makeText(ctx, "Profil ditambahkan: $name", Toast.LENGTH_SHORT).show()
                    showProfileManagerDialog()
                }
                .setNegativeButton("Kembali") { _, _ -> showProfileManagerDialog() }
                .show()
        }

        fun showRenameProfileDialog(sp: SavedProfile) {
            val wrap = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(18), dp(12), dp(18), dp(4))
            }
            val etName = EditText(ctx).apply {
                setText(sp.name)
                setSelection(0, text.length)
                isSingleLine = true
            }
            wrap.addView(etName)
            themedDialog(ctx)
                .setTitle("Ganti Nama Profil")
                .setView(wrap)
                .setPositiveButton("Simpan") { _, _ ->
                    val name = etName.text.toString().trim()
                    if (name.isNotEmpty()) {
                        ProfileStore.renameProfile(ctx, sp.id, name)
                        Toast.makeText(ctx, "Nama diubah: $name", Toast.LENGTH_SHORT).show()
                    }
                    showProfileManagerDialog()
                }
                .setNegativeButton("Kembali") { _, _ -> showProfileManagerDialog() }
                .show()
        }

        fun showProfileItemActions(sp: SavedProfile) {
            val actions = arrayOf(
                "Muat ke Form",
                "Simpan / Timpa dengan Form Saat Ini",
                "Ganti Nama",
                "Hapus"
            )
            themedDialog(ctx)
                .setTitle(sp.name)
                .setItems(actions) { _, which ->
                    when (which) {
                        0 -> {
                            if (isVpnLocked()) {
                                toastLocked()
                                return@setItems
                            }
                            val targetTab = when {
                                sp.profile.activeMode == "xray" -> "xray"
                                sp.profile.activeMode == "dnstt" -> "dnstt"
                                sp.profile.domain.isBlank() && sp.profile.vlessAddress.isNotBlank() -> "xray"
                                else -> "dnstt"
                            }
                            val loaded = sp.profile.copy(
                                activeMode = targetTab,
                                darkTheme = isDarkTheme(),
                                autoPingEnabled = prefs.getBoolean("auto_ping_enabled", true),
                                autoPingIntervalSec = prefs.getInt("auto_ping_interval_sec", prefs.getInt("auto_ping_interval", 30)).coerceIn(5, 300),
                                autoPingHost = (prefs.getString("auto_ping_host", "cp.cloudflare.com") ?: "cp.cloudflare.com").ifBlank { "cp.cloudflare.com" },
                                reconnectDelaySec = prefs.getInt("reconnect_delay", 3).coerceIn(1, 30)
                            )
                            applyProfileToUi(loaded)
                            ProfileStore.save(ctx, loaded)
                            ProfileStore.setActiveProfileId(ctx, sp.id)
                            switchTab(targetTab, persist = false, saveCurrent = false)
                            Toast.makeText(ctx, "Profil dimuat: ${sp.name}", Toast.LENGTH_SHORT).show()
                        }
                        1 -> {
                            val cur = currentProfile()
                            ProfileStore.updateProfile(ctx, sp.id, sp.name, cur)
                            ProfileStore.setActiveProfileId(ctx, sp.id)
                            ProfileStore.save(ctx, cur)
                            Toast.makeText(ctx, "Profil diperbarui: ${sp.name}", Toast.LENGTH_SHORT).show()
                            showProfileManagerDialog()
                        }
                        2 -> showRenameProfileDialog(sp)
                        3 -> {
                            themedDialog(ctx)
                                .setTitle("Hapus Profil")
                                .setMessage("Hapus akun \"${sp.name}\"?")
                                .setPositiveButton("Hapus") { _, _ ->
                                    ProfileStore.deleteProfile(ctx, sp.id)
                                    Toast.makeText(ctx, "Profil dihapus", Toast.LENGTH_SHORT).show()
                                    showProfileManagerDialog()
                                }
                                .setNegativeButton("Batal") { _, _ -> showProfileManagerDialog() }
                                .show()
                        }
                    }
                }
                .setNegativeButton("Kembali") { _, _ -> showProfileManagerDialog() }
                .show()
        }

        val list = ProfileStore.listProfiles(ctx)
        val activeId = ProfileStore.getActiveProfileId(ctx)
        val builder = themedDialog(ctx)
            .setTitle("Kelola Profil (${list.size})")

        if (list.isEmpty()) {
            builder.setMessage("Belum ada akun server tersimpan. Tekan \"+ Simpan\" untuk menambahkan konfigurasi di form.")
        } else {
            val adapter = object : android.widget.ArrayAdapter<SavedProfile>(
                ctx,
                android.R.layout.simple_list_item_2,
                android.R.id.text1,
                list
            ) {
                override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                    val v = convertView ?: android.view.LayoutInflater.from(parent.context)
                        .inflate(android.R.layout.simple_list_item_2, parent, false)
                    val item = list[position]
                    val isActive = item.id == activeId
                    val tv1 = v.findViewById<TextView>(android.R.id.text1)
                    val tv2 = v.findViewById<TextView>(android.R.id.text2)
                    tv1.text = if (isActive) "● ${item.name} (aktif)" else "○ ${item.name}"
                    tv1.typeface = if (isActive) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                    tv2.text = ProfileStore.summary(item.profile)
                    return v
                }
            }
            builder.setAdapter(adapter) { _, which ->
                list.getOrNull(which)?.let { showProfileItemActions(it) }
            }
        }

        builder
            .setPositiveButton("+ Simpan") { _, _ -> showSaveNewProfileDialog() }
            .setNeutralButton("Aksi") { _, _ ->
                val extras = arrayOf(
                    "Kosongkan Form (Akun Baru)",
                    "Impor Link ke Daftar"
                )
                themedDialog(ctx)
                    .setTitle("Aksi Profil")
                    .setItems(extras) { _, which ->
                        when (which) {
                            0 -> {
                                if (isVpnLocked()) {
                                    toastLocked()
                                    return@setItems
                                }
                                val fresh = TunnelProfile(
                                    activeMode = activeTab,
                                    darkTheme = isDarkTheme(),
                                    autoPingEnabled = prefs.getBoolean("auto_ping_enabled", true),
                                    autoPingIntervalSec = prefs.getInt("auto_ping_interval_sec", prefs.getInt("auto_ping_interval", 30)).coerceIn(5, 300),
                                    autoPingHost = (prefs.getString("auto_ping_host", "cp.cloudflare.com") ?: "cp.cloudflare.com").ifBlank { "cp.cloudflare.com" },
                                    reconnectDelaySec = prefs.getInt("reconnect_delay", 3).coerceIn(1, 30)
                                )
                                applyProfileToUi(fresh)
                                ProfileStore.setActiveProfileId(ctx, "")
                                Toast.makeText(ctx, "Form dikosongkan untuk akun baru", Toast.LENGTH_SHORT).show()
                            }
                            1 -> showImportDialog()
                        }
                    }
                    .setNegativeButton("Kembali") { _, _ -> showProfileManagerDialog() }
                    .show()
            }
            .setNegativeButton("Tutup", null)
            .show()
    }

    private fun showSettingsDialog() {
        val ctx = this
        val dp = { v: Int ->
            android.util.TypedValue.applyDimension(
                android.util.TypedValue.COMPLEX_UNIT_DIP,
                v.toFloat(),
                ctx.resources.displayMetrics
            ).toInt()
        }
        val dialog = android.app.Dialog(ctx)
        dialog.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        dialog.window?.apply {
            setBackgroundDrawable(android.graphics.drawable.ColorDrawable(Color.TRANSPARENT))
            setGravity(android.view.Gravity.START or android.view.Gravity.TOP)
            setLayout((ctx.resources.displayMetrics.widthPixels * 0.78f).toInt(), ViewGroup.LayoutParams.MATCH_PARENT)
            setDimAmount(0.45f)
        }

        val root = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(10))
            background = android.graphics.drawable.GradientDrawable().apply {
                val dTheme = isDarkTheme()
                setColor(Color.parseColor(if (dTheme) "#0F172A" else "#FFFFFF"))
                cornerRadii = floatArrayOf(0f, 0f, dp(16).toFloat(), dp(16).toFloat(), dp(16).toFloat(), dp(16).toFloat(), 0f, 0f)
                setStroke(dp(1), Color.parseColor(if (dTheme) "#243248" else "#CBD5E1"))
            }
        }

        val dTheme = isDarkTheme()
        root.addView(android.widget.TextView(ctx).apply {
            text = "Pengaturan JOOS LITE VPN"
            setTextColor(Color.parseColor(if (dTheme) "#F1F5F9" else "#0F172A"))
            textSize = 17f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
        })
        root.addView(android.widget.TextView(ctx).apply {
            text = "Kelola konfigurasi, jaringan & reset"
            setTextColor(Color.parseColor(if (dTheme) "#94A3B8" else "#475569"))
            textSize = 11.5f
            setPadding(0, dp(1), 0, dp(4))
        })

        val scroll = android.widget.ScrollView(ctx).apply {
            isVerticalScrollBarEnabled = false
        }
        val listWrap = android.widget.LinearLayout(ctx).apply {
            orientation = android.widget.LinearLayout.VERTICAL
        }

        fun blendColor(baseHex: String, accentHex: String, ratio: Float): Int {
            val base = Color.parseColor(baseHex)
            val acc = Color.parseColor(accentHex)
            val r = (Color.red(base) * (1f - ratio) + Color.red(acc) * ratio).toInt().coerceIn(0, 255)
            val g = (Color.green(base) * (1f - ratio) + Color.green(acc) * ratio).toInt().coerceIn(0, 255)
            val b = (Color.blue(base) * (1f - ratio) + Color.blue(acc) * ratio).toInt().coerceIn(0, 255)
            return Color.rgb(r, g, b)
        }

        var gridRow: android.widget.LinearLayout? = null
        var gridCount = 0

        fun addSection(label: String) {
            gridRow = null
            gridCount = 0
            listWrap.addView(android.widget.TextView(ctx).apply {
                text = label
                setTextColor(Color.parseColor(if (dTheme) "#64748B" else "#475569"))
                textSize = 9.5f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                setPadding(dp(2), dp(4), 0, dp(2))
            })
        }

        fun addItem(
            title: String,
            desc: String,
            accentHex: String = "#2B3A55",
            titleHex: String = "#E2E8F0",
            bgHex: String = "#151D30",
            onClick: () -> Unit
        ) {
            val isDanger = bgHex != "#151D30"
            val effectiveAccent = when {
                isDanger -> if (dTheme) "#EF4444" else "#DC2626"
                !dTheme && accentHex == "#2B3A55" -> "#64748B"
                else -> accentHex
            }
            val cardBgColor = if (dTheme) {
                blendColor("#0F172A", effectiveAccent, if (isDanger) 0.24f else 0.16f)
            } else {
                blendColor("#FFFFFF", effectiveAccent, if (isDanger) 0.10f else 0.08f)
            }
            val cardTitleColor = when {
                dTheme && isDanger -> Color.parseColor("#FCA5A5")
                dTheme -> Color.parseColor(if (titleHex == "#E2E8F0") "#F1F5F9" else titleHex)
                isDanger -> Color.parseColor("#991B1B")
                else -> blendColor("#0F172A", effectiveAccent, 0.35f)
            }
            val cardDescColor = when {
                dTheme -> Color.parseColor("#CBD5E1")
                isDanger -> Color.parseColor("#7F1D1D")
                else -> Color.parseColor("#334155")
            }

            val isFirstCol = (gridRow == null || gridCount >= 2)
            if (isFirstCol) {
                val row = android.widget.LinearLayout(ctx).apply {
                    orientation = android.widget.LinearLayout.HORIZONTAL
                    weightSum = 2f
                    layoutParams = android.widget.LinearLayout.LayoutParams(
                        android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                        android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply {
                        bottomMargin = dp(4)
                    }
                }
                listWrap.addView(row)
                gridRow = row
                gridCount = 0
            }

            val card = android.widget.LinearLayout(ctx).apply {
                orientation = android.widget.LinearLayout.VERTICAL
                setPadding(dp(8), dp(6), dp(8), dp(6))
                isClickable = true
                isFocusable = true
                background = android.graphics.drawable.GradientDrawable().apply {
                    setColor(cardBgColor)
                    cornerRadius = dp(9).toFloat()
                    setStroke(dp(1), Color.parseColor(effectiveAccent))
                }
                layoutParams = android.widget.LinearLayout.LayoutParams(
                    0,
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    1f
                ).apply {
                    if (gridCount == 0) rightMargin = dp(2) else leftMargin = dp(2)
                }
                setOnClickListener {
                    dialog.dismiss()
                    onClick()
                }
            }
            card.addView(android.widget.TextView(ctx).apply {
                text = title
                setTextColor(cardTitleColor)
                textSize = 11.5f
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                typeface = android.graphics.Typeface.DEFAULT_BOLD
            })
            card.addView(android.widget.TextView(ctx).apply {
                text = desc
                setTextColor(cardDescColor)
                textSize = 9.5f
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                setPadding(0, dp(1), 0, 0)
            })
            gridRow?.addView(card)
            gridCount++
        }

        // Tombol Tema silinder (pill) di bagian atas
        val themeRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.START
            setPadding(0, 0, 0, dp(6))
        }
        val btnThemePill = TextView(ctx).apply {
            text = if (isDarkTheme()) "☀  Mode Malam" else "🌙  Mode Siang"
            textSize = 11.5f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(if (isDarkTheme()) Color.parseColor("#E2E8F0") else Color.parseColor("#0F172A"))
            setPadding(dp(14), dp(6), dp(14), dp(6))
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(if (isDarkTheme()) Color.parseColor("#1E293B") else Color.parseColor("#EEF2FF"))
                cornerRadius = dp(999).toFloat()
                setStroke(dp(1), Color.parseColor("#6366F1"))
            }
            setOnClickListener {
                dialog.dismiss()
                toggleTheme()
            }
        }
        themeRow.addView(btnThemePill)
        listWrap.addView(themeRow)

        addSection("Konfigurasi")
        addItem(
            "Impor Link",
            "VLESS, Xray, DNSTT, atau JSON ke form aktif",
            accentHex = "#6366F1"
        ) { showImportDialog() }
        addItem(
            title = "Export / Bagikan Config",
            desc = "Salin link dnstt://, vless://, Base64, atau bagikan JSON",
            accentHex = "#10B981",
            titleHex = "#34D399"
        ) { showExportDialog() }

        fun showInfoDialog() {
            val infoDlg = android.app.Dialog(ctx)
            infoDlg.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
            infoDlg.window?.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(Color.TRANSPARENT))
            val box = android.widget.LinearLayout(ctx).apply {
                orientation = android.widget.LinearLayout.VERTICAL
                setPadding(dp(18), dp(18), dp(18), dp(16))
                background = android.graphics.drawable.GradientDrawable().apply {
                    setColor(Color.parseColor("#0F172A"))
                    cornerRadius = dp(18).toFloat()
                    setStroke(dp(1), Color.parseColor("#2B3A55"))
                }
            }
            box.addView(android.widget.TextView(ctx).apply {
                text = "JOOS LITE VPN"
                setTextColor(Color.parseColor("#F1F5F9"))
                textSize = 17f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
            })
            box.addView(android.widget.TextView(ctx).apply {
                text = "Engine: DNSTT + Direct VLESS WS\nFitur: Custom Payload, Auto-Reconnect, UI Minimalis"
                setTextColor(Color.parseColor("#CBD5E1"))
                textSize = 13f
                setPadding(0, dp(10), 0, dp(16))
                setLineSpacing(dp(3).toFloat(), 1.0f)
            })
            box.addView(android.widget.TextView(ctx).apply {
                text = "Tutup"
                gravity = android.view.Gravity.CENTER
                setTextColor(Color.WHITE)
                textSize = 13.5f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                setPadding(0, dp(10), 0, dp(10))
                background = android.graphics.drawable.GradientDrawable().apply {
                    setColor(Color.parseColor("#6366F1"))
                    cornerRadius = dp(10).toFloat()
                }
                setOnClickListener { infoDlg.dismiss() }
            })
            infoDlg.setContentView(box)
            infoDlg.show()
            infoDlg.window?.setLayout(
                (ctx.resources.displayMetrics.widthPixels * 0.86f).toInt(),
                android.view.ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }

        val prefs = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
        val autoPingOn = prefs.getBoolean("auto_ping_enabled", true)
        var adblockOn = prefs.getBoolean("adblock_enabled", false)
        val currentNet = (prefs.getString("xray_network", "ws") ?: "ws").trim().lowercase(Locale.ROOT)
        val bypassCount = (prefs.getString("bypass_apps", "") ?: "")
            .split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }.distinct().size
        val autoPingSec = prefs.getInt("auto_ping_interval_sec", 30)
        val customTimeoutSec = prefs.getInt("custom_timeout_sec", 20)

        fun showAutoPingDialog() {
            val wrap = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(18), dp(12), dp(18), dp(4))
            }
            val cbAuto = CheckBox(ctx).apply {
                text = "Aktifkan Auto Ping berkala"
                isChecked = prefs.getBoolean("auto_ping_enabled", true)
            }
            val lblInt = TextView(ctx).apply {
                text = "Interval Auto Ping (detik, 5 - 300)"
                textSize = 12f
                setPadding(0, dp(10), 0, dp(4))
            }
            val etInt = EditText(ctx).apply {
                inputType = InputType.TYPE_CLASS_NUMBER
                setText(prefs.getInt("auto_ping_interval_sec", 30).toString())
                setSelection(text.length)
            }
            val lblTo = TextView(ctx).apply {
                text = "Batas timeout koneksi / ping (detik, 3 - 120)"
                textSize = 12f
                setPadding(0, dp(10), 0, dp(4))
            }
            val etTo = EditText(ctx).apply {
                inputType = InputType.TYPE_CLASS_NUMBER
                setText(prefs.getInt("custom_timeout_sec", 20).toString())
                setSelection(text.length)
            }
            wrap.addView(cbAuto)
            wrap.addView(lblInt)
            wrap.addView(etInt)
            wrap.addView(lblTo)
            wrap.addView(etTo)
            themedDialog(ctx)
                .setTitle("Auto Ping & Timeout")
                .setView(wrap)
                .setNeutralButton("Ping Sekarang") { _, _ -> triggerManualPing() }
                .setPositiveButton("Simpan") { _, _ ->
                    val sec = etInt.text.toString().trim().toIntOrNull()?.coerceIn(5, 300) ?: 30
                    val toSec = etTo.text.toString().trim().toIntOrNull()?.coerceIn(3, 120) ?: 20
                    prefs.edit()
                        .putBoolean("auto_ping_enabled", cbAuto.isChecked)
                        .putInt("auto_ping_interval_sec", sec)
                        .putInt("auto_ping_interval", sec)
                        .putInt("custom_timeout_sec", toSec)
                        .apply()
                    val st = if (cbAuto.isChecked) "ON (${sec}s)" else "OFF"
                    Toast.makeText(ctx, "Auto Ping: $st • Timeout: ${toSec}s", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Batal", null)
                .show()
        }


        fun showTimeoutDialog() {
            val wrap = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(18), dp(12), dp(18), dp(4))
            }
            val lbl = TextView(ctx).apply {
                text = "Batas timeout koneksi / ping (detik, 3 - 120)"
                textSize = 12f
                setPadding(0, 0, 0, dp(4))
            }
            val etTo = EditText(ctx).apply {
                inputType = InputType.TYPE_CLASS_NUMBER
                setText(prefs.getInt("custom_timeout_sec", 20).toString())
                setSelection(text.length)
            }
            wrap.addView(lbl)
            wrap.addView(etTo)
            themedDialog(ctx)
                .setTitle("Timeout Kustom")
                .setView(wrap)
                .setPositiveButton("Simpan") { _, _ ->
                    val sec = etTo.text.toString().trim().toIntOrNull()?.coerceIn(3, 120) ?: 20
                    prefs.edit().putInt("custom_timeout_sec", sec).apply()
                    Toast.makeText(ctx, "Timeout disimpan: ${sec} detik", Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Batal", null)
                .show()
        }

        addSection("UMUM")
        addItem(
            "Auto Ping & Timeout",
            if (autoPingOn) "Ping ${autoPingSec}s • Timeout ${customTimeoutSec}s" else "Ping OFF • Timeout ${customTimeoutSec}s",
            accentHex = "#06B6D4"
        ) { showAutoPingDialog() }
        addItem(
            "Transport Xray",
            "Aktif: ${(if (currentNet in setOf("ws", "httpupgrade")) currentNet else "ws").uppercase(Locale.ROOT)} • ketuk untuk ganti (WS / HTTPUpgrade)",
            accentHex = "#8B5CF6"
        ) {
            val opts = arrayOf("ws", "httpupgrade")
            val labels = arrayOf("WebSocket (WS) - default", "HTTPUpgrade (ringan)")
            val curIdx = opts.indexOf(currentNet).coerceAtLeast(0)
            themedDialog(ctx)
                .setTitle("Transport Xray")
                .setSingleChoiceItems(labels, curIdx) { d, which ->
                    val picked = opts[which]
                    prefs.edit().putString("xray_network", picked).apply()
                    Toast.makeText(ctx, "Transport: ${picked.uppercase(Locale.ROOT)} (restart VPN untuk menerapkan)", Toast.LENGTH_SHORT).show()
                    d.dismiss()
                    dialog.dismiss()
                    showSettingsDialog()
                }
                .setNegativeButton("Batal", null)
                .show()
        }
        addItem(
            "AdBlock Iklan",
            if (adblockOn) "Aktif • blokir domain iklan/tracker ringan" else "Nonaktif • ketuk untuk mengaktifkan",
            accentHex = "#10B981"
        ) {
            adblockOn = !adblockOn
            prefs.edit().putBoolean("adblock_enabled", adblockOn).apply()
            Toast.makeText(
                ctx,
                if (adblockOn) "AdBlock Iklan: ON (restart VPN untuk menerapkan)" else "AdBlock Iklan: OFF (restart VPN untuk menerapkan)",
                Toast.LENGTH_SHORT
            ).show()
            dialog.dismiss()
            showSettingsDialog()
        }
        addItem(
            "Bypass Aplikasi",
            if (bypassCount > 0) "$bypassCount aplikasi dilewatkan dari VPN" else "Nonaktif • semua aplikasi lewat VPN",
            accentHex = "#F59E0B"
        ) {
            val pmApp = ctx.packageManager
            val savedSet = (prefs.getString("bypass_apps", "") ?: "")
                .split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }.toMutableSet()
            val apps = pmApp.getInstalledApplications(0)
                .filter { it.packageName != ctx.packageName && pmApp.getLaunchIntentForPackage(it.packageName) != null }
                .map { pmApp.getApplicationLabel(it).toString() to it.packageName }
                .sortedBy { it.first.lowercase(Locale.ROOT) }
            if (apps.isEmpty()) {
                Toast.makeText(ctx, "Tidak ada aplikasi ditemukan", Toast.LENGTH_SHORT).show()
                return@addItem
            }
            val labels = apps.map { "${it.first}\n${it.second}" }.toTypedArray()
            val checked = BooleanArray(apps.size) { i -> savedSet.contains(apps[i].second) }
            themedDialog(ctx)
                .setTitle("Bypass Aplikasi (Split Tunnel)")
                .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                    checked[which] = isChecked
                }
                .setNeutralButton("Reset") { _, _ ->
                    prefs.edit().remove("bypass_apps").apply()
                    Toast.makeText(ctx, "Bypass direset (restart VPN untuk menerapkan)", Toast.LENGTH_SHORT).show()
                    dialog.dismiss()
                    showSettingsDialog()
                }
                .setPositiveButton("Simpan") { _, _ ->
                    val picked = apps.indices.filter { checked[it] }.map { apps[it].second }
                    prefs.edit().putString("bypass_apps", picked.joinToString(",")).apply()
                    Toast.makeText(ctx, "Bypass disimpan: ${picked.size} app (restart VPN)", Toast.LENGTH_SHORT).show()
                    dialog.dismiss()
                    showSettingsDialog()
                }
                .setNegativeButton("Batal", null)
                .show()
        }
        addSection("RESET")
        addItem(
            "Bersihkan Input Xray / VLESS",
            "Kosongkan host, UUID, WS, SNI, payload, TLS",
            accentHex = "#7F1D1D",
            titleHex = "#FCA5A5",
            bgHex = "#1E141A"
        ) {
            if (isVpnLocked()) {
                toastLocked()
                return@addItem
            }
            etVlessAddress.setText("")
            etVlessPort.setText("")
            etUuid.setText("")
            etWsPath.setText("")
            etWsHost.setText("")
            etSni.setText("")
            etProxyHost.setText("")
            etPayload.setText("")
            updatePayloadProxyCards()
            cbTls.isChecked = false
            updateTlsBoxUi()
            Toast.makeText(ctx, "Input Xray / VLESS dibersihkan", Toast.LENGTH_SHORT).show()
        }
        addItem(
            "Bersihkan Input DNSTT",
            "Kosongkan domain, pubkey, backend, resolver & qtype",
            accentHex = "#7F1D1D",
            titleHex = "#FCA5A5",
            bgHex = "#1E141A"
        ) {
            if (isVpnLocked()) {
                toastLocked()
                return@addItem
            }
            etDomain.setText("")
            etPubkey.setText("")
            etUuid.setText("")
            etWsHost.setText("")
            etWsPath.setText("")
            etManualResolver.setText("")
            spResolverMode.setSelection(resolverModes.indexOf("auto").coerceAtLeast(0))
            applyQtypeToUi("TXT")
            Toast.makeText(ctx, "Input DNSTT dibersihkan", Toast.LENGTH_SHORT).show()
        }

        addSection("TOOLS")
            val autoAirplaneOn = prefs.getBoolean("auto_airplane_3x", false)
            val a11yReady = AirplaneAccessibilityService.isEnabled()
            addItem(
                "Mode Pesawat Otomatis",
                when {
                    !a11yReady -> "Izin Aksesibilitas belum aktif • ketuk untuk atur"
                    autoAirplaneOn -> "Aktif (otomatis saat 3x ping timeout)"
                    else -> "Nonaktif • ketuk untuk aktifkan"
                },
                accentHex = "#F59E0B"
            ) {
                if (!AirplaneAccessibilityService.isEnabled()) {
                    startActivity(android.content.Intent(android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    Toast.makeText(ctx, "Aktifkan LiteVPN di menu Aksesibilitas", Toast.LENGTH_LONG).show()
                } else {
                    val next = !prefs.getBoolean("auto_airplane_3x", false)
                    prefs.edit().putBoolean("auto_airplane_3x", next).apply()
                    Toast.makeText(ctx, if (next) "Mode Pesawat 3x timeout: ON" else "Mode Pesawat 3x timeout: OFF", Toast.LENGTH_SHORT).show()
                    dialog.dismiss()
                    showSettingsDialog()
                }
            }
            addItem(
                "Scan IP Hunter",
                "Cek prefix IP seluler & pemicu refresh IP",
                accentHex = "#0EA5E9"
            ) {
                val wrap = LinearLayout(ctx).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(18), dp(12), dp(18), dp(4))
                }
                val etPrefix = EditText(ctx).apply {
                    hint = "Contoh: 10.12, 100.64"
                    setText(prefs.getString("ip_hunter_prefix", "") ?: "")
                }
                val tvResult = TextView(ctx).apply {
                    text = "IP aktif: " + getLocalMobileIps().ifEmpty { listOf("tidak terdeteksi") }.joinToString(", ")
                    textSize = 12f
                    setPadding(0, dp(8), 0, 0)
                }
                wrap.addView(etPrefix)
                wrap.addView(tvResult)
                android.app.AlertDialog.Builder(ctx)
                    .setTitle("Scan IP Hunter")
                    .setView(wrap)
                    .setPositiveButton("Cek IP") { _, _ ->
                        val raw = etPrefix.text.toString().trim()
                        prefs.edit().putString("ip_hunter_prefix", raw).apply()
                        val prefixes = raw.split(",", " ").map { it.trim() }.filter { it.isNotEmpty() }
                        val ips = getLocalMobileIps()
                        val hit = ips.firstOrNull { ip -> prefixes.any { ip.startsWith(it) } }
                        val msg = when {
                            ips.isEmpty() -> "IP seluler tidak ditemukan"
                            hit != null -> "MATCH: $hit"
                            else -> "Belum cocok (IP: ${ips.joinToString(", ")})"
                        }
                        Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
                    }
                    .setNeutralButton("Mode Pesawat") { _, _ ->
                        if (!AirplaneAccessibilityService.triggerToggle(4000L)) {
                            startActivity(android.content.Intent(android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS))
                            Toast.makeText(ctx, "Aktifkan Aksesibilitas dulu", Toast.LENGTH_SHORT).show()
                        } else {
                            Toast.makeText(ctx, "Menjalankan toggle mode pesawat...", Toast.LENGTH_SHORT).show()
                        }
                    }
                    .setNegativeButton("Tutup", null)
                    .show()
            }
            addItem(
                "Response Checker",
                "Cek HTTP/Bug/SNI/WS & DNS Resolver (DNSTT)",
                accentHex = "#10B981"
            ) {
                ResponseChecker.show(ctx)
            }
            addSection("LAINNYA")
        addItem(
            "Info Versi & Fitur",
            "Detail engine dan fitur JOOS LITE VPN"
        ) { showInfoDialog() }

        scroll.addView(listWrap)
        root.addView(
            scroll,
            android.widget.LinearLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                android.view.ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        val maxScrollH = (ctx.resources.displayMetrics.heightPixels * 0.62f).toInt()
        listWrap.measure(
            android.view.View.MeasureSpec.makeMeasureSpec(
                (ctx.resources.displayMetrics.widthPixels * 0.90f).toInt() - dp(36),
                android.view.View.MeasureSpec.AT_MOST
            ),
            android.view.View.MeasureSpec.makeMeasureSpec(0, android.view.View.MeasureSpec.UNSPECIFIED)
        )
        if (listWrap.measuredHeight > maxScrollH) {
            scroll.layoutParams.height = maxScrollH
        }

        root.addView(android.widget.TextView(ctx).apply {
            text = "Tutup"
            gravity = android.view.Gravity.CENTER
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 14f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setPadding(0, dp(11), 0, dp(11))
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(Color.parseColor("#1E293B"))
                cornerRadius = dp(12).toFloat()
                setStroke(dp(1), Color.parseColor("#334155"))
            }
            layoutParams = android.widget.LinearLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                android.view.ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(10)
            }
            setOnClickListener { dialog.dismiss() }
        })

        dialog.setContentView(root)
        dialog.show()
        dialog.window?.setLayout(
            (ctx.resources.displayMetrics.widthPixels * 0.90f).toInt(),
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT
        )
    }

    private fun dpPx(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun roundedCard(
        fillHex: String,
        strokeHex: String,
        radiusDp: Int,
        strokeDp: Float = 1f
    ): GradientDrawable = GradientDrawable().apply {
        setColor(Color.parseColor(fillHex))
        cornerRadius = dpPx(radiusDp).toFloat()
        val sw = (strokeDp * resources.displayMetrics.density).toInt().coerceAtLeast(1)
        setStroke(sw, Color.parseColor(strokeHex))
    }

    private fun buildPayloadProxyCards(): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpPx(6)
                bottomMargin = dpPx(4)
            }
        }

        fun makeCard(title: String, marginLeftDp: Int, marginRightDp: Int, onClick: () -> Unit): Pair<LinearLayout, TextView> {
            val tvTitle = TextView(this).apply {
                text = title
                textSize = 11.5f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#F1F5F9"))
                maxLines = 1
            }
            val tvSub = TextView(this).apply {
                text = "OFF"
                textSize = 10f
                setTextColor(Color.parseColor("#64748B"))
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                setPadding(0, 0, 0, 0)
            }
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                minimumHeight = dpPx(38)
                setPadding(dpPx(10), dpPx(4), dpPx(10), dpPx(4))
                isClickable = true
                isFocusable = true
                layoutParams = LinearLayout.LayoutParams(
                    0,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    1f
                ).apply {
                    leftMargin = dpPx(marginLeftDp)
                    rightMargin = dpPx(marginRightDp)
                }
                addView(tvTitle)
                addView(tvSub)
                setOnClickListener { onClick() }
            }
            return box to tvSub
        }

        fun makeTogglePill(onClick: () -> Unit): TextView = TextView(this).apply {
            textSize = 10.5f
            typeface = Typeface.DEFAULT_BOLD
            gravity = android.view.Gravity.CENTER
            setPadding(dpPx(10), dpPx(4), dpPx(10), dpPx(4))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dpPx(6)
            }
            setOnClickListener { onClick() }
        }

        val (pCard, pSub) = makeCard("Payload", 0, 3) { showPayloadDialog() }
        cardPayload = pCard
        tvPayloadSub = pSub
        btnPayloadToggle = makeTogglePill {
            if (isVpnLocked()) { toastLocked(); return@makeTogglePill }
            val hasText = etPayload.text.toString().isNotBlank()
            val next = !isPayloadToggleOn()
            if (next && !hasText) {
                showPayloadDialog()
                return@makeTogglePill
            }
            setPayloadToggleOn(next)
            updatePayloadProxyCards()
        }
        cardPayload.addView(btnPayloadToggle)

        val (xCard, xSub) = makeCard("Proxy", 3, 0) { showProxyDialog() }
        cardProxy = xCard
        tvProxySub = xSub
        btnProxyToggle = makeTogglePill {
            if (isVpnLocked()) { toastLocked(); return@makeTogglePill }
            val hasText = etProxyHost.text.toString().trim().isNotEmpty()
            val next = !isProxyToggleOn()
            if (next && !hasText) {
                showProxyDialog()
                return@makeTogglePill
            }
            setProxyToggleOn(next)
            updatePayloadProxyCards()
        }
        cardProxy.addView(btnProxyToggle)

        row.addView(cardPayload)
        row.addView(cardProxy)
        updatePayloadProxyCards()
        return row
    }

    private fun updatePayloadProxyCards() {
        if (!::cardPayload.isInitialized || !::cardProxy.isInitialized) return

        val rawPayload = etPayload.text.toString()
        val payloadHasText = rawPayload.isNotBlank()
        val payloadOn = payloadHasText && isPayloadToggleOn()
        val payloadSub = if (!payloadOn) {
            if (payloadHasText) "OFF (tersimpan)" else "OFF"
        } else {
            val norm = rawPayload
                .replace("[crlf]", "\n", ignoreCase = true)
                .replace("[lfcr]", "\n", ignoreCase = true)
                .replace("\r\n", "\n")
            val blocks = norm.split(Regex("\n[ \t]*\n"))
            val wsCount = blocks.count { b ->
                b.lines().any { ln ->
                    val l = ln.trim().lowercase(Locale.ROOT)
                    l.startsWith("upgrade:") && l.contains("websocket")
                }
            }
            val hasSplit = Regex("""\[(delay_split|instant_split|split)\]""", RegexOption.IGNORE_CASE)
                .containsMatchIn(rawPayload)
            when {
                hasSplit && wsCount > 1 -> "ON • $wsCount WS + Split"
                hasSplit -> "ON • Split"
                wsCount > 1 -> "ON • $wsCount WS"
                else -> "ON • Custom"
            }
        }
        val dark = isDarkTheme()
        val offBg = if (dark) "#111827" else "#FFFFFF"
        val offStroke = if (dark) "#243248" else "#CBD5E1"
        val onBg = if (dark) "#17223B" else "#E0E7FF"
        val onTitle = if (dark) "#F8FAFC" else "#1E1B4B"
        val offTitle = if (dark) "#CBD5E1" else "#0F172A"
        val onSub = if (dark) "#A5B4FC" else "#4338CA"
        val offSub = "#64748B"

        cardPayload.background = roundedCard(if (payloadOn) onBg else offBg, if (payloadOn) "#6366F1" else offStroke, 10, if (payloadOn) 1.25f else 1f)
        (cardPayload.getChildAt(0) as? TextView)?.setTextColor(Color.parseColor(if (payloadOn) onTitle else offTitle))
        tvPayloadSub.text = payloadSub
        tvPayloadSub.setTextColor(Color.parseColor(if (payloadOn) onSub else offSub))

        val proxyHost = etProxyHost.text.toString().trim()
        val proxyHasText = proxyHost.isNotEmpty()
        val proxyOn = proxyHasText && isProxyToggleOn()
        cardProxy.background = roundedCard(if (proxyOn) onBg else offBg, if (proxyOn) "#6366F1" else offStroke, 10, if (proxyOn) 1.25f else 1f)
        (cardProxy.getChildAt(0) as? TextView)?.setTextColor(Color.parseColor(if (proxyOn) onTitle else offTitle))
        tvProxySub.text = when {
            proxyOn -> "ON • $proxyHost"
            proxyHasText -> "OFF (tersimpan)"
            else -> "OFF"
        }
        tvProxySub.setTextColor(Color.parseColor(if (proxyOn) onSub else offSub))

        if (::btnPayloadToggle.isInitialized) {
            btnPayloadToggle.text = if (payloadOn) "ON" else "OFF"
            btnPayloadToggle.setTextColor(Color.parseColor(if (payloadOn) "#FFFFFF" else if (dark) "#CBD5E1" else "#475569"))
            btnPayloadToggle.background = roundedCard(if (payloadOn) "#6366F1" else if (dark) "#1E293B" else "#E2E8F0", if (payloadOn) "#6366F1" else offStroke, 99, 1f)
        }
        if (::btnProxyToggle.isInitialized) {
            btnProxyToggle.text = if (proxyOn) "ON" else "OFF"
            btnProxyToggle.setTextColor(Color.parseColor(if (proxyOn) "#FFFFFF" else if (dark) "#CBD5E1" else "#475569"))
            btnProxyToggle.background = roundedCard(if (proxyOn) "#6366F1" else if (dark) "#1E293B" else "#E2E8F0", if (proxyOn) "#6366F1" else offStroke, 99, 1f)
        }
    }

    private fun makeDialogBtn(title: String, fillHex: String, strokeHex: String, textHex: String, weight: Float, endMarginDp: Int, onClick: () -> Unit): TextView =
        TextView(this).apply {
            text = title
            gravity = android.view.Gravity.CENTER
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor(textHex))
            setPadding(dpPx(8), dpPx(10), dpPx(8), dpPx(10))
            background = roundedCard(fillHex, strokeHex, 10, 1f)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, weight).apply {
                rightMargin = dpPx(endMarginDp)
            }
            setOnClickListener { onClick() }
        }

    private fun showPayloadDialog() {
        if (isVpnLocked()) {
            toastLocked()
            return
        }
        val dialog = android.app.Dialog(this)
        dialog.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        dialog.window?.setBackgroundDrawable(GradientDrawable().apply { setColor(Color.TRANSPARENT) })
        @Suppress("DEPRECATION")
        dialog.window?.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedCard("#0F172A", "#2B3A55", 16, 1f)
            setPadding(dpPx(16), dpPx(16), dpPx(16), dpPx(16))
        }
        root.addView(TextView(this).apply {
            text = "Custom Payload"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#F1F5F9"))
        })
        root.addView(TextView(this).apply {
            text = "Header WebSocket & multi-segmen (kosong = nonaktif)"
            textSize = 11.5f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, dpPx(2), 0, dpPx(10))
        })

        val inputBox = EditText(this).apply {
            hint = "GET [path] [protocol][crlf]Host: [host][crlf]..."
            setText(etPayload.text.toString())
            setSelection(text.length)
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 5
            maxLines = 9
            gravity = android.view.Gravity.TOP or android.view.Gravity.START
            typeface = Typeface.MONOSPACE
            textSize = 12.5f
            isVerticalScrollBarEnabled = true
            overScrollMode = View.OVER_SCROLL_ALWAYS
            setTextColor(Color.parseColor("#F1F5F9"))
            setHintTextColor(Color.parseColor("#64748B"))
            background = roundedCard("#151D30", "#2B3A55", 12, 1f)
            setPadding(dpPx(12), dpPx(10), dpPx(12), dpPx(10))
        }

        val chipRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        fun addDlgChip(title: String, fill: String = "#172554", stroke: String = "#0EA5E9", onTap: () -> Unit) {
            chipRow.addView(TextView(this).apply {
                text = title
                textSize = 10.5f
                setTextColor(Color.parseColor("#E0F2FE"))
                setPadding(dpPx(9), dpPx(5), dpPx(9), dpPx(5))
                background = roundedCard(fill, stroke, 8, 1f)
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply {
                    rightMargin = dpPx(6)
                }
                setOnClickListener { onTap() }
            })
        }
        fun insertAtCursor(tok: String) {
            val s = inputBox.selectionStart.coerceAtLeast(0)
            val e = inputBox.selectionEnd.coerceAtLeast(0)
            inputBox.text.replace(minOf(s, e), maxOf(s, e), tok)
        }
        listOf(
            "[host]", "[host_port]", "[proxy_host]", "[proxy_port]", "[proxy]",
            "[port]", "[sni]", "[path]", "[ua]", "[protocol]",
            "[netData]", "[raw]", "[crlf]", "[lfcr]", "[split]",
            "[delay_split]", "[instant_split]", "[ws_key]"
        ).forEach { tok -> addDlgChip(tok) { insertAtCursor(tok) } }
        addDlgChip("Template WS", "#0C4A6E", "#38BDF8") {
            inputBox.setText("GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")
            inputBox.setSelection(inputBox.text.length)
        }
        addDlgChip("Template Split", "#0C4A6E", "#38BDF8") {
            inputBox.setText("GET / [protocol][crlf]Host: [sni][crlf][crlf][split]GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")
            inputBox.setSelection(inputBox.text.length)
        }
        addDlgChip("Hapus", "#450A0A", "#F87171") {
            inputBox.setText("")
        }

        root.addView(android.widget.HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dpPx(8)
            }
            addView(chipRow)
        })
        root.addView(inputBox, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpPx(12)
            }
        }
        btnRow.addView(makeDialogBtn("Hapus", "#450A0A", "#F87171", "#FCA5A5", 0.9f, 6) {
            inputBox.setText("")
        })
        btnRow.addView(makeDialogBtn("Batal", "#1E293B", "#334155", "#CBD5E1", 0.9f, 6) {
            dialog.dismiss()
        })
        btnRow.addView(makeDialogBtn("Simpan", "#4F46E5", "#818CF8", "#FFFFFF", 1.1f, 0) {
            etPayload.setText(inputBox.text.toString())
            setPayloadToggleOn(inputBox.text.toString().isNotBlank())
            ProfileStore.save(this@MainActivity, currentProfile())
            updatePayloadProxyCards()
            Toast.makeText(
                this@MainActivity,
                if (etPayload.text.toString().isBlank()) "Payload dinonaktifkan" else "Payload disimpan",
                Toast.LENGTH_SHORT
            ).show()
            dialog.dismiss()
        })
        root.addView(btnRow)

        dialog.setContentView(root)
        dialog.show()
        dialog.window?.setLayout(
            (resources.displayMetrics.widthPixels * 0.92f).toInt(),
            ViewGroup.LayoutParams.WRAP_CONTENT
        )
    }

    private fun showProxyDialog() {
        if (isVpnLocked()) {
            toastLocked()
            return
        }
        val dialog = android.app.Dialog(this)
        dialog.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        dialog.window?.setBackgroundDrawable(GradientDrawable().apply { setColor(Color.TRANSPARENT) })
        @Suppress("DEPRECATION")
        dialog.window?.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedCard("#0F172A", "#2B3A55", 16, 1f)
            setPadding(dpPx(16), dpPx(16), dpPx(16), dpPx(16))
        }
        root.addView(TextView(this).apply {
            text = "Proxy Host"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#F1F5F9"))
        })
        root.addView(TextView(this).apply {
            text = "Format host atau host:port. Kosong = dial langsung ke VLESS Address:Port."
            textSize = 11.5f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, dpPx(2), 0, dpPx(10))
        })

        val inputBox = EditText(this).apply {
            hint = "mis. ava.game.naver.com:80"
            setText(etProxyHost.text.toString().trim())
            setSelection(text.length)
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_URI or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            textSize = 13.5f
            setTextColor(Color.parseColor("#F1F5F9"))
            setHintTextColor(Color.parseColor("#64748B"))
            background = roundedCard("#151D30", "#2B3A55", 12, 1f)
            setPadding(dpPx(12), dpPx(11), dpPx(12), dpPx(11))
        }
        root.addView(inputBox, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpPx(12)
            }
        }
        btnRow.addView(makeDialogBtn("Kosongkan", "#450A0A", "#F87171", "#FCA5A5", 1.0f, 6) {
            inputBox.setText("")
        })
        btnRow.addView(makeDialogBtn("Batal", "#1E293B", "#334155", "#CBD5E1", 0.9f, 6) {
            dialog.dismiss()
        })
        btnRow.addView(makeDialogBtn("Simpan", "#4F46E5", "#818CF8", "#FFFFFF", 1.1f, 0) {
            val valHost = inputBox.text.toString().trim()
            etProxyHost.setText(valHost)
            setProxyToggleOn(valHost.isNotEmpty())
            ProfileStore.save(this@MainActivity, currentProfile())
            updatePayloadProxyCards()
            Toast.makeText(
                this@MainActivity,
                if (valHost.isEmpty()) "Proxy dinonaktifkan" else "Proxy disimpan",
                Toast.LENGTH_SHORT
            ).show()
            dialog.dismiss()
        })
        root.addView(btnRow)

        dialog.setContentView(root)
        dialog.show()
        dialog.window?.setLayout(
            (resources.displayMetrics.widthPixels * 0.92f).toInt(),
            ViewGroup.LayoutParams.WRAP_CONTENT
        )
    }

    private fun ensureSshContainer() {
        if (sshContainer != null || !::xrayContainer.isInitialized) return
        val parent = xrayContainer.parent as? android.view.ViewGroup ?: return
        val saved = ProfileStore.load(this)
        val dark = isDarkTheme()
        val labelHex = if (dark) "#94A3B8" else "#475569"
        val textHex = if (dark) "#F1F5F9" else "#0F172A"
        val hintHex = if (dark) "#64748B" else "#94A3B8"
        val inputBg = if (dark) "#162032" else "#F8FAFC"
        val inputStroke = if (dark) "#2A364B" else "#CBD5E1"
        val chipActiveBg = if (dark) "#0F766E" else "#0284C7"
        val chipActiveStroke = if (dark) "#2DD4BF" else "#0284C7"
        val chipInactiveBg = if (dark) "#162032" else "#E2E8F0"
        val chipInactiveStroke = if (dark) "#2A364B" else "#CBD5E1"
        val chipInactiveText = if (dark) "#94A3B8" else "#334155"
        val accentHex = if (dark) "#38BDF8" else "#0284C7"
        val pasteBg = if (dark) "#1E293B" else "#E0F2FE"

        val dp = { v: Int ->
            android.util.TypedValue.applyDimension(
                android.util.TypedValue.COMPLEX_UNIT_DIP,
                v.toFloat(),
                resources.displayMetrics
            ).toInt()
        }
        val mw = android.widget.LinearLayout.LayoutParams(
            android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT
        )
        fun mkBoxBg(bg: String, stroke: String, radiusDp: Int = 8) =
            android.graphics.drawable.GradientDrawable().apply {
                cornerRadius = dp(radiusDp).toFloat()
                setColor(android.graphics.Color.parseColor(bg))
                setStroke(dp(1), android.graphics.Color.parseColor(stroke))
            }
        fun mkLabel(t: String) = android.widget.TextView(this).apply {
            text = t
            textSize = 11f
            setTextColor(android.graphics.Color.parseColor(labelHex))
            setPadding(dp(2), 0, 0, dp(2))
            maxLines = 1
        }
        fun mkInput(hintText: String, value: String) = android.widget.EditText(this).apply {
            hint = hintText
            setText(value)
            textSize = 13f
            isSingleLine = true
            setTextColor(android.graphics.Color.parseColor(textHex))
            setHintTextColor(android.graphics.Color.parseColor(hintHex))
            background = mkBoxBg(inputBg, inputStroke)
            setPadding(dp(10), dp(7), dp(10), dp(7))
            minHeight = dp(38)
            minimumHeight = dp(38)
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        fun wrapField(title: String, field: android.view.View) = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            addView(mkLabel(title), mw)
            addView(field, mw)
        }

        etSshHost = mkInput("domain / IP server", saved.sshHost)
        etSshPort = mkInput("443", saved.sshPort.toString()).apply {
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        etSshUser = mkInput("username", saved.sshUser)
        etSshPassword = mkInput("password", saved.sshPassword)
        etSshProxyHost = mkInput("opsional (bug / IP proxy)", saved.sshProxyHost)
        etSshProxyPort = mkInput("80 / 443", if (saved.sshProxyPort in 1..65535) saved.sshProxyPort.toString() else "").apply {
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        etSshSni = mkInput("opsional", saved.sshSni)
        etSshWsHost = mkInput("opsional", saved.sshWsHost)
        etSshWsPath = mkInput("/", saved.sshWsPath.ifBlank { "/" })
        etSshPayload = mkInput("Kosongkan jika WS/WSS standar", saved.sshPayload).apply {
            isSingleLine = false
            minLines = 2
            gravity = android.view.Gravity.TOP or android.view.Gravity.START
        }

        val modes = listOf("ws", "tls", "wss", "dnstt")
        var curMode = saved.sshMode.trim().lowercase(Locale.ROOT).let { if (it in modes) it else "ws" }
        etSshMode = mkInput("", curMode).apply { visibility = View.GONE }

        val modeChips = linkedMapOf<String, android.widget.TextView>()
        fun styleChip(tv: android.widget.TextView, active: Boolean) {
            tv.setTextColor(android.graphics.Color.parseColor(if (active) "#FFFFFF" else chipInactiveText))
            tv.background = mkBoxBg(
                if (active) chipActiveBg else chipInactiveBg,
                if (active) chipActiveStroke else chipInactiveStroke
            )
        }
        val modeRow = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
        }
        modes.forEachIndexed { idx, m ->
            val chip = android.widget.TextView(this).apply {
                text = m.uppercase(Locale.ROOT)
                textSize = 12f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                gravity = android.view.Gravity.CENTER
                setPadding(0, dp(7), 0, dp(7))
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    curMode = m
                    etSshMode.setText(m)
                    val curPort = etSshPort.text.toString().trim()
                    if (curPort.isEmpty() || curPort in setOf("22", "80", "443")) {
                        etSshPort.setText(when (m) {
                            "ws" -> "80"
                            "tcp" -> "22"
                            else -> "443"
                        })
                    }
                    modeChips.forEach { (k, v) -> styleChip(v, k == m) }
                }
            }
            modeChips[m] = chip
            styleChip(chip, m == curMode)
            val clp = android.widget.LinearLayout.LayoutParams(
                0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f
            ).apply {
                if (idx < modes.lastIndex) rightMargin = dp(6)
            }
            modeRow.addView(chip, clp)
        }

        val rowHostPort = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            addView(
                wrapField("Host / IP", etSshHost),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 2.6f).apply {
                    rightMargin = dp(6)
                }
            )
            addView(
                wrapField("Port", etSshPort),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            )
        }
        val rowAuth = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            addView(
                wrapField("User", etSshUser),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    rightMargin = dp(6)
                }
            )
            addView(
                wrapField("Password", etSshPassword),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            )
        }
        val rowProxyPort = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            addView(
                wrapField("Proxy (opsional)", etSshProxyHost),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 2.6f).apply {
                    rightMargin = dp(6)
                }
            )
            addView(
                wrapField("Proxy Port", etSshProxyPort),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            )
        }

        val rowAdvHost = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            addView(
                wrapField("SNI", etSshSni),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    rightMargin = dp(6)
                }
            )
            addView(
                wrapField("WS Host", etSshWsHost),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            )
        }
        val rowGap = android.widget.LinearLayout.LayoutParams(
            android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6) }

        val prefsPayload = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
        sshPayloadEnabled = prefsPayload.getBoolean("ssh_payload_enabled", true)

        val btnPayloadToggle = android.widget.TextView(this).apply {
            textSize = 10.5f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            gravity = android.view.Gravity.CENTER
            setPadding(dp(12), dp(3), dp(12), dp(3))
            isClickable = true
            isFocusable = true
        }
        fun renderPayloadToggle() {
            val on = sshPayloadEnabled
            btnPayloadToggle.text = if (on) "ON" else "OFF"
            btnPayloadToggle.setTextColor(android.graphics.Color.parseColor(if (on) "#FFFFFF" else chipInactiveText))
            btnPayloadToggle.background = mkBoxBg(
                if (on) chipActiveBg else chipInactiveBg,
                if (on) chipActiveStroke else chipInactiveStroke,
                12
            )
            etSshPayload.isEnabled = on
            etSshPayload.alpha = if (on) 1f else 0.45f
        }
        renderPayloadToggle()

        val payloadHeaderRow = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, dp(3))
            addView(
                mkLabel("Custom Payload"),
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            )
            addView(
                btnPayloadToggle,
                android.widget.LinearLayout.LayoutParams(
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
        }
        val payloadSection = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            addView(payloadHeaderRow, mw)
            addView(etSshPayload, mw)
        }

        val advancedBox = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            visibility = View.GONE
            addView(rowAdvHost, mw)
            addView(payloadSection, rowGap)
        }

        var advExpanded = false
        val tvAdvToggle = android.widget.TextView(this).apply {
            textSize = 12f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(android.graphics.Color.parseColor(accentHex))
            setPadding(dp(2), dp(6), dp(2), dp(6))
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
            isClickable = true
            isFocusable = true
        }
        fun updateAdvLabel() {
            val tags = mutableListOf<String>()
            if (etSshSni.text.toString().isNotBlank()) tags.add("SNI")
            if (etSshWsHost.text.toString().isNotBlank()) tags.add("Host")
            if (etSshPayload.text.toString().isNotBlank()) tags.add(if (sshPayloadEnabled) "Payload" else "Payload OFF")
            val arrow = if (advExpanded) "▾ " else "▸ "
            tvAdvToggle.text = if (tags.isNotEmpty()) {
                arrow + "Lanjutan • ${tags.joinToString(", ")}"
            } else {
                arrow + "Lanjutan (SNI / Host / Payload)"
            }
        }
        updateAdvLabel()
        tvAdvToggle.setOnClickListener {
            advExpanded = !advExpanded
            advancedBox.visibility = if (advExpanded) View.VISIBLE else View.GONE
            updateAdvLabel()
        }
        btnPayloadToggle.setOnClickListener {
            if (isVpnLocked()) { toastLocked(); return@setOnClickListener }
            sshPayloadEnabled = !sshPayloadEnabled
            prefsPayload.edit().putBoolean("ssh_payload_enabled", sshPayloadEnabled).apply()
            renderPayloadToggle()
            updateAdvLabel()
        }

        fun parseSshText(rawInput: String): Boolean {
            val raw = rawInput.trim()
            if (raw.isEmpty()) return false

            var host = ""
            var port: Int? = null
            var user = ""
            var pass = ""
            var proxyHost = ""
            var proxyPort: Int? = null
            var mode = ""
            var sni = ""
            var wsHost = ""
            var wsPath = ""
            var payload = ""
        var dnsttNs = ""
        var dnsttPubkey = ""

            fun safeDecode(v: String): String = try {
                android.net.Uri.decode(v)
            } catch (_: Throwable) {
                v
            }

            val lines = raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
            val first = lines.firstOrNull() ?: return false

            if (lines.size == 1 && (first.startsWith("ssh://", true) || first.startsWith("wss://", true) || first.startsWith("ws://", true))) {
                val scheme = first.substringBefore("://").lowercase(Locale.ROOT)
                if (scheme == "ws" || scheme == "wss") mode = scheme
                var body = first.substringAfter("://").substringBefore("#")
                val query = if ('?' in body) {
                    val q = body.substringAfter("?")
                    body = body.substringBefore("?")
                    q
                } else ""

                val atIdx = body.lastIndexOf('@')
                if (atIdx >= 0) {
                    val auth = body.substring(0, atIdx)
                    val target = body.substring(atIdx + 1)
                    val hp = target.substringBefore("/")
                    val c = auth.indexOf(':')
                    if (c >= 0) {
                        user = safeDecode(auth.substring(0, c))
                        pass = safeDecode(auth.substring(c + 1))
                    } else {
                        user = safeDecode(auth)
                    }
                    if ('/' in target) wsPath = "/" + target.substringAfter("/")
                    if (':' in hp && !hp.startsWith("[")) {
                        host = hp.substringBeforeLast(':')
                        port = hp.substringAfterLast(':').toIntOrNull()?.takeIf { it in 1..65535 }
                    } else {
                        host = hp
                    }
                } else {
                    val hp = body.substringBefore("/")
                    if ('/' in body) wsPath = "/" + body.substringAfter("/")
                    if (':' in hp && !hp.startsWith("[")) {
                        host = hp.substringBeforeLast(':')
                        port = hp.substringAfterLast(':').toIntOrNull()?.takeIf { it in 1..65535 }
                    } else {
                        host = hp
                    }
                }

                if (query.isNotEmpty()) {
                    query.split('&').forEach { pair ->
                        val k = pair.substringBefore('=').trim().lowercase(Locale.ROOT)
                        val v = safeDecode(pair.substringAfter('=', "").trim())
                        when (k) {
                            "sni", "peer" -> if (v.isNotEmpty()) sni = v
                            "host", "ws_host", "wshost", "bug" -> if (v.isNotEmpty()) wsHost = v
                            "path", "ws_path", "wspath" -> if (v.isNotEmpty()) wsPath = v
                            "mode", "type", "transport" -> if (v in setOf("wss", "ws", "tls", "tcp", "dnstt")) mode = v
                            "payload" -> if (v.isNotEmpty()) payload = v
                            "proxy", "proxy_host", "proxyhost" -> {
                                if (v.isNotEmpty()) {
                                    if (':' in v && !v.startsWith("[")) {
                                        proxyHost = v.substringBeforeLast(':')
                                        if (proxyPort == null) proxyPort = v.substringAfterLast(':').toIntOrNull()?.takeIf { it in 1..65535 }
                                    } else {
                                        proxyHost = v
                                    }
                                }
                            }
                            "proxy_port", "proxyport" -> {
                                proxyPort = v.toIntOrNull()?.takeIf { it in 1..65535 }
                            }
                        }
                    }
                }
            } else if (lines.size == 1 && '@' in first && ' ' !in first) {
                val left = first.substringBefore('@').trim()
                val right = first.substringAfter('@').trim()
                val leftHasPort = ':' in left &&
                    left.substringAfterLast(':').toIntOrNull()?.let { it in 1..65535 } == true &&
                    ('.' in left.substringBeforeLast(':') || left.substringBeforeLast(':') == "localhost")
                val rightHasPort = ':' in right &&
                    right.substringAfterLast(':').toIntOrNull()?.let { it in 1..65535 } == true &&
                    ('.' in right.substringBeforeLast(':') || right.substringBeforeLast(':') == "localhost")

                val hp: String
                val auth: String
                when {
                    leftHasPort && !rightHasPort -> { hp = left; auth = right }
                    rightHasPort && !leftHasPort -> { auth = left; hp = right }
                    '.' in left.substringBefore(':') -> { hp = left; auth = right }
                    else -> { auth = left; hp = right }
                }
                host = hp.substringBeforeLast(':').trim()
                if (':' in hp) port = hp.substringAfterLast(':').trim().toIntOrNull()?.takeIf { it in 1..65535 }
                val c = auth.indexOf(':')
                if (c >= 0) {
                    user = auth.substring(0, c).trim()
                    pass = auth.substring(c + 1).trim()
                } else {
                    user = auth.trim()
                }
            } else {
                lines.forEach { line ->
                    val sep = line.indexOfFirst { it == ':' || it == '=' }
                    if (sep <= 0) return@forEach
                    val k = line.substring(0, sep).trim().lowercase(Locale.ROOT)
                    val v = line.substring(sep + 1).trim()
                    if (v.isEmpty()) return@forEach
                    when {
                        k in setOf("host", "server", "domain", "ip", "address", "ssh host", "host/ip") -> {
                            if (host.isEmpty()) host = v.substringBefore(':').trim()
                            if (port == null && ':' in v) {
                                port = v.substringAfterLast(':').takeWhile { it.isDigit() }.toIntOrNull()?.takeIf { it in 1..65535 }
                            }
                        }
                        k in setOf("port", "ssh port", "port ws", "port wss", "port ssl", "port tls") -> {
                            if (port == null) port = v.takeWhile { it.isDigit() }.toIntOrNull()?.takeIf { it in 1..65535 }
                        }
                        k in setOf("proxy", "proxy host", "proxy_host", "proxyhost", "remote proxy") -> {
                            if (proxyHost.isEmpty()) {
                                if (':' in v && !v.startsWith("[")) {
                                    proxyHost = v.substringBeforeLast(':').trim()
                                    if (proxyPort == null) {
                                        proxyPort = v.substringAfterLast(':').takeWhile { it.isDigit() }.toIntOrNull()?.takeIf { it in 1..65535 }
                                    }
                                } else {
                                    proxyHost = v
                                }
                            }
                        }
                        k in setOf("proxy port", "proxy_port", "proxyport") -> {
                            if (proxyPort == null) proxyPort = v.takeWhile { it.isDigit() }.toIntOrNull()?.takeIf { it in 1..65535 }
                        }
                        k in setOf("user", "username", "usr") -> if (user.isEmpty()) user = v
                        k in setOf("pass", "password", "pwd") -> if (pass.isEmpty()) pass = v
                        k in setOf("sni", "bug", "servername") -> if (sni.isEmpty()) sni = v
                        k in setOf("ws host", "wshost", "host header") -> if (wsHost.isEmpty()) wsHost = v
                        k in setOf("path", "ws path", "wspath") -> if (wsPath.isEmpty()) wsPath = v
                        k in setOf("mode", "protocol", "type") -> {
                            val m = v.lowercase(Locale.ROOT)
                            if (m in setOf("wss", "ws", "tls", "tcp", "dnstt")) mode = m
                        }
                        k == "payload" -> if (payload.isEmpty()) payload = v
                        k in setOf("ns", "nameserver", "ns domain", "dnstt domain") -> if (dnsttNs.isEmpty()) dnsttNs = v
                        k in setOf("pubkey", "public key", "pubkey hex", "key") -> if (dnsttPubkey.isEmpty()) dnsttPubkey = v
                    }
                }
                if (host.isEmpty()) {
                    val cand = lines.firstOrNull { '@' in it && ':' in it && ' ' !in it }
                    if (cand != null) return parseSshText(cand)
                }
            }

            if (host.isEmpty()) return false

            val finalPort = port ?: when (mode) {
                "ws" -> 80
                "tcp" -> 22
                else -> 443
            }
            val finalMode = if (mode.isEmpty() && dnsttNs.isNotEmpty() && dnsttPubkey.isNotEmpty()) "dnstt" else mode.ifEmpty {
                when (finalPort) {
                    80, 8080, 8880 -> "ws"
                    22, 109, 143 -> "tcp"
                    else -> "wss"
                }
            }

            etSshHost.setText(host)
            etSshPort.setText(finalPort.toString())
        if (dnsttNs.isNotEmpty() && ::etDomain.isInitialized) etDomain.setText(dnsttNs)
        if (dnsttPubkey.isNotEmpty() && ::etPubkey.isInitialized) etPubkey.setText(dnsttPubkey)
            if (user.isNotEmpty()) etSshUser.setText(user)
            if (pass.isNotEmpty()) etSshPassword.setText(pass)
            if (proxyHost.isNotEmpty()) etSshProxyHost.setText(proxyHost)
            if (proxyPort != null) etSshProxyPort.setText(proxyPort.toString())
            if (sni.isNotEmpty()) etSshSni.setText(sni)
            if (wsHost.isNotEmpty()) etSshWsHost.setText(wsHost)
            if (wsPath.isNotEmpty()) etSshWsPath.setText(if (wsPath.startsWith("/")) wsPath else "/$wsPath")
            if (payload.isNotEmpty()) etSshPayload.setText(payload)
            curMode = finalMode
            etSshMode.setText(finalMode)
            modeChips.forEach { (k, v) -> styleChip(v, k == finalMode) }
            updateAdvLabel()
            Toast.makeText(
                this,
                "SSH diisi: $host:$finalPort (${finalMode.uppercase(Locale.ROOT)})",
                Toast.LENGTH_SHORT
            ).show()
            return true
        }

        val prefsSsh = getSharedPreferences("litevpn_profile", MODE_PRIVATE)
        val savedSshKey = "ssh_saved_accounts"
        val sshListRow = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
        }
        val sshListScroll = android.widget.HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            addView(sshListRow)
        }

        fun loadSshAccounts(): MutableList<org.json.JSONObject> {
            val out = mutableListOf<org.json.JSONObject>()
            val raw = prefsSsh.getString(savedSshKey, "[]") ?: "[]"
            try {
                val arr = org.json.JSONArray(raw)
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { out.add(it) }
                }
            } catch (_: Throwable) {}
            return out
        }

        fun saveSshAccounts(list: List<org.json.JSONObject>) {
            val arr = org.json.JSONArray()
            list.forEach { arr.put(it) }
            prefsSsh.edit().putString(savedSshKey, arr.toString()).apply()
        }

        fun applySshAccount(o: org.json.JSONObject) {
            etSshHost.setText(o.optString("host", ""))
            etSshPort.setText(o.optInt("port", 443).toString())
            etSshUser.setText(o.optString("user", ""))
            etSshPassword.setText(o.optString("password", ""))
            etSshProxyHost.setText(o.optString("proxy_host", ""))
            val pp = o.optInt("proxy_port", 0)
            etSshProxyPort.setText(if (pp in 1..65535) pp.toString() else "")
            etSshSni.setText(o.optString("sni", ""))
            etSshWsHost.setText(o.optString("ws_host", ""))
            etSshWsPath.setText(o.optString("ws_path", "/").ifBlank { "/" })
            val loadedPayload = o.optString("payload", "")
            etSshPayload.setText(loadedPayload)
            sshPayloadEnabled = if (o.has("payload_enabled")) o.optBoolean("payload_enabled", true) else loadedPayload.isNotBlank()
            prefsPayload.edit().putBoolean("ssh_payload_enabled", sshPayloadEnabled).apply()
            renderPayloadToggle()
            val m = o.optString("mode", "ws").lowercase(Locale.ROOT).let { if (it in modes) it else "ws" }
            curMode = m
            etSshMode.setText(m)
            modeChips.forEach { (k, v) -> styleChip(v, k == m) }
            updateAdvLabel()
            Toast.makeText(this@MainActivity, "Akun dimuat: ${o.optString("name")}", Toast.LENGTH_SHORT).show()
        }

        fun renderSshAccounts() {
            sshListRow.removeAllViews()
            val list = loadSshAccounts()
            if (list.isEmpty()) {
                sshListScroll.visibility = View.GONE
                return
            }
            sshListScroll.visibility = View.VISIBLE
            list.forEachIndexed { idx, o ->
                val label = o.optString("name", o.optString("host", "SSH")).ifBlank { "SSH" }
                val chip = android.widget.TextView(this@MainActivity).apply {
                    text = label
                    textSize = 11f
                    typeface = android.graphics.Typeface.DEFAULT_BOLD
                    setTextColor(android.graphics.Color.parseColor(chipInactiveText))
                    background = mkBoxBg(chipInactiveBg, chipInactiveStroke, 8)
                    setPadding(dp(10), dp(5), dp(10), dp(5))
                    maxLines = 1
                    isClickable = true
                    isFocusable = true
                    setOnClickListener {
                        if (isVpnLocked()) { toastLocked(); return@setOnClickListener }
                        applySshAccount(o)
                    }
                    setOnLongClickListener {
                        if (isVpnLocked()) { toastLocked(); return@setOnLongClickListener true }
                        themedDialog(this@MainActivity)
                            .setTitle("Hapus akun SSH?")
                            .setMessage("Hapus \"$label\" dari daftar tersimpan?")
                            .setPositiveButton("Hapus") { _, _ ->
                                val cur = loadSshAccounts()
                                if (idx in cur.indices) {
                                    cur.removeAt(idx)
                                    saveSshAccounts(cur)
                                    renderSshAccounts()
                                }
                            }
                            .setNegativeButton("Batal", null)
                            .show()
                        true
                    }
                }
                val clp = android.widget.LinearLayout.LayoutParams(
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { rightMargin = dp(6) }
                sshListRow.addView(chip, clp)
            }
        }

        val btnSaveSsh = android.widget.TextView(this).apply {
            text = "Simpan Profil"
            textSize = 11f
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            setTextColor(android.graphics.Color.parseColor(accentHex))
            background = mkBoxBg(pasteBg, accentHex, 8)
            setPadding(dp(10), dp(5), dp(10), dp(5))
            gravity = android.view.Gravity.CENTER
            isClickable = true
            isFocusable = true
            setOnClickListener {
                val host = etSshHost.text.toString().trim()
                val user = etSshUser.text.toString().trim()
                if (host.isEmpty()) {
                    Toast.makeText(this@MainActivity, "Isi Host / IP dulu", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                val port = etSshPort.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
                val name = if (user.isNotEmpty()) "$user@$host:$port" else "$host:$port"
                val obj = org.json.JSONObject()
                    .put("name", name)
                    .put("host", host)
                    .put("port", port)
                    .put("user", user)
                    .put("password", etSshPassword.text.toString())
                    .put("mode", curMode)
                    .put("proxy_host", etSshProxyHost.text.toString().trim())
                    .put("proxy_port", etSshProxyPort.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 0)
                    .put("sni", etSshSni.text.toString().trim())
                    .put("ws_host", etSshWsHost.text.toString().trim())
                    .put("ws_path", etSshWsPath.text.toString().trim().ifBlank { "/" })
                    .put("payload", etSshPayload.text.toString())
                    .put("payload_enabled", sshPayloadEnabled)
                val list = loadSshAccounts()
                val dupIdx = list.indexOfFirst { it.optString("name") == name && it.optString("mode") == curMode }
                if (dupIdx >= 0) list[dupIdx] = obj else list.add(0, obj)
                saveSshAccounts(list)
                renderSshAccounts()
                Toast.makeText(this@MainActivity, "Profil SSH disimpan: $name", Toast.LENGTH_SHORT).show()
            }
        }

        val actionRow = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            addView(
                tvAdvToggle,
                android.widget.LinearLayout.LayoutParams(0, android.view.ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    rightMargin = dp(8)
                }
            )
            addView(
                btnSaveSsh,
                android.widget.LinearLayout.LayoutParams(
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT,
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                )
            )
        }

        val box = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            visibility = if (activeTab == "ssh") View.VISIBLE else View.GONE
            setPadding(0, dp(2), 0, dp(4))
            addView(rowHostPort, mw)
            addView(rowAuth, rowGap)
            addView(rowProxyPort, rowGap)
            addView(modeRow, rowGap)
            addView(etSshMode)
            addView(actionRow, rowGap)
            addView(sshListScroll, rowGap)
            addView(advancedBox, mw)
        }
        renderSshAccounts()
        val idx = parent.indexOfChild(xrayContainer)
        parent.addView(box, if (idx >= 0) idx + 1 else parent.childCount, mw)
        sshContainer = box
    }

    private fun switchTab(tab: String, persist: Boolean = true, saveCurrent: Boolean = true) {
        if (persist && isVpnLocked()) {
            toastLocked()
            return
        }
        if (saveCurrent && ::etUuid.isInitialized && ::etWsPath.isInitialized && ::etWsHost.isInitialized) {
            if (activeTab == "xray") {
                xrayUuidBuf = etUuid.text.toString().trim()
                xrayWsPathBuf = etWsPath.text.toString().trim()
                xrayWsHostBuf = etWsHost.text.toString().trim()
            } else {
                dnsttUuidBuf = etUuid.text.toString().trim()
                dnsttWsPathBuf = etWsPath.text.toString().trim()
                dnsttWsHostBuf = etWsHost.text.toString().trim()
            }
        }
        activeTab = when (tab) { "xray" -> "xray"; "ssh" -> "ssh"; else -> "dnstt" }
        ensureSshContainer()
        if (::etUuid.isInitialized && ::etWsPath.isInitialized && ::etWsHost.isInitialized) {
            if (activeTab == "xray") {
                etUuid.setText(xrayUuidBuf)
                etWsPath.setText(xrayWsPathBuf)
                etWsHost.setText(xrayWsHostBuf)
            } else {
                etUuid.setText(dnsttUuidBuf)
                etWsPath.setText(dnsttWsPathBuf)
                etWsHost.setText(dnsttWsHostBuf)
            }
        }
        if (::sharedVlessContainer.isInitialized) {
            sharedVlessContainer.visibility = if (activeTab == "ssh") View.GONE else View.VISIBLE
            sharedVlessContainer.findViewWithTag<TextView>("shared_hdr")?.let { hdr ->
                hdr.text = "VLESS Backend (khusus DNSTT)"
                (hdr.parent as? View)?.visibility = if (activeTab == "dnstt") View.VISIBLE else View.GONE
            }
        }
        if (persist) {
            getSharedPreferences("litevpn_profile", MODE_PRIVATE).edit()
                .putString("active_mode", activeTab)
                .apply()
        }
        if (::dnsttContainer.isInitialized && ::xrayContainer.isInitialized) {
            dnsttContainer.visibility = if (activeTab == "dnstt") View.VISIBLE else View.GONE
            if (::dnsttExtraContainer.isInitialized) {
                dnsttExtraContainer.visibility = if (activeTab == "dnstt") View.VISIBLE else View.GONE
            }
            xrayContainer.visibility = if (activeTab == "xray") View.VISIBLE else View.GONE
            sshContainer?.visibility = if (activeTab == "ssh") View.VISIBLE else View.GONE
            if (::xrayExtraContainer.isInitialized) {
                xrayExtraContainer.visibility = if (activeTab == "xray") View.VISIBLE else View.GONE
            }
        }
        applyModTheme()
        // ssh-top-tab-style
        val tabDark = isDarkTheme()
        val tabDp = { v: Int ->
            android.util.TypedValue.applyDimension(
                android.util.TypedValue.COMPLEX_UNIT_DIP,
                v.toFloat(),
                resources.displayMetrics
            ).toInt()
        }
        fun styleTopTab(btn: android.widget.Button, selected: Boolean) {
            btn.isAllCaps = false
            val bg = if (selected) {
                if (tabDark) "#0F766E" else "#0284C7"
            } else {
                if (tabDark) "#1E293B" else "#E2E8F0"
            }
            val stroke = if (selected) {
                if (tabDark) "#2DD4BF" else "#0284C7"
            } else {
                if (tabDark) "#334155" else "#CBD5E1"
            }
            val fg = if (selected) "#FFFFFF" else if (tabDark) "#CBD5E1" else "#1E293B"
            btn.backgroundTintList = null
            btn.background = android.graphics.drawable.GradientDrawable().apply {
                cornerRadius = tabDp(10).toFloat()
                setColor(android.graphics.Color.parseColor(bg))
                setStroke(tabDp(1), android.graphics.Color.parseColor(stroke))
            }
            btn.setTextColor(android.graphics.Color.parseColor(fg))
        }
        if (::btnTabDnstt.isInitialized) styleTopTab(btnTabDnstt, activeTab == "dnstt")
        if (::btnTabXray.isInitialized) styleTopTab(btnTabXray, activeTab == "xray")
        if (::btnTabSsh.isInitialized) {
            btnTabSsh.text = "SSH"
            styleTopTab(btnTabSsh, activeTab == "ssh")
        }
    }

    private fun updateTlsBoxUi() {
        if (!::tlsBox.isInitialized || !::tvTlsPill.isInitialized) return
        val on = cbTls.isChecked
        val dark = isDarkTheme()
        tlsBox.background = when {
            on && dark -> roundedCard("#17223B", "#6366F1", 8, 1.25f)
            on && !dark -> roundedCard("#E0E7FF", "#6366F1", 8, 1.25f)
            dark -> roundedCard("#111827", "#243248", 8, 1f)
            else -> roundedCard("#FFFFFF", "#CBD5E1", 8, 1f)
        }
        tvTlsPill.text = if (on) "TLS ON" else "TLS OFF"
        tvTlsPill.setTextColor(
            Color.parseColor(
                when {
                    on && dark -> "#A5B4FC"
                    on && !dark -> "#3730A3"
                    else -> "#64748B"
                }
            )
        )
    }

    private fun isDarkTheme(): Boolean =
        getSharedPreferences("litevpn_profile", MODE_PRIVATE).getBoolean("dark_theme", true)

    private fun themedDialog(c: android.content.Context = this): AlertDialog.Builder {
        val style = if (isDarkTheme())
            android.R.style.Theme_DeviceDefault_Dialog_Alert
        else
            android.R.style.Theme_DeviceDefault_Light_Dialog_Alert
        return AlertDialog.Builder(c, style)
    }

    private fun toggleTheme() {
        val next = !isDarkTheme()
        getSharedPreferences("litevpn_profile", MODE_PRIVATE).edit().putBoolean("dark_theme", next).apply()
        applyModTheme()
    }

    private fun applyModTheme() {
        val dark = isDarkTheme()
        val bgColor = Color.parseColor(if (dark) "#0B1020" else "#F1F5F9")
        val barColor = Color.parseColor(if (dark) "#080C18" else "#E2E8F0")
        val cardColor = Color.parseColor(if (dark) "#111827" else "#FFFFFF")
        val strokeColor = Color.parseColor(if (dark) "#243248" else "#CBD5E1")
        val textPrimary = Color.parseColor(if (dark) "#F1F5F9" else "#0F172A")
        val textMuted = Color.parseColor(if (dark) "#94A3B8" else "#475569")
        val hintColor = Color.parseColor(if (dark) "#475569" else "#94A3B8")
        val startColor = Color.parseColor("#10B981")
        val stopColor = Color.parseColor("#EF4444")
        val importColor = Color.parseColor("#6366F1")
        val accentText = Color.parseColor(if (dark) "#38BDF8" else "#0284C7")

        // Sinkronkan warna 3 Spinner DNSTT (wrapper, popup, & teks adapter)
        val spBgHex = if (dark) "#111827" else "#FFFFFF"
        val spBorderHex = if (dark) "#243248" else "#CBD5E1"
        val spTextHex = if (dark) "#F1F5F9" else "#0F172A"
        val spList = listOfNotNull(
            if (::spResolverMode.isInitialized) spResolverMode else null,
            if (::spQtype.isInitialized) spQtype else null,
            if (::spPreset.isInitialized) spPreset else null
        )
        for (sp in spList) {
            sp.setPopupBackgroundDrawable(roundedCard(spBgHex, spBorderHex, 8, 1f))
            (sp.parent as? android.view.View)?.background = roundedCard(spBgHex, spBorderHex, 8, 1f)
            sp.adapter?.let { oldA ->
                val pos = sp.selectedItemPosition.coerceAtLeast(0)
                val lst = sp.onItemSelectedListener
                val items = (0 until oldA.count).map { oldA.getItem(it)?.toString() ?: "" }
                sp.onItemSelectedListener = null
                sp.adapter = object : ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
                    override fun getView(i: Int, cv: View?, pr: ViewGroup): View =
                        (super.getView(i, cv, pr) as TextView).apply {
                            textSize = 12f
                            setTextColor(Color.parseColor(spTextHex))
                            maxLines = 1
                            ellipsize = android.text.TextUtils.TruncateAt.END
                            setPadding(dpPx(8), 0, dpPx(22), 0)
                            gravity = android.view.Gravity.CENTER_VERTICAL
                        }
                    override fun getDropDownView(i: Int, cv: View?, pr: ViewGroup): View =
                        (super.getDropDownView(i, cv, pr) as TextView).apply {
                            textSize = 12f
                            setTextColor(Color.parseColor(spTextHex))
                            setBackgroundColor(Color.parseColor(spBgHex))
                            setPadding(dpPx(12), dpPx(10), dpPx(12), dpPx(10))
                        }
                }
                if (sp === spQtype) ignoreQtypeSpinner = true
                sp.setSelection(pos, false)
                sp.onItemSelectedListener = lst
            }
        }
        window.decorView.setBackgroundColor(bgColor)
        window.statusBarColor = barColor
        window.navigationBarColor = barColor
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            var flags = window.decorView.systemUiVisibility
            flags = if (dark) flags and View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR.inv()
                    else flags or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
            window.decorView.systemUiVisibility = flags
        }

        fun rounded(color: Int, stroke: Int = 0, radius: Float = dpPx(8).toFloat()) = GradientDrawable().apply {
            setColor(color); cornerRadius = radius
            if (stroke != 0) setStroke(dpPx(1).coerceAtLeast(1), stroke)
        }
        fun styleTree(v: android.view.View) {
            when (v) {
                is CheckBox -> {
                    v.isAllCaps = false; v.textSize = 11.5f; v.setTextColor(textPrimary)
                    v.setPadding(0, 0, 0, 0); v.minimumWidth = 0; v.minWidth = 0; v.minimumHeight = 0; v.minHeight = 0
                }
                is android.widget.Button -> {
                    val t = v.text.toString().uppercase()
                    val lp = v.layoutParams as? ViewGroup.MarginLayoutParams
                    v.minimumWidth = 0; v.minWidth = 0; v.minimumHeight = 0; v.minHeight = 0; v.elevation = 0f
                    when (v.tag) {
                        "chip" -> {
                            v.isAllCaps = false; v.textSize = 10.5f; v.setPadding(dpPx(8), dpPx(4), dpPx(8), dpPx(4))
                            v.setTextColor(Color.parseColor("#E0F2FE"))
                            v.background = when {
                                "TEMPLATE" in t -> rounded(Color.parseColor("#0C4A6E"), Color.parseColor("#38BDF8"), dpPx(7).toFloat())
                                t == "HAPUS" -> rounded(Color.parseColor("#450A0A"), Color.parseColor("#F87171"), dpPx(7).toFloat())
                                else -> rounded(Color.parseColor("#172554"), Color.parseColor("#0EA5E9"), dpPx(7).toFloat())
                            }
                            lp?.setMargins(0, dpPx(2), dpPx(4), dpPx(3))
                        }
                        "settings_btn" -> {
                            v.isAllCaps = false; v.textSize = 14f; v.setPadding(0, dpPx(6), 0, dpPx(6))
                            v.setTextColor(textPrimary)
                            v.background = rounded(cardColor, strokeColor, dpPx(8).toFloat())
                            lp?.setMargins(dpPx(3), dpPx(2), 0, dpPx(2))
                        }
                        "tab_dnstt", "tab_xray", "tab_ssh" -> {
                            val act = (v.tag == "tab_dnstt" && activeTab == "dnstt") ||
                                (v.tag == "tab_xray" && activeTab == "xray") ||
                                (v.tag == "tab_ssh" && activeTab == "ssh")
                            v.isAllCaps = false; v.textSize = 11f
                            v.typeface = if (act) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                            v.setPadding(dpPx(6), dpPx(6), dpPx(6), dpPx(6))
                            v.backgroundTintList = null
                            v.setTextColor(if (act) Color.parseColor(if (dark) "#F8FAFC" else "#1E1B4B") else textMuted)
                            v.background = rounded(Color.parseColor(if (act) (if (dark) "#17223B" else "#E0E7FF") else (if (dark) "#0F172A" else "#E2E8F0")), Color.parseColor(if (act) "#6366F1" else (if (dark) "#1E293B" else "#CBD5E1")), dpPx(8).toFloat())
                            lp?.setMargins(if (v.tag == "tab_dnstt") 0 else dpPx(3), dpPx(2), if (v.tag == "tab_ssh") 0 else dpPx(3), dpPx(3))
                        }
                        "mode_btn" -> {
                            v.isAllCaps = false; v.textSize = 11.5f; v.setPadding(dpPx(10), dpPx(6), dpPx(10), dpPx(6))
                            v.setTextColor(Color.WHITE)
                            v.background = rounded(Color.parseColor("#0284C7"), Color.parseColor("#38BDF8"), dpPx(8).toFloat())
                            lp?.setMargins(0, dpPx(3), 0, dpPx(4))
                        }
                        else -> {
                            val logB = "REFRESH" in t || "SALIN" in t || "HAPUS" in t
                            v.isAllCaps = false; v.textSize = if (logB) 10.5f else 11.5f
                            v.setPadding(dpPx(6), dpPx(if (logB) 5 else 6), dpPx(6), dpPx(if (logB) 5 else 6))
                            v.setTextColor(if (logB) textPrimary else Color.WHITE)
                            v.background = when {
                                "START" in t -> rounded(startColor, Color.parseColor("#34D399"), dpPx(8).toFloat())
                                "STOP" in t -> rounded(stopColor, Color.parseColor("#F87171"), dpPx(8).toFloat())
                                "IMPOR" in t || "IMPORT" in t -> rounded(importColor, Color.parseColor("#818CF8"), dpPx(8).toFloat())
                                else -> rounded(cardColor, strokeColor, dpPx(7).toFloat())
                            }
                            lp?.setMargins(if ("START" in t || "REFRESH" in t) 0 else dpPx(3), dpPx(2), if ("HAPUS" in t) 0 else dpPx(3), dpPx(if (logB) 4 else 2))
                        }
                    }
                    if (lp != null) v.layoutParams = lp
                }
                is EditText -> {
                    v.background = rounded(cardColor, strokeColor, dpPx(8).toFloat())
                    v.setTextColor(textPrimary); v.setHintTextColor(hintColor)
                    v.textSize = 12f; v.minimumHeight = dpPx(31); v.minHeight = dpPx(31)
                    if ((v.inputType and InputType.TYPE_TEXT_FLAG_MULTI_LINE) == 0) v.gravity = android.view.Gravity.CENTER_VERTICAL
                    v.setPadding(dpPx(10), dpPx(4), dpPx(10), dpPx(4))
                }
                is android.widget.TextView -> {
                    val t = v.text.toString()
                    when {
                        v.tag == "section" -> {
                            v.setTextColor(accentText)
                            v.background = rounded(Color.parseColor("#111C35"), Color.parseColor("#0EA5E9"), 14f)
                            v.setPadding(20, 12, 20, 12)
                            (v.layoutParams as? android.view.ViewGroup.MarginLayoutParams)?.let { lp ->
                                lp.setMargins(0, 22, 0, 6)
                                v.layoutParams = lp
                            }
                        }
                        t.startsWith("Status:") -> {
                            v.setTextColor(
                                when {
                                    "Gagal" in t || "ERR" in t || "Crash" in t || "dicabut" in t || "Timeout" in t -> Color.parseColor("#F87171")
                                    "Terhubung" in t || "Aktif" in t -> Color.parseColor("#34D399")
                                    else -> Color.parseColor(if (dark) "#CBD5E1" else "#475569")
                                }
                            )
                        }
                        v.tag == "shared_hdr" -> {
                            v.setTextColor(accentText)
                        }
                        t == "JOOS LITE VPN" -> {
                            v.setTextColor(accentText)
                        }
                    }
                }
                is android.view.ViewGroup -> {
                    for (i in 0 until v.childCount) styleTree(v.getChildAt(i))
                }
            }
        }
        updateTlsBoxUi()
        updatePayloadProxyCards()
        window.decorView.post {
            styleTree(window.decorView)
            applyFormLock(isVpnLocked())
        }
    }


    private fun showExportDialog() {
        val profile = currentProfile()
        val options = arrayOf(
            "Salin Link dnstt://",
            "Salin Link vless://",
            "Salin Base64 (Ringkas)",
            "Bagikan JSON (WA / Telegram)"
        )
        themedDialog(this)
            .setTitle("Export / Bagikan Config")
            .setItems(options) { _, which ->
                when (which) {
                    0 -> copyText("dnstt-link", LinkExporter.toDnsttLink(profile))
                    1 -> copyText("vless-link", LinkExporter.toVlessLink(profile))
                    2 -> copyText("config-b64", LinkExporter.toBase64(profile))
                    3 -> {
                        val json = LinkExporter.toJson(profile, pretty = true)
                        val intent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_TEXT, json)
                        }
                        startActivity(Intent.createChooser(intent, "Bagikan Config JSON"))
                    }
                }
            }
            .setNegativeButton("Tutup", null)
            .show()
    }

    private fun copyText(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "Disalin ke clipboard!", Toast.LENGTH_SHORT).show()
    }

    private fun getLocalMobileIps(): List<String> {
        val result = mutableListOf<String>()
        try {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                if (iface.name.startsWith("tun")) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (!addr.isLoopbackAddress && addr is java.net.Inet4Address) {
                        result.add("${addr.hostAddress} (${iface.name})")
                    }
                }
            }
        } catch (_: Exception) {}
        return result
    }
}
