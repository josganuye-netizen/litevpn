package com.example.litevpn

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.Base64
import android.view.Gravity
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
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object ResponseChecker {
    private const val PREF_NAME = "litevpn_profile"
    private const val SOCKS_HOST = "127.0.0.1"
    private const val SOCKS_PORT = 10808
    private const val DEFAULT_UA = "Mozilla/5.0 (Linux; Android 13) LiteVPN-Checker/1.0"

    private val HTTP_METHODS = arrayOf("HEAD", "GET", "OPTIONS", "WS Upgrade", "POST")
    private val HTTP_ROUTES = arrayOf("Direct (Operator)", "Via VPN (127.0.0.1:10808)")
    private val DNS_QTYPES = arrayOf(
        "HTTPS" to 65,
        "TXT" to 16,
        "A" to 1,
        "AAAA" to 28,
        "NS" to 2,
        "CNAME" to 5,
        "MX" to 15,
        "NULL" to 10,
        "ANY" to 255
    )

    private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val STATUS_REGEX = Regex("^HTTP/\\S+\\s+(\\d{3})")
    private val SPLIT_REGEX = Regex("[\\s,;]+")

    private data class Palette(
        val bg: Int,
        val inputBg: Int,
        val border: Int,
        val text: Int,
        val muted: Int,
        val outBg: Int,
        val outText: Int
    )

    private data class HttpTarget(
        val raw: String,
        val host: String,
        val port: Int,
        val useTls: Boolean,
        val path: String
    )

    private data class HttpResult(
        val target: HttpTarget,
        val ok: Boolean,
        val statusCode: Int,
        val statusLine: String,
        val badge: String,
        val report: String,
        val compactLine: String
    )

    private data class ResolverSpec(
        val raw: String,
        val host: String,
        val port: Int,
        val display: String
    )

    private data class DnsResult(
        val resolver: ResolverSpec,
        val ok: Boolean,
        val rcode: Int,
        val rcodeName: String,
        val latencyMs: Long,
        val respBytes: Int,
        val flags: String,
        val counts: String,
        val answers: List<String>,
        val error: String? = null
    )

    fun show(ctx: Context) {
        val prefs = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val isDark = prefs.getBoolean("dark_theme", true)
        val pal = if (isDark) {
            Palette(
                bg = Color.parseColor("#0F172A"),
                inputBg = Color.parseColor("#1E293B"),
                border = Color.parseColor("#334155"),
                text = Color.parseColor("#F1F5F9"),
                muted = Color.parseColor("#94A3B8"),
                outBg = Color.parseColor("#020617"),
                outText = Color.parseColor("#E2E8F0")
            )
        } else {
            Palette(
                bg = Color.parseColor("#F8FAFC"),
                inputBg = Color.parseColor("#FFFFFF"),
                border = Color.parseColor("#CBD5E1"),
                text = Color.parseColor("#0F172A"),
                muted = Color.parseColor("#475569"),
                outBg = Color.parseColor("#0F172A"),
                outText = Color.parseColor("#E2E8F0")
            )
        }

        val mainHandler = Handler(Looper.getMainLooper())
        val runToken = AtomicInteger(0)
        val running = AtomicBoolean(false)
        val cancelled = AtomicBoolean(false)
        var currentMode = prefs.getInt("rc_mode", 0).coerceIn(0, 1)
        var healthyDnsList = emptyList<String>()

        fun dp(v: Int): Int = (v * ctx.resources.displayMetrics.density).toInt()

        fun roundBox(fill: Int, stroke: Int, radiusDp: Int = 8, strokeDp: Int = 1): GradientDrawable {
            return GradientDrawable().apply {
                setColor(fill)
                cornerRadius = dp(radiusDp).toFloat()
                setStroke(dp(strokeDp), stroke)
            }
        }

        fun makeLabel(text: String, topDp: Int = 8): TextView {
            return TextView(ctx).apply {
                this.text = text
                textSize = 11.5f
                setTextColor(pal.muted)
                setPadding(0, dp(topDp), 0, dp(3))
            }
        }

        fun makeInput(hint: String, value: String, multiLine: Boolean = false, numeric: Boolean = false): EditText {
            return EditText(ctx).apply {
                this.hint = hint
                setText(value)
                textSize = 13f
                setTextColor(pal.text)
                setHintTextColor(pal.muted)
                background = roundBox(pal.inputBg, pal.border, 8)
                setPadding(dp(10), dp(8), dp(10), dp(8))
                inputType = when {
                    multiLine -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                    numeric -> InputType.TYPE_CLASS_NUMBER
                    else -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                }
                if (multiLine) {
                    minLines = 2
                    maxLines = 4
                    gravity = Gravity.TOP or Gravity.START
                } else {
                    isSingleLine = true
                }
            }
        }

        fun makeSpinner(items: Array<String>, selected: Int): Spinner {
            val adapter = object : ArrayAdapter<String>(ctx, android.R.layout.simple_spinner_item, items) {
                override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                    val tv = super.getView(position, convertView, parent) as TextView
                    tv.setTextColor(pal.text)
                    tv.textSize = 12.5f
                    tv.setPadding(dp(6), dp(6), dp(6), dp(6))
                    return tv
                }

                override fun getDropDownView(position: Int, convertView: View?, parent: ViewGroup): View {
                    val tv = super.getDropDownView(position, convertView, parent) as TextView
                    tv.setTextColor(pal.text)
                    tv.setBackgroundColor(pal.inputBg)
                    tv.textSize = 13f
                    tv.setPadding(dp(12), dp(10), dp(12), dp(10))
                    return tv
                }
            }
            return Spinner(ctx).apply {
                this.adapter = adapter
                background = roundBox(pal.inputBg, pal.border, 8)
                setSelection(selected.coerceIn(0, items.lastIndex))
            }
        }

        fun makeCheck(text: String, checked: Boolean): CheckBox {
            return CheckBox(ctx).apply {
                this.text = text
                isChecked = checked
                textSize = 12f
                setTextColor(pal.text)
            }
        }

        fun makeActionBtn(label: String, bgHex: String, textHex: String = "#FFFFFF"): Button {
            return Button(ctx).apply {
                text = label
                isAllCaps = false
                textSize = 12.5f
                setTextColor(Color.parseColor(textHex))
                background = roundBox(Color.parseColor(bgHex), Color.parseColor(bgHex), 8, 0)
                setPadding(dp(10), dp(8), dp(10), dp(8))
                minimumHeight = dp(38)
                minHeight = dp(38)
            }
        }

        fun hRow(topDp: Int = 6): LinearLayout {
            return LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                val lp = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                )
                lp.topMargin = dp(topDp)
                layoutParams = lp
            }
        }

        fun lpWeight(weight: Float = 1f, startDp: Int = 0, endDp: Int = 0): LinearLayout.LayoutParams {
            return LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, weight).apply {
                marginStart = dp(startDp)
                marginEnd = dp(endDp)
            }
        }

        val outerScroll = ScrollView(ctx).apply {
            setBackgroundColor(pal.bg)
        }
        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(12), dp(14), dp(12))
        }
        outerScroll.addView(root)

        // Header tab buttons
        val tabRow = hRow(0)
        val btnTabHttp = Button(ctx).apply {
            text = "HTTP / Bug / SNI"
            isAllCaps = false
            textSize = 12f
        }
        val btnTabDns = Button(ctx).apply {
            text = "DNS Resolver (DNSTT)"
            isAllCaps = false
            textSize = 12f
        }
        tabRow.addView(btnTabHttp, lpWeight(1f, 0, 4))
        tabRow.addView(btnTabDns, lpWeight(1f, 4, 0))
        root.addView(tabRow)

        // --- HTTP Panel ---
        val httpPanel = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val etHttpTarget = makeInput(
            "host.com atau https://host.com/ws\n(pisah koma/baris untuk cek massal)",
            prefs.getString("rc_http_target", "") ?: "",
            multiLine = true
        )
        val spRoute = makeSpinner(HTTP_ROUTES, prefs.getInt("rc_http_route", 0))
        val spMethod = makeSpinner(HTTP_METHODS, prefs.getInt("rc_http_method", 0))
        val etHttpPort = makeInput("443", prefs.getString("rc_http_port", "443") ?: "443", numeric = true)
        val etHttpTimeout = makeInput("8", prefs.getString("rc_http_timeout", "8") ?: "8", numeric = true)
        val cbTls = makeCheck("TLS (HTTPS/WSS)", prefs.getBoolean("rc_http_tls", true))
        val cbTrustAll = makeCheck("Trust All Cert", prefs.getBoolean("rc_http_trust_all", true))
        val etHttpHost = makeInput("Opsional (default: target)", prefs.getString("rc_http_host", "") ?: "")
        val etHttpSni = makeInput("Opsional (default: Host/target)", prefs.getString("rc_http_sni", "") ?: "")
        val etHttpPath = makeInput("/", prefs.getString("rc_http_path", "/") ?: "/")
        val etHttpHeaders = makeInput(
            "User-Agent: ...\nX-Online-Host: ...",
            prefs.getString("rc_http_headers", "") ?: "",
            multiLine = true
        )

        cbTls.setOnCheckedChangeListener { _, checked ->
            val p = etHttpPort.text.toString().trim()
            if (checked && (p.isEmpty() || p == "80")) etHttpPort.setText("443")
            if (!checked && (p.isEmpty() || p == "443")) etHttpPort.setText("80")
        }

        httpPanel.addView(makeLabel("Target Host / URL (1 host = detail penuh, banyak = batch)", 10))
        httpPanel.addView(etHttpTarget)

        httpPanel.addView(makeLabel("Jalur & Metode", 8))
        val rRouteMethod = hRow(0)
        rRouteMethod.addView(spRoute, lpWeight(1.3f, 0, 4))
        rRouteMethod.addView(spMethod, lpWeight(0.9f, 4, 0))
        httpPanel.addView(rRouteMethod)

        val rPortTo = hRow(6)
        val colPort = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        colPort.addView(makeLabel("Port", 0))
        colPort.addView(etHttpPort)
        val colTo = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        colTo.addView(makeLabel("Timeout (detik)", 0))
        colTo.addView(etHttpTimeout)
        rPortTo.addView(colPort, lpWeight(1f, 0, 4))
        rPortTo.addView(colTo, lpWeight(1f, 4, 0))
        httpPanel.addView(rPortTo)

        val rChecks = hRow(4)
        rChecks.addView(cbTls, lpWeight(1f, 0, 2))
        rChecks.addView(cbTrustAll, lpWeight(1f, 2, 0))
        httpPanel.addView(rChecks)

        val rHostSni = hRow(2)
        val colHost = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        colHost.addView(makeLabel("Custom Host Header", 0))
        colHost.addView(etHttpHost)
        val colSni = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        colSni.addView(makeLabel("Custom SNI", 0))
        colSni.addView(etHttpSni)
        rHostSni.addView(colHost, lpWeight(1f, 0, 4))
        rHostSni.addView(colSni, lpWeight(1f, 4, 0))
        httpPanel.addView(rHostSni)

        httpPanel.addView(makeLabel("Path", 6))
        httpPanel.addView(etHttpPath)
        httpPanel.addView(makeLabel("Header Tambahan (opsional, 1 per baris: Key: Value)", 6))
        httpPanel.addView(etHttpHeaders)
        root.addView(httpPanel)

        // --- DNS Panel ---
        val dnsPanel = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val etDnsDomain = makeInput(
            "Contoh: domain-dnstt.com atau cloudflare.com",
            prefs.getString("rc_dns_domain", "cloudflare.com") ?: "cloudflare.com"
        )
        val spQtype = makeSpinner(DNS_QTYPES.map { it.first }.toTypedArray(), prefs.getInt("rc_dns_qtype", 0))
        val etDnsTimeout = makeInput("4", prefs.getString("rc_dns_timeout", "4") ?: "4", numeric = true)
        val etDnsResolvers = makeInput(
            "112.215.198.248:53\n1.1.1.1\n8.8.8.8",
            prefs.getString("rc_dns_resolvers", "1.1.1.1\n8.8.8.8\n9.9.9.9") ?: "1.1.1.1\n8.8.8.8\n9.9.9.9",
            multiLine = true
        )
        val cbEdns0 = makeCheck("EDNS0 (1232B)", prefs.getBoolean("rc_dns_edns", true))
        val cbDnsTcp = makeCheck("Gunakan TCP 53", prefs.getBoolean("rc_dns_tcp", false))

        dnsPanel.addView(makeLabel("Domain Uji DNS", 10))
        dnsPanel.addView(etDnsDomain)

        val rQtypeTo = hRow(6)
        val colQtype = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        colQtype.addView(makeLabel("QType", 0))
        colQtype.addView(spQtype)
        val colDnsTo = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        colDnsTo.addView(makeLabel("Timeout (detik)", 0))
        colDnsTo.addView(etDnsTimeout)
        rQtypeTo.addView(colQtype, lpWeight(1.2f, 0, 4))
        rQtypeTo.addView(colDnsTo, lpWeight(0.8f, 4, 0))
        dnsPanel.addView(rQtypeTo)

        val rDnsFlags = hRow(4)
        rDnsFlags.addView(cbEdns0, lpWeight(1f, 0, 2))
        rDnsFlags.addView(cbDnsTcp, lpWeight(1f, 2, 0))
        dnsPanel.addView(rDnsFlags)

        dnsPanel.addView(makeLabel("Daftar Resolver IP / IP:port (pisah koma, spasi, atau baris)", 6))
        dnsPanel.addView(etDnsResolvers)
        root.addView(dnsPanel)

        // --- Action buttons ---
        val btnRow = hRow(10)
        val btnRun = makeActionBtn("Cek Sekarang", "#10B981")
        val btnCopy = makeActionBtn("Salin Hasil", "#334155")
        val btnClear = makeActionBtn("Bersih", "#475569")
        btnRow.addView(btnRun, lpWeight(1.35f, 0, 3))
        btnRow.addView(btnCopy, lpWeight(1f, 3, 3))
        btnRow.addView(btnClear, lpWeight(0.75f, 3, 0))
        root.addView(btnRow)

        val btnCopyHealthy = makeActionBtn("Salin DNS Sehat (NOERROR)", "#0EA5E9").apply {
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        }
        root.addView(btnCopyHealthy)

        // --- Output view ---
        val tvOutTitle = makeLabel("Hasil Pemeriksaan", 10)
        root.addView(tvOutTitle)
        val tvOut = TextView(ctx).apply {
            text = "Siap digunakan.\n• Mode Direct otomatis bypass VPN (lewat jaringan operator).\n• Mode Via VPN memakai SOCKS5 127.0.0.1:10808."
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(pal.outText)
            setTextIsSelectable(true)
            background = roundBox(pal.outBg, pal.border, 8)
            setPadding(dp(10), dp(10), dp(10), dp(10))
            minLines = 7
        }
        root.addView(tvOut)

        fun applyTabUi() {
            val httpActive = currentMode == 0
            httpPanel.visibility = if (httpActive) View.VISIBLE else View.GONE
            dnsPanel.visibility = if (httpActive) View.GONE else View.VISIBLE
            btnTabHttp.background = roundBox(
                if (httpActive) Color.parseColor("#10B981") else pal.inputBg,
                if (httpActive) Color.parseColor("#10B981") else pal.border,
                8
            )
            btnTabHttp.setTextColor(if (httpActive) Color.WHITE else pal.muted)
            btnTabDns.background = roundBox(
                if (!httpActive) Color.parseColor("#0EA5E9") else pal.inputBg,
                if (!httpActive) Color.parseColor("#0EA5E9") else pal.border,
                8
            )
            btnTabDns.setTextColor(if (!httpActive) Color.WHITE else pal.muted)
            if (!running.get()) {
                btnRun.background = roundBox(
                    Color.parseColor(if (httpActive) "#10B981" else "#0EA5E9"),
                    Color.parseColor(if (httpActive) "#10B981" else "#0EA5E9"),
                    8,
                    0
                )
            }
            btnCopyHealthy.visibility = if (!httpActive && healthyDnsList.isNotEmpty()) View.VISIBLE else View.GONE
            prefs.edit().putInt("rc_mode", currentMode).apply()
        }

        fun setRunningUi(isRunning: Boolean) {
            running.set(isRunning)
            if (isRunning) {
                btnRun.text = "Stop"
                btnRun.background = roundBox(Color.parseColor("#EF4444"), Color.parseColor("#EF4444"), 8, 0)
            } else {
                btnRun.text = "Cek Sekarang"
                val hex = if (currentMode == 0) "#10B981" else "#0EA5E9"
                btnRun.background = roundBox(Color.parseColor(hex), Color.parseColor(hex), 8, 0)
            }
        }

        btnTabHttp.setOnClickListener {
            currentMode = 0
            applyTabUi()
        }
        btnTabDns.setOnClickListener {
            currentMode = 1
            applyTabUi()
        }

        btnCopy.setOnClickListener {
            val txt = tvOut.text.toString()
            if (txt.isBlank()) return@setOnClickListener
            copyText(ctx, "LiteVPN Response", txt, "Hasil disalin ke clipboard")
        }
        btnCopyHealthy.setOnClickListener {
            if (healthyDnsList.isEmpty()) return@setOnClickListener
            copyText(ctx, "LiteVPN Healthy DNS", healthyDnsList.joinToString(", "), "${healthyDnsList.size} DNS sehat disalin")
        }
        btnClear.setOnClickListener {
            healthyDnsList = emptyList()
            btnCopyHealthy.visibility = View.GONE
            tvOut.text = ""
        }

        // Keep selection clean when spinner changes
        spRoute.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {}
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnRun.setOnClickListener {
            if (running.get()) {
                runToken.incrementAndGet()
                setRunningUi(false)
                tvOut.append("\n\n[Dihentikan oleh pengguna]")
                return@setOnClickListener
            }

            if (currentMode == 0) {
                val rawTargets = etHttpTarget.text.toString().trim()
                if (rawTargets.isEmpty()) {
                    Toast.makeText(ctx, "Isi target host/URL dulu", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                val viaVpn = spRoute.selectedItemPosition == 1
                val method = HTTP_METHODS[spMethod.selectedItemPosition.coerceIn(0, HTTP_METHODS.lastIndex)]
                val portDef = etHttpPort.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 }
                    ?: if (cbTls.isChecked) 443 else 80
                val timeoutSec = etHttpTimeout.text.toString().trim().toIntOrNull()?.coerceIn(2, 30) ?: 8
                val useTlsDef = cbTls.isChecked
                val trustAll = cbTrustAll.isChecked
                val customHost = etHttpHost.text.toString().trim()
                val customSni = etHttpSni.text.toString().trim()
                val pathRaw = etHttpPath.text.toString().trim()
                val extraHdrRaw = etHttpHeaders.text.toString()

                prefs.edit()
                    .putString("rc_http_target", rawTargets)
                    .putInt("rc_http_route", spRoute.selectedItemPosition)
                    .putInt("rc_http_method", spMethod.selectedItemPosition)
                    .putString("rc_http_port", portDef.toString())
                    .putString("rc_http_timeout", timeoutSec.toString())
                    .putBoolean("rc_http_tls", useTlsDef)
                    .putBoolean("rc_http_trust_all", trustAll)
                    .putString("rc_http_host", customHost)
                    .putString("rc_http_sni", customSni)
                    .putString("rc_http_path", if (pathRaw.isEmpty()) "/" else pathRaw)
                    .putString("rc_http_headers", extraHdrRaw)
                    .apply()

                val items = rawTargets.split(SPLIT_REGEX).map { it.trim() }.filter { it.isNotEmpty() }
                if (items.isEmpty()) return@setOnClickListener
                val targets = items.mapNotNull { parseHttpTarget(it, portDef, useTlsDef, pathRaw) }
                if (targets.isEmpty()) {
                    tvOut.text = "[ERR] Format target tidak valid."
                    return@setOnClickListener
                }

                val extraHeaders = parseExtraHeaders(extraHdrRaw)
                val myToken = runToken.incrementAndGet()
                healthyDnsList = emptyList()
                btnCopyHealthy.visibility = View.GONE
                setRunningUi(true)
                tvOut.text = if (targets.size == 1) {
                    "Memeriksa ${targets[0].host}:${targets[0].port} (${if (viaVpn) "Via VPN" else "Direct"})..."
                } else {
                    "Batch check ${targets.size} target (${if (viaVpn) "Via VPN" else "Direct"}, $method)...\n"
                }

                val t = Thread({
                    if (targets.size == 1) {
                        val res = runHttpCheck(
                            target = targets[0],
                            viaVpn = viaVpn,
                            method = method,
                            customHost = customHost,
                            customSni = customSni,
                            trustAll = trustAll,
                            extraHeaders = extraHeaders,
                            timeoutMs = timeoutSec * 1000
                        )
                        mainHandler.post {
                            if (cancelled.get() || runToken.get() != myToken) return@post
                            tvOut.text = res.report
                            setRunningUi(false)
                        }
                    } else {
                        val lines = ArrayList<String>()
                        var okCount = 0
                        for ((idx, tg) in targets.withIndex()) {
                            if (cancelled.get() || runToken.get() != myToken) return@Thread
                            val res = runHttpCheck(
                                target = tg,
                                viaVpn = viaVpn,
                                method = method,
                                customHost = customHost,
                                customSni = customSni,
                                trustAll = trustAll,
                                extraHeaders = extraHeaders,
                                timeoutMs = timeoutSec * 1000
                            )
                            if (res.ok) okCount++
                            lines.add("${idx + 1}. ${res.compactLine}")
                            val snapshot = buildString {
                                append("Batch $method | ${if (viaVpn) "Via VPN" else "Direct"} | Progres ${idx + 1}/${targets.size}\n")
                                append("────────────────────────────────\n")
                                for (ln in lines) append(ln).append('\n')
                            }
                            mainHandler.post {
                                if (cancelled.get() || runToken.get() != myToken) return@post
                                tvOut.text = snapshot
                            }
                        }
                        val finalTxt = buildString {
                            append("Batch $method | ${if (viaVpn) "Via VPN" else "Direct"} | Selesai $okCount/${targets.size} OK\n")
                            append("────────────────────────────────\n")
                            for (ln in lines) append(ln).append('\n')
                        }
                        mainHandler.post {
                            if (cancelled.get() || runToken.get() != myToken) return@post
                            tvOut.text = finalTxt
                            setRunningUi(false)
                        }
                    }
                }, "litevpn-http-checker")
                t.isDaemon = true
                t.start()
            } else {
                val domain = etDnsDomain.text.toString().trim().trim('.')
                val resolversRaw = etDnsResolvers.text.toString().trim()
                if (domain.isEmpty() || resolversRaw.isEmpty()) {
                    Toast.makeText(ctx, "Isi domain dan minimal 1 resolver DNS", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                val qPair = DNS_QTYPES[spQtype.selectedItemPosition.coerceIn(0, DNS_QTYPES.lastIndex)]
                val timeoutSec = etDnsTimeout.text.toString().trim().toIntOrNull()?.coerceIn(1, 20) ?: 4
                val useEdns = cbEdns0.isChecked
                val useTcp = cbDnsTcp.isChecked

                prefs.edit()
                    .putString("rc_dns_domain", domain)
                    .putInt("rc_dns_qtype", spQtype.selectedItemPosition)
                    .putString("rc_dns_timeout", timeoutSec.toString())
                    .putString("rc_dns_resolvers", resolversRaw)
                    .putBoolean("rc_dns_edns", useEdns)
                    .putBoolean("rc_dns_tcp", useTcp)
                    .apply()

                val resolvers = resolversRaw.split(SPLIT_REGEX).mapNotNull { parseResolver(it) }
                if (resolvers.isEmpty()) {
                    tvOut.text = "[ERR] Format resolver tidak valid (contoh: 1.1.1.1 atau 112.215.198.248:53)."
                    return@setOnClickListener
                }

                val myToken = runToken.incrementAndGet()
                healthyDnsList = emptyList()
                btnCopyHealthy.visibility = View.GONE
                setRunningUi(true)
                tvOut.text = "Menguji ${resolvers.size} resolver ke $domain (${qPair.first}, ${if (useTcp) "TCP" else "UDP"}${if (useEdns) "+EDNS0" else ""})...\n"

                val t = Thread({
                    val results = ArrayList<DnsResult>()
                    for ((idx, r) in resolvers.withIndex()) {
                        if (cancelled.get() || runToken.get() != myToken) return@Thread
                        val res = runDnsCheck(
                            resolver = r,
                            domain = domain,
                            qtype = qPair.second,
                            timeoutMs = timeoutSec * 1000,
                            useEdns = useEdns,
                            useTcp = useTcp
                        )
                        results.add(res)
                        val partial = formatDnsReport(domain, qPair.first, useTcp, useEdns, idx + 1, resolvers.size, results)
                        mainHandler.post {
                            if (cancelled.get() || runToken.get() != myToken) return@post
                            tvOut.text = partial
                        }
                    }
                    val sorted = results.sortedWith(
                        compareBy<DnsResult> {
                            when {
                                it.ok && it.rcode == 0 -> 0
                                it.ok -> 1
                                else -> 2
                            }
                        }.thenBy { it.latencyMs }
                    )
                    val healthy = sorted.filter { it.ok && it.rcode == 0 }.map { it.resolver.display }
                    val finalReport = formatDnsReport(domain, qPair.first, useTcp, useEdns, resolvers.size, resolvers.size, sorted)
                    mainHandler.post {
                        if (cancelled.get() || runToken.get() != myToken) return@post
                        healthyDnsList = healthy
                        tvOut.text = finalReport
                        btnCopyHealthy.visibility = if (healthy.isNotEmpty()) View.VISIBLE else View.GONE
                        setRunningUi(false)
                    }
                }, "litevpn-dns-checker")
                t.isDaemon = true
                t.start()
            }
        }

        applyTabUi()

        val dialog = AlertDialog.Builder(ctx)
            .setTitle("Response Checker")
            .setView(outerScroll)
            .setNegativeButton("Tutup", null)
            .create()
        dialog.setOnDismissListener {
            cancelled.set(true)
            runToken.incrementAndGet()
        }
        dialog.show()
    }

    private fun copyText(ctx: Context, label: String, text: String, okMsg: String) {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(ctx, okMsg, Toast.LENGTH_SHORT).show()
    }

    private fun isIpLiteral(host: String): Boolean {
        return IPV4_REGEX.matches(host) || host.contains(':')
    }

    private fun parseHttpTarget(rawInput: String, defaultPort: Int, defaultTls: Boolean, overridePath: String): HttpTarget? {
        val raw = rawInput.trim()
        if (raw.isEmpty()) return null
        val hasScheme = raw.contains("://")
        val cleanOverride = when {
            overridePath.isBlank() -> ""
            overridePath.startsWith("/") -> overridePath
            else -> "/$overridePath"
        }

        if (hasScheme) {
            return try {
                val uri = URI(raw)
                val scheme = uri.scheme?.lowercase(Locale.US) ?: return null
                val tls = scheme == "https" || scheme == "wss"
                val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
                val port = if (uri.port > 0) uri.port else if (tls) 443 else 80
                val urlPath = buildString {
                    val p = uri.rawPath ?: ""
                    append(if (p.isEmpty()) "/" else p)
                    if (!uri.rawQuery.isNullOrEmpty()) append('?').append(uri.rawQuery)
                }
                val finalPath = if (cleanOverride.isNotEmpty() && cleanOverride != "/") cleanOverride else urlPath
                HttpTarget(raw, host, port, tls, finalPath)
            } catch (_: Throwable) {
                null
            }
        }

        val slashIdx = raw.indexOf('/')
        val hostPort = if (slashIdx >= 0) raw.substring(0, slashIdx) else raw
        val rawUrlPath = if (slashIdx >= 0) raw.substring(slashIdx) else ""
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val end = hostPort.indexOf(']')
            if (end <= 1) return null
            host = hostPort.substring(1, end)
            val rest = hostPort.substring(end + 1)
            port = if (rest.startsWith(":")) rest.substring(1).toIntOrNull()?.takeIf { it in 1..65535 } ?: defaultPort else defaultPort
        } else if (hostPort.count { it == ':' } == 1) {
            val parts = hostPort.split(':', limit = 2)
            host = parts[0].trim()
            port = parts[1].trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: defaultPort
        } else {
            host = hostPort.trim()
            port = defaultPort
        }
        if (host.isEmpty()) return null
        val path = when {
            cleanOverride.isNotEmpty() && cleanOverride != "/" -> cleanOverride
            rawUrlPath.isNotEmpty() -> rawUrlPath
            else -> "/"
        }
        return HttpTarget(raw, host, port, defaultTls, path)
    }

    private fun parseExtraHeaders(raw: String): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>()
        for (line in raw.split('\n')) {
            val trimmed = line.trim().replace("\r", "")
            if (trimmed.isEmpty()) continue
            val idx = trimmed.indexOf(':')
            if (idx <= 0) continue
            val k = trimmed.substring(0, idx).trim()
            val v = trimmed.substring(idx + 1).trim()
            if (k.isNotEmpty()) out.add(k to v)
        }
        return out
    }

    private fun buildTrustAllSslContext(): SSLContext {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        return SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(tm), SecureRandom())
        }
    }

    private fun socks5Connect(host: String, port: Int, timeoutMs: Int): Socket {
        val hostBytes = host.toByteArray(Charsets.US_ASCII)
        require(hostBytes.size in 1..255) { "Host terlalu panjang untuk SOCKS5" }
        val sock = Socket()
        try {
            sock.connect(InetSocketAddress(SOCKS_HOST, SOCKS_PORT), minOf(timeoutMs, 3000))
            sock.soTimeout = timeoutMs
            val out = sock.getOutputStream()
            val inp = DataInputStream(BufferedInputStream(sock.getInputStream()))
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val auth = ByteArray(2)
            inp.readFully(auth)
            if ((auth[0].toInt() and 0xFF) != 0x05 || (auth[1].toInt() and 0xFF) != 0x00) {
                throw IllegalStateException("SOCKS5 auth gagal (pastikan VPN aktif)")
            }
            val req = ByteArrayOutputStream()
            req.write(0x05)
            req.write(0x01) // CONNECT
            req.write(0x00)
            req.write(0x03) // DOMAINNAME
            req.write(hostBytes.size)
            req.write(hostBytes)
            req.write((port ushr 8) and 0xFF)
            req.write(port and 0xFF)
            out.write(req.toByteArray())
            out.flush()

            val hdr = ByteArray(4)
            inp.readFully(hdr)
            val rep = hdr[1].toInt() and 0xFF
            if (rep != 0x00) {
                val desc = when (rep) {
                    1 -> "general failure"
                    2 -> "not allowed"
                    3 -> "network unreachable"
                    4 -> "host unreachable"
                    5 -> "connection refused"
                    6 -> "TTL expired"
                    else -> "kode $rep"
                }
                throw IllegalStateException("SOCKS5 CONNECT gagal: $desc")
            }
            when (hdr[3].toInt() and 0xFF) {
                0x01 -> inp.readFully(ByteArray(4))
                0x04 -> inp.readFully(ByteArray(16))
                0x03 -> {
                    val len = inp.readUnsignedByte()
                    inp.readFully(ByteArray(len))
                }
                else -> throw IllegalStateException("SOCKS5 atyp tidak dikenal")
            }
            inp.readFully(ByteArray(2)) // BND.PORT
            return sock
        } catch (t: Throwable) {
            try { sock.close() } catch (_: Throwable) {}
            throw t
        }
    }

    private fun readHeaderBytes(inp: BufferedInputStream, maxBytes: Int = 32768): ByteArray {
        val out = ByteArrayOutputStream()
        var state = 0
        var prev = -1
        while (out.size() < maxBytes) {
            val b = inp.read()
            if (b == -1) break
            out.write(b)
            if (prev == '\r'.code && b == '\n'.code) {
                state = if (state == 1) 2 else 1
            } else if (prev == '\n'.code && b == '\n'.code) {
                state = 2
            } else if (b != '\r'.code) {
                state = 0
            }
            if (state == 2) break
            prev = b
        }
        return out.toByteArray()
    }

    private fun runHttpCheck(
        target: HttpTarget,
        viaVpn: Boolean,
        method: String,
        customHost: String,
        customSni: String,
        trustAll: Boolean,
        extraHeaders: List<Pair<String, String>>,
        timeoutMs: Int
    ): HttpResult {
        val tStart = System.nanoTime()
        var dnsMs = -1L
        var tcpMs = -1L
        var tlsMs = -1L
        var httpMs = -1L
        var resolvedIps = emptyList<String>()
        var connectedIp = ""
        var tlsInfo: String? = null
        var rawSock: Socket? = null
        var activeSock: Socket? = null

        val hostHeaderBase = if (customHost.isNotBlank()) customHost else target.host
        val hostHeader = if (hostHeaderBase.contains(":") ||
            (target.useTls && target.port == 443) ||
            (!target.useTls && target.port == 80)
        ) {
            hostHeaderBase
        } else {
            "$hostHeaderBase:${target.port}"
        }
        val sniTarget = when {
            customSni.isNotBlank() -> customSni
            customHost.isNotBlank() -> customHost.substringBefore(':')
            else -> target.host
        }

        try {
            if (viaVpn) {
                val tTcp = System.nanoTime()
                rawSock = socks5Connect(target.host, target.port, timeoutMs)
                tcpMs = (System.nanoTime() - tTcp) / 1_000_000L
                connectedIp = "via $SOCKS_HOST:$SOCKS_PORT"
            } else {
                val tDns = System.nanoTime()
                val addrs = InetAddress.getAllByName(target.host).sortedBy { if (it is Inet4Address) 0 else 1 }
                dnsMs = (System.nanoTime() - tDns) / 1_000_000L
                resolvedIps = addrs.mapNotNull { it.hostAddress }
                val dest = addrs.firstOrNull() ?: throw IllegalStateException("DNS kosong")
                connectedIp = dest.hostAddress ?: target.host

                val tTcp = System.nanoTime()
                val s = Socket()
                s.connect(InetSocketAddress(dest, target.port), timeoutMs)
                s.soTimeout = timeoutMs
                tcpMs = (System.nanoTime() - tTcp) / 1_000_000L
                rawSock = s
            }

            if (target.useTls) {
                val tTls = System.nanoTime()
                val factory = if (trustAll) {
                    buildTrustAllSslContext().socketFactory
                } else {
                    SSLSocketFactory.getDefault() as SSLSocketFactory
                }
                val ssl = factory.createSocket(rawSock, sniTarget, target.port, true) as SSLSocket
                ssl.soTimeout = timeoutMs
                val params = ssl.sslParameters ?: SSLParameters()
                if (!isIpLiteral(sniTarget)) {
                    try {
                        params.serverNames = listOf(SNIHostName(sniTarget))
                    } catch (_: Throwable) {}
                }
                if (!trustAll && !isIpLiteral(sniTarget)) {
                    params.endpointIdentificationAlgorithm = "HTTPS"
                }
                ssl.sslParameters = params
                ssl.startHandshake()
                tlsMs = (System.nanoTime() - tTls) / 1_000_000L
                activeSock = ssl

                val sess = ssl.session
                val cert = sess.peerCertificates.firstOrNull() as? X509Certificate
                tlsInfo = buildString {
                    append("${sess.protocol} | ${sess.cipherSuite} | SNI=$sniTarget")
                    if (cert != null) {
                        val df = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply {
                            timeZone = TimeZone.getTimeZone("UTC")
                        }
                        append("\n  Subject : ${cert.subjectX500Principal.name}")
                        append("\n  Issuer  : ${cert.issuerX500Principal.name}")
                        append("\n  Berlaku : s.d. ${df.format(cert.notAfter)} UTC")
                        val sans = try {
                            cert.subjectAlternativeNames
                                ?.mapNotNull { entry ->
                                    val t = entry.getOrNull(0) as? Int
                                    if (t == 2 || t == 7) entry.getOrNull(1)?.toString() else null
                                }
                                ?.take(6)
                                ?: emptyList()
                        } catch (_: Throwable) {
                            emptyList()
                        }
                        if (sans.isNotEmpty()) append("\n  SAN     : ${sans.joinToString(", ")}")
                    }
                }
            } else {
                activeSock = rawSock
            }

            val isWs = method == "WS Upgrade"
            val reqVerb = if (isWs) "GET" else method
            val hasCustomUa = extraHeaders.any { it.first.equals("user-agent", ignoreCase = true) }
            val hasCustomHostHdr = extraHeaders.any { it.first.equals("host", ignoreCase = true) }
            val req = buildString {
                append("$reqVerb ${target.path} HTTP/1.1\r\n")
                if (!hasCustomHostHdr) append("Host: $hostHeader\r\n")
                if (!hasCustomUa) append("User-Agent: $DEFAULT_UA\r\n")
                append("Accept: */*\r\n")
                if (isWs) {
                    val keyBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
                    val wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
                    append("Upgrade: websocket\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Sec-WebSocket-Key: $wsKey\r\n")
                    append("Sec-WebSocket-Version: 13\r\n")
                } else {
                    append("Connection: close\r\n")
                }
                if (method == "POST") append("Content-Length: 0\r\n")
                for ((k, v) in extraHeaders) {
                    append("$k: $v\r\n")
                }
                append("\r\n")
            }

            val tHttp = System.nanoTime()
            val out = activeSock.getOutputStream()
            out.write(req.toByteArray(Charsets.ISO_8859_1))
            out.flush()

            val inp = BufferedInputStream(activeSock.getInputStream())
            val hdrBytes = readHeaderBytes(inp)
            httpMs = (System.nanoTime() - tHttp) / 1_000_000L
            val totalMs = (System.nanoTime() - tStart) / 1_000_000L

            if (hdrBytes.isEmpty()) {
                return HttpResult(
                    target = target,
                    ok = false,
                    statusCode = 0,
                    statusLine = "Empty response (server menutup koneksi)",
                    badge = "[EMPTY]",
                    report = "[EMPTY] ${target.host}:${target.port}\nTotal: ${totalMs} ms | IP: $connectedIp\nServer tidak mengirim balasan HTTP.",
                    compactLine = "[EMPTY] ${target.host}:${target.port} | ${totalMs}ms | $connectedIp"
                )
            }

            val hdrText = String(hdrBytes, Charsets.ISO_8859_1)
            val rawLines = hdrText.split("\r\n", "\n").filter { it.isNotEmpty() }
            val statusLine = rawLines.firstOrNull() ?: "(tanpa status line)"
            val code = STATUS_REGEX.find(statusLine)?.groupValues?.get(1)?.toIntOrNull() ?: 0
            val headers = rawLines.drop(1).mapNotNull { ln ->
                val i = ln.indexOf(':')
                if (i <= 0) null else ln.substring(0, i).trim() to ln.substring(i + 1).trim()
            }

            val bodyPreview = if (!isWs && method != "HEAD" && code !in listOf(101, 204, 304)) {
                try {
                    activeSock.soTimeout = minOf(timeoutMs, 1200)
                    val buf = ByteArray(512)
                    val n = inp.read(buf)
                    if (n > 0) {
                        String(buf, 0, n, Charsets.UTF_8)
                            .map { ch -> if (ch == '\n' || ch == '\r' || ch == '\t' || ch.code in 32..126) ch else '.' }
                            .joinToString("")
                            .trim()
                    } else ""
                } catch (_: Throwable) {
                    ""
                }
            } else ""

            val badge = when (code) {
                101 -> "[WS 101]"
                in 200..299 -> "[OK $code]"
                in 300..399 -> "[REDIR $code]"
                in 400..499 -> "[WARN $code]"
                in 500..599 -> "[ERR $code]"
                else -> "[RESP]"
            }
            val serverVal = headers.firstOrNull { it.first.equals("server", true) }?.second ?: "-"
            val locVal = headers.firstOrNull { it.first.equals("location", true) }?.second
            val cfRay = headers.firstOrNull { it.first.equals("cf-ray", true) }?.second
            val upgradeVal = headers.firstOrNull { it.first.equals("upgrade", true) }?.second
            val ctypeVal = headers.firstOrNull { it.first.equals("content-type", true) }?.second

            val report = buildString {
                append("$badge $statusLine\n")
                append("Target : ${if (target.useTls) "https" else "http"}://${target.host}:${target.port}${target.path}\n")
                append("Jalur  : ${if (viaVpn) "Via VPN (SOCKS5)" else "Direct (Operator)"} | Metode: $method\n")
                append("Waktu  : Total ${totalMs} ms")
                if (dnsMs >= 0) append(" (DNS ${dnsMs} | TCP ${tcpMs}") else append(" (TCP ${tcpMs}")
                if (tlsMs >= 0) append(" | TLS ${tlsMs}")
                append(" | HTTP ${httpMs})\n")
                if (resolvedIps.isNotEmpty()) {
                    append("IP     : ${resolvedIps.take(4).joinToString(", ")}\n")
                } else {
                    append("IP     : $connectedIp\n")
                }
                if (hostHeader != target.host || customSni.isNotBlank()) {
                    append("Header : Host=$hostHeader | SNI=$sniTarget\n")
                }
                if (tlsInfo != null) {
                    append("TLS    : $tlsInfo\n")
                }
                append("────────────────────────────────\n")
                append("Ringkasan: Server=$serverVal")
                if (upgradeVal != null) append(" | Upgrade=$upgradeVal")
                if (cfRay != null) append(" | CF-Ray=$cfRay")
                if (ctypeVal != null) append(" | Type=${ctypeVal.take(48)}")
                append('\n')
                if (locVal != null) append("Location : $locVal\n")
                append("────────────────────────────────\n")
                append("Header Respons (${headers.size}):\n")
                for ((k, v) in headers.take(40)) {
                    append("  $k: ${v.take(240)}\n")
                }
                if (headers.size > 40) append("  ... (+${headers.size - 40} header lagi)\n")
                if (bodyPreview.isNotEmpty()) {
                    append("────────────────────────────────\n")
                    append("Cuplikan Body:\n$bodyPreview")
                }
            }

            val compactServer = if (serverVal == "-") "" else " | ${serverVal.take(24)}"
            val compactLoc = if (locVal != null) " -> ${locVal.take(36)}" else ""
            val compactLine = "$badge ${target.host}:${target.port} | ${totalMs}ms$compactServer$compactLoc"
            val isOk = code in 100..399
            return HttpResult(target, isOk, code, statusLine, badge, report, compactLine)
        } catch (t: Throwable) {
            val totalMs = (System.nanoTime() - tStart) / 1_000_000L
            val errMsg = "${t.javaClass.simpleName}: ${t.message ?: "gagal"}"
            val hint = if (errMsg.contains("SSL", true) && !trustAll) {
                "\nTip: Aktifkan 'Trust All Cert' jika menguji SNI/cert self-signed."
            } else ""
            return HttpResult(
                target = target,
                ok = false,
                statusCode = 0,
                statusLine = errMsg,
                badge = "[ERR]",
                report = "[ERR] ${target.host}:${target.port}\nJalur  : ${if (viaVpn) "Via VPN (SOCKS5)" else "Direct (Operator)"}\nWaktu  : ${totalMs} ms\nDetail : $errMsg$hint",
                compactLine = "[ERR] ${target.host}:${target.port} | ${totalMs}ms | ${errMsg.take(48)}"
            )
        } finally {
            try { activeSock?.close() } catch (_: Throwable) {}
            if (rawSock !== activeSock) {
                try { rawSock?.close() } catch (_: Throwable) {}
            }
        }
    }

    private fun parseResolver(rawInput: String): ResolverSpec? {
        val raw = rawInput.trim()
        if (raw.isEmpty()) return null
        val host: String
        val port: Int
        if (raw.startsWith("[")) {
            val end = raw.indexOf(']')
            if (end <= 1) return null
            host = raw.substring(1, end)
            val rest = raw.substring(end + 1)
            port = if (rest.startsWith(":")) {
                rest.substring(1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            } else {
                53
            }
        } else if (raw.count { it == ':' } == 1) {
            val parts = raw.split(':', limit = 2)
            host = parts[0].trim()
            port = parts[1].trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        } else {
            host = raw
            port = 53
        }
        if (host.isEmpty()) return null
        val display = if (host.contains(':')) "[$host]:$port" else "$host:$port"
        return ResolverSpec(raw, host, port, display)
    }

    private fun buildDnsQuery(domain: String, qtype: Int, useEdns: Boolean): Pair<Int, ByteArray> {
        val id = SecureRandom().nextInt(65536)
        val out = ByteArrayOutputStream()
        // Header (12 bytes)
        out.write((id ushr 8) and 0xFF)
        out.write(id and 0xFF)
        out.write(0x01) // RD = 1
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(if (useEdns) 0x01 else 0x00) // ARCOUNT
        // QNAME
        for (lbl in domain.trim('.').split('.')) {
            if (lbl.isEmpty()) continue
            val b = lbl.toByteArray(Charsets.US_ASCII)
            require(b.size in 1..63) { "Label DNS tidak valid: $lbl" }
            out.write(b.size)
            out.write(b)
        }
        out.write(0x00)
        // QTYPE & QCLASS=IN
        out.write((qtype ushr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01)
        // Optional EDNS0 OPT RR (UDP payload 1232)
        if (useEdns) {
            out.write(0x00) // root
            out.write(0x00); out.write(41) // OPT
            out.write(0x04); out.write(0xD0) // 1232
            out.write(0x00); out.write(0x00); out.write(0x00); out.write(0x00) // TTL/ext rcode
            out.write(0x00); out.write(0x00) // RDLEN = 0
        }
        return id to out.toByteArray()
    }

    private fun readDnsName(buf: ByteArray, pktLen: Int, start: Int): Pair<String, Int> {
        val parts = ArrayList<String>()
        var pos = start
        var jumped = false
        var endPos = start
        var jumps = 0
        while (pos in 0 until pktLen && jumps < 16) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endPos = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= pktLen) {
                    if (!jumped) endPos = pktLen
                    break
                }
                val ptr = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (!jumped) endPos = pos + 2
                jumped = true
                pos = ptr
                jumps++
                continue
            }
            pos++
            if (pos + len > pktLen) {
                if (!jumped) endPos = pktLen
                break
            }
            parts.add(String(buf, pos, len, Charsets.ISO_8859_1))
            pos += len
            if (!jumped) endPos = pos
        }
        val name = if (parts.isEmpty()) "." else parts.joinToString(".")
        return name to endPos
    }

    private fun u16(buf: ByteArray, off: Int): Int {
        return ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)
    }

    private fun rcodeLabel(code: Int): String = when (code) {
        0 -> "NOERROR"
        1 -> "FORMERR"
        2 -> "SERVFAIL"
        3 -> "NXDOMAIN"
        4 -> "NOTIMP"
        5 -> "REFUSED"
        else -> "RCODE$code"
    }

    private fun parseHttpsRdata(buf: ByteArray, start: Int, end: Int): String {
        if (start + 2 > end) return "${end - start}B"
        val prio = u16(buf, start)
        val (target, paramsStart) = readDnsName(buf, end, start + 2)
        var alpn = ""
        var p = paramsStart
        while (p + 4 <= end) {
            val key = u16(buf, p)
            val vLen = u16(buf, p + 2)
            p += 4
            if (p + vLen > end) break
            if (key == 1) {
                val list = ArrayList<String>()
                var ap = p
                while (ap < p + vLen) {
                    val l = buf[ap].toInt() and 0xFF
                    ap++
                    if (ap + l > p + vLen) break
                    list.add(String(buf, ap, l, Charsets.US_ASCII))
                    ap += l
                }
                if (list.isNotEmpty()) alpn = " alpn=${list.joinToString(",")}"
            }
            p += vLen
        }
        return "prio=$prio target=$target$alpn (${end - start}B)"
    }

    private fun runDnsCheck(
        resolver: ResolverSpec,
        domain: String,
        qtype: Int,
        timeoutMs: Int,
        useEdns: Boolean,
        useTcp: Boolean
    ): DnsResult {
        val t0 = System.nanoTime()
        return try {
            val (reqId, query) = buildDnsQuery(domain, qtype, useEdns)
            val addr = InetAddress.getByName(resolver.host)
            val respBuf: ByteArray
            val respLen: Int

            if (useTcp) {
                Socket().use { s ->
                    s.connect(InetSocketAddress(addr, resolver.port), timeoutMs)
                    s.soTimeout = timeoutMs
                    val dos = DataOutputStream(s.getOutputStream())
                    dos.writeShort(query.size)
                    dos.write(query)
                    dos.flush()
                    val dis = DataInputStream(BufferedInputStream(s.getInputStream()))
                    val len = dis.readUnsignedShort()
                    respBuf = ByteArray(len)
                    dis.readFully(respBuf)
                    respLen = len
                }
            } else {
                DatagramSocket().use { ds ->
                    ds.soTimeout = timeoutMs
                    ds.send(DatagramPacket(query, query.size, addr, resolver.port))
                    val pktBuf = ByteArray(4096)
                    val pkt = DatagramPacket(pktBuf, pktBuf.size)
                    ds.receive(pkt)
                    respBuf = pktBuf
                    respLen = pkt.length
                }
            }
            val elapsed = (System.nanoTime() - t0) / 1_000_000L
            if (respLen < 12) {
                return DnsResult(resolver, false, -1, "BADPKT", elapsed, respLen, "", "", emptyList(), "Respons terlalu pendek")
            }
            val respId = u16(respBuf, 0)
            if (respId != reqId) {
                return DnsResult(resolver, false, -1, "IDMISMATCH", elapsed, respLen, "", "", emptyList(), "TXID tidak cocok")
            }
            val flagsVal = u16(respBuf, 2)
            val rcode = flagsVal and 0x0F
            val flagStr = buildList {
                if ((flagsVal and 0x0400) != 0) add("AA")
                if ((flagsVal and 0x0200) != 0) add("TC")
                if ((flagsVal and 0x0080) != 0) add("RA")
                if ((flagsVal and 0x0020) != 0) add("AD")
            }.joinToString(",")
            val qd = u16(respBuf, 4)
            val an = u16(respBuf, 6)
            val ns = u16(respBuf, 8)
            val ar = u16(respBuf, 10)

            var pos = 12
            repeat(qd) {
                if (pos >= respLen) return@repeat
                pos = readDnsName(respBuf, respLen, pos).second + 4
            }
            val answers = ArrayList<String>()
            repeat(an) {
                if (pos + 10 > respLen) return@repeat
                val afterName = readDnsName(respBuf, respLen, pos).second
                if (afterName + 10 > respLen) return@repeat
                val rType = u16(respBuf, afterName)
                val rdLen = u16(respBuf, afterName + 8)
                val rdStart = afterName + 10
                val rdEnd = rdStart + rdLen
                if (rdEnd > respLen) return@repeat
                if (answers.size < 6) {
                    val preview = when (rType) {
                        1 -> if (rdLen == 4) {
                            "A " + (0..3).joinToString(".") { (respBuf[rdStart + it].toInt() and 0xFF).toString() }
                        } else "A (${rdLen}B)"
                        28 -> if (rdLen == 16) {
                            "AAAA " + (InetAddress.getByAddress(respBuf.copyOfRange(rdStart, rdEnd)).hostAddress ?: "")
                        } else "AAAA (${rdLen}B)"
                        2 -> "NS " + readDnsName(respBuf, respLen, rdStart).first
                        5 -> "CNAME " + readDnsName(respBuf, respLen, rdStart).first
                        12 -> "PTR " + readDnsName(respBuf, respLen, rdStart).first
                        15 -> if (rdLen >= 3) {
                            "MX ${u16(respBuf, rdStart)} " + readDnsName(respBuf, respLen, rdStart + 2).first
                        } else "MX (${rdLen}B)"
                        16 -> {
                            val chunks = ArrayList<String>()
                            var tp = rdStart
                            while (tp < rdEnd) {
                                val cl = respBuf[tp].toInt() and 0xFF
                                tp++
                                if (tp + cl > rdEnd) break
                                chunks.add(String(respBuf, tp, cl, Charsets.ISO_8859_1))
                                tp += cl
                            }
                            "TXT " + chunks.joinToString("").take(90)
                        }
                        65 -> "HTTPS " + parseHttpsRdata(respBuf, rdStart, rdEnd)
                        else -> "TYPE$rType (${rdLen}B)"
                    }
                    answers.add(preview)
                }
                pos = rdEnd
            }

            DnsResult(
                resolver = resolver,
                ok = true,
                rcode = rcode,
                rcodeName = rcodeLabel(rcode),
                latencyMs = elapsed,
                respBytes = respLen,
                flags = flagStr.ifEmpty { "-" },
                counts = "AN=$an NS=$ns AR=$ar",
                answers = answers
            )
        } catch (t: Throwable) {
            val elapsed = (System.nanoTime() - t0) / 1_000_000L
            val isTo = t.javaClass.simpleName.contains("Timeout", true) ||
                (t.message?.contains("timed out", true) == true)
            DnsResult(
                resolver = resolver,
                ok = false,
                rcode = -1,
                rcodeName = if (isTo) "TIMEOUT" else "ERR",
                latencyMs = elapsed,
                respBytes = 0,
                flags = "",
                counts = "",
                answers = emptyList(),
                error = if (isTo) null else "${t.javaClass.simpleName}: ${t.message ?: ""}".trim()
            )
        }
    }

    private fun formatDnsReport(
        domain: String,
        qtypeName: String,
        useTcp: Boolean,
        useEdns: Boolean,
        done: Int,
        total: Int,
        results: List<DnsResult>
    ): String {
        val okCount = results.count { it.ok && it.rcode == 0 }
        return buildString {
            append("DNS $qtypeName -> $domain | ${if (useTcp) "TCP" else "UDP"}${if (useEdns) "+EDNS0" else ""}\n")
            append("Progres: $done/$total | NOERROR: $okCount\n")
            append("────────────────────────────────\n")
            for (r in results) {
                val tag = when {
                    r.ok && r.rcode == 0 -> "[OK]"
                    r.ok -> "[${r.rcodeName}]"
                    else -> "[${r.rcodeName}]"
                }
                append("$tag ${r.resolver.display} | ${r.latencyMs}ms")
                if (r.ok) {
                    append(" | ${r.rcodeName} | ${r.respBytes}B | ${r.counts} | ${r.flags}\n")
                    for (ans in r.answers) {
                        append("    -> $ans\n")
                    }
                } else {
                    append('\n')
                    if (!r.error.isNullOrEmpty()) append("    -> ${r.error}\n")
                }
            }
        }
    }
}
