package com.example.litevpn

import android.Manifest
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import java.io.File

class MainActivity : Activity() {

    private val reqVpn = 100
    private val reqNotif = 101

    private lateinit var etDomain: EditText
    private lateinit var etPubkey: EditText
    private lateinit var spResolverMode: Spinner
    private lateinit var etManualResolver: EditText
    private lateinit var spPreset: Spinner
    private lateinit var etUuid: EditText
    private lateinit var etWsPath: EditText
    private lateinit var etWsHost: EditText
    private lateinit var cbTls: CheckBox
    private lateinit var tvStatus: TextView

    private val resolverModes = listOf("auto", "auto_fallback", "manual")
    private val presets = listOf("eco", "balanced", "turbo")

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val txt = intent?.getStringExtra(LiteVpnService.EXTRA_STATUS_TEXT) ?: return
            tvStatus.text = "Status: $txt"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }

        fun label(text: String) = TextView(this).apply { this.text = text }
        fun input(hint: String, value: String) = EditText(this).apply {
            this.hint = hint
            setText(value)
            isSingleLine = true
        }

        val saved = ProfileStore.load(this)

        tvStatus = TextView(this).apply {
            text = "Status: Terputus"
            textSize = 15f
            setPadding(0, 0, 0, pad / 2)
        }
        etDomain = input("NS domain (mis. ns.domainmu.example)", saved.domain)
        etPubkey = input("Pubkey hex (64 karakter)", saved.pubkeyHex)
        spResolverMode = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, resolverModes)
            setSelection(resolverModes.indexOf(saved.resolverMode).coerceAtLeast(0))
        }
        etManualResolver = input("IP resolver manual (mis. 9.9.9.9)", saved.manualResolver)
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

        val btnStart = Button(this).apply {
            text = "Start VPN"
            setOnClickListener { onStartClicked() }
        }
        val btnStop = Button(this).apply {
            text = "Stop VPN"
            setOnClickListener {
                startService(Intent(this@MainActivity, LiteVpnService::class.java).setAction(LiteVpnService.ACTION_STOP))
            }
        }

        listOf(
            tvStatus,
            label("DNSTT Domain"), etDomain,
            label("DNSTT Pubkey (Hex)"), etPubkey,
            label("Mode Resolver"), spResolverMode,
            label("IP Resolver Manual"), etManualResolver,
            label("Preset RAM / KCP"), spPreset,
            label("VLESS UUID"), etUuid,
            label("WS Path"), etWsPath,
            label("WS Host / SNI"), etWsHost,
            cbTls,
            btnStart,
            btnStop
        ).forEach { v ->
            root.addView(v, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ))
        }

        setContentView(ScrollView(this).apply { addView(root) })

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
        readSavedStatus()
    }

    override fun onStop() {
        try {
            unregisterReceiver(statusReceiver)
        } catch (_: Exception) {
        }
        super.onStop()
    }

    private fun readSavedStatus() {
        val f = File(filesDir, "vpn_status.txt")
        if (!f.exists()) return
        val raw = f.readText()
        val msg = raw.substringAfter("|", raw)
        tvStatus.text = "Status: $msg"
    }

    private fun currentProfile(): TunnelProfile = TunnelProfile(
        domain = etDomain.text.toString(),
        pubkeyHex = etPubkey.text.toString(),
        resolverMode = resolverModes[spResolverMode.selectedItemPosition],
        manualResolver = etManualResolver.text.toString(),
        preset = presets[spPreset.selectedItemPosition],
        uuid = etUuid.text.toString(),
        wsPath = etWsPath.text.toString(),
        wsHost = etWsHost.text.toString(),
        tls = cbTls.isChecked
    )

    private fun onStartClicked() {
        val p = currentProfile()
        ProfileStore.save(this, p)
        val prep = VpnService.prepare(this)
        if (prep != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prep, reqVpn)
        } else {
            launchService(p)
        }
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
            .putExtra(LiteVpnService.EXTRA_PRESET, p.preset)
            .putExtra(LiteVpnService.EXTRA_UUID, p.uuid)
            .putExtra(LiteVpnService.EXTRA_WS_PATH, p.wsPath)
            .putExtra(LiteVpnService.EXTRA_WS_HOST, p.wsHost)
            .putExtra(LiteVpnService.EXTRA_TLS, p.tls)
        startForegroundService(i)
    }
}
