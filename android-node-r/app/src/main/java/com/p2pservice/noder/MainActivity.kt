package com.p2pservice.noder

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {

    private lateinit var webView: WebView
    private lateinit var statusLabel: TextView
    private lateinit var modeBtn: Button
    private val handler = Handler(Looper.getMainLooper())
    private var currentMode = "relay"
    private var loadAttempts = 0

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Keep the old Android phone screen glowing as a store counter QR stand
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1001)
            }
        }

        val prefs = getSharedPreferences("p2p_noder", MODE_PRIVATE)
        currentMode = prefs.getString("mode", "relay") ?: "relay"

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0F172A"))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor("#1E293B"))
            setPadding(24, 18, 24, 18)
        }

        statusLabel = TextView(this).apply {
            text = "正在啟動 Node R..."
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 13f
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        modeBtn = Button(this).apply {
            text = modeButtonLabel()
            textSize = 12f
            setOnClickListener { promptSwitchMode() }
        }

        val reloadBtn = Button(this).apply {
            text = "重整"
            textSize = 12f
            setOnClickListener {
                startRelayService(currentMode, "")
                loadKioskDelayed(350)
            }
        }

        topBar.addView(statusLabel)
        topBar.addView(modeBtn)
        topBar.addView(reloadBtn)

        webView = WebView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
            setBackgroundColor(Color.parseColor("#0F172A"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            webViewClient = object : WebViewClient() {
                override fun onReceivedError(
                    view: WebView?,
                    request: WebResourceRequest?,
                    error: WebResourceError?,
                ) {
                    if (request?.isForMainFrame == true && loadAttempts < 12) {
                        loadAttempts++
                        loadKioskDelayed(400)
                    }
                }
            }
        }

        root.addView(topBar)
        root.addView(webView)
        setContentView(root)

        startRelayService(currentMode, "")
        loadKioskDelayed(450)
    }

    private fun modeButtonLabel(): String {
        return if (currentMode == "all") "模式：全開(R+A+B)" else "模式：純中繼(Node R)"
    }

    private fun startRelayService(mode: String, bossPin: String) {
        currentMode = mode
        modeBtn.text = modeButtonLabel()
        val lanIp = NetworkUtil.getWifiLanIp()
        statusLabel.text = "Wi-Fi IP: $lanIp:8000"

        val intent = Intent(this, RelayForegroundService::class.java).apply {
            putExtra(RelayForegroundService.EXTRA_MODE, mode)
            putExtra(RelayForegroundService.EXTRA_BOSS_PIN, bossPin)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun loadKioskDelayed(delayMs: Long) {
        handler.postDelayed({
            webView.loadUrl("http://127.0.0.1:8000/kiosk")
        }, delayMs)
    }

    private fun promptSwitchMode() {
        val nextMode = if (currentMode == "relay") "all" else "relay"
        if (nextMode == "all") {
            val input = EditText(this).apply {
                hint = "設定老闆密碼（至少 4 碼，例如 246810）"
                inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            }
            AlertDialog.Builder(this)
                .setTitle("切換為「單機全開免裝模式」")
                .setMessage("此模式會在舊手機同時啟動 Node R + A + B，老闆與技師手機免裝 App 掃碼即用。請設定 Node B 老闆密碼：")
                .setView(input)
                .setPositiveButton("切換並啟動") { _, _ ->
                    val pin = input.text.toString().trim()
                    if (pin.length < 4) {
                        Toast.makeText(this, "密碼至少需要 4 碼", Toast.LENGTH_SHORT).show()
                        return@setPositiveButton
                    }
                    loadAttempts = 0
                    startRelayService("all", pin)
                    loadKioskDelayed(600)
                }
                .setNegativeButton("取消", null)
                .show()
        } else {
            AlertDialog.Builder(this)
                .setTitle("切換為「純中繼掃碼配對模式」")
                .setMessage("舊手機僅執行 Node R 盲遞中繼（約 5 MB 記憶體、不存任何私鑰），老闆與技師各自用自己的裝置掃碼配對。")
                .setPositiveButton("切換") { _, _ ->
                    loadAttempts = 0
                    startRelayService("relay", "")
                    loadKioskDelayed(600)
                }
                .setNegativeButton("取消", null)
                .show()
        }
    }
}
