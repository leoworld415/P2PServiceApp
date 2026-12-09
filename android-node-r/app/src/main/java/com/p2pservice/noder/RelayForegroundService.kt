package com.p2pservice.noder

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import java.io.File

class RelayForegroundService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    companion object {
        const val CHANNEL_ID = "p2p_node_r_channel"
        const val NOTIF_ID = 2101
        const val EXTRA_MODE = "mode"
        const val EXTRA_BOSS_PIN = "boss_pin"
        const val ACTION_STATUS = "com.p2pservice.noder.STATUS"
        const val EXTRA_STATUS_MSG = "status_msg"
        const val EXTRA_LAN_IP = "lan_ip"
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        acquireLocks()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val prefs = getSharedPreferences("p2p_noder", MODE_PRIVATE)
        val mode = intent?.getStringExtra(EXTRA_MODE) ?: prefs.getString("mode", "relay") ?: "relay"
        val bossPin = intent?.getStringExtra(EXTRA_BOSS_PIN) ?: ""
        prefs.edit().putString("mode", mode).apply()

        val lanIp = NetworkUtil.getWifiLanIp()
        val notif = buildNotification("Node R 運行中 · http://$lanIp:8000 ($mode)")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        val dataDir = File(filesDir, "p2p_data").absolutePath
        val result = try {
            RustCore.startServer(dataDir, lanIp, mode, bossPin)
        } catch (t: Throwable) {
            "ERR:${t.message}"
        }

        val statusIntent = Intent(ACTION_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATUS_MSG, result)
            putExtra(EXTRA_LAN_IP, lanIp)
        }
        sendBroadcast(statusIntent)

        return START_STICKY
    }

    override fun onDestroy() {
        try {
            RustCore.stopServer()
        } catch (_: Throwable) {
        }
        releaseLocks()
        super.onDestroy()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Node R 門市盲遞中繼服務",
                NotificationManager.IMPORTANCE_LOW,
            )
            ch.description = "保持舊 Android 手機作為店內 Node R 掃碼配對站持續運作"
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getActivity(this, 0, openIntent, piFlags)
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("P2PServiceApp · Node R 配對站")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_relay)
            .setOngoing(true)
            .setContentIntent(pi)
            .build()
    }

    @Suppress("DEPRECATION")
    private fun acquireLocks() {
        try {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "P2PNodeR::RelayWakeLock").apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (_: Throwable) {
        }
        try {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val lockMode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            } else {
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            }
            wifiLock = wm.createWifiLock(lockMode, "P2PNodeR::WifiLock").apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (_: Throwable) {
        }
    }

    private fun releaseLocks() {
        try {
            wakeLock?.let { if (it.isHeld) it.release() }
        } catch (_: Throwable) {
        }
        try {
            wifiLock?.let { if (it.isHeld) it.release() }
        } catch (_: Throwable) {
        }
    }
}
