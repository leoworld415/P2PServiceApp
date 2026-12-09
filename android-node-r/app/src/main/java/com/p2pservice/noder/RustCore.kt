package com.p2pservice.noder

object RustCore {
    init {
        System.loadLibrary("p2p_android_jni")
    }

    @JvmStatic
    external fun startServer(
        dataDir: String,
        lanIp: String,
        mode: String,
        bossPin: String,
    ): String

    @JvmStatic
    external fun stopServer()

    @JvmStatic
    external fun detectLanIp(): String
}
