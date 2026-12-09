package com.p2pservice.noder

import java.net.Inet4Address
import java.net.NetworkInterface

object NetworkUtil {
    /**
     * Detects the Android phone's RFC 1918 Wi-Fi / LAN IPv4 address
     * (prefers 192.168.x.x -> 10.x.x.x -> 172.16-31.x.x, avoids cellular/VPN CGNAT).
     */
    fun getWifiLanIp(): String {
        val candidates = mutableListOf<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (isRfc1918(ip)) {
                            // Prefer wlan* interfaces at the front
                            if (nif.name.startsWith("wlan") || nif.name.startsWith("eth")) {
                                candidates.add(0, ip)
                            } else {
                                candidates.add(ip)
                            }
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }

        for (prefix in listOf("192.168.", "10.", "172.")) {
            val found = candidates.firstOrNull { it.startsWith(prefix) }
            if (found != null) return found
        }
        return candidates.firstOrNull() ?: "127.0.0.1"
    }

    private fun isRfc1918(ip: String): Boolean {
        val parts = ip.split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return false
        return (parts[0] == 192 && parts[1] == 168) ||
            (parts[0] == 10) ||
            (parts[0] == 172 && parts[1] in 16..31)
    }
}
