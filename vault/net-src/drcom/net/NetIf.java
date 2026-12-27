package com.drcom.net;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.util.Enumeration;

/**
 * 网络接口解析：按名称前缀（默认 wlan）找到第一个有 IPv4 且已启用的接口，
 * 与 shell 侧 get_wifi_if() 的判定规则一致（/sys/class/net/wlan* + 有 inet 地址）。
 */
public final class NetIf {

    public static final class Info {
        public String name = "";
        public InetAddress ipv4 = null;
        public String ip = "";
    }

    /** 找绑定接口；找不到返回 null（等价 shell 侧 WIFI_IF 为空 → 不绑定直连）。 */
    public static Info resolve(String prefix) {
        String p = (prefix == null || prefix.isEmpty()) ? "wlan" : prefix;
        try {
            Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
            while (all != null && all.hasMoreElements()) {
                NetworkInterface ni = all.nextElement();
                if (!ni.getName().startsWith(p)) continue;
                try { if (!ni.isUp()) continue; } catch (Exception ignore) {}
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
                        Info info = new Info();
                        info.name = ni.getName();
                        info.ipv4 = a;
                        info.ip = a.getHostAddress();
                        return info;
                    }
                }
            }
        } catch (Exception ignore) {}
        return null;
    }

    /** 列出所有有 IPv4 的接口（probe 诊断用）。 */
    public static String listAll() {
        StringBuilder b = new StringBuilder();
        try {
            Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
            while (all != null && all.hasMoreElements()) {
                NetworkInterface ni = all.nextElement();
                StringBuilder ips = new StringBuilder();
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address) {
                        if (ips.length() > 0) ips.append(' ');
                        ips.append(a.getHostAddress());
                    }
                }
                if (ips.length() > 0) {
                    b.append(ni.getName()).append('=').append(ips).append('\n');
                }
            }
        } catch (Exception e) {
            b.append("枚举接口失败: ").append(e).append('\n');
        }
        return b.toString();
    }

    /**
     * 为请求配置绑定（按优先级）：
     *  1) Android Network 对象绑定（设备级，可穿透 VPN 路由，等价 curl --interface <if>）
     *  2) 源 IP 绑定（等价 curl --interface <ip>）
     *  3) 均不可用 → 不绑定直连（与旧 shell 行为一致）
     * 只有当名称前缀匹配 wlan 时才尝试 Wi-Fi Network；找不到接口时不设置任何绑定。
     */
    public static void applyBind(Http.Req r, String prefix) {
        Info nif = resolve(prefix);
        if (nif == null) return;                       // 无该接口 → 直连
        String p = (prefix == null || prefix.isEmpty()) ? "wlan" : prefix;
        if (p.startsWith("wlan")) {
            try {
                Object net = AndroidNet.wifiNetwork(); // 桌面环境抛 NoClassDefFoundError，被捕获
                if (net != null) {
                    final Object fnet = net;
                    r.binder = new Http.SocketBinder() {
                        public void bind(Socket s) throws java.io.IOException {
                            if (!AndroidNet.bindSocket(fnet, s)) {
                                throw new java.io.IOException("Network.bindSocket 失败: "
                                        + AndroidNet.lastError());
                            }
                        }
                    };
                    return;                            // 设备级绑定成功，无需源地址
                }
            } catch (Throwable ignore) {}              // 非 Android 环境 / 反射失败 → 降级
        }
        r.bindAddr = nif.ipv4;                         // 降级：源 IP 绑定
    }

    private NetIf() {}
}
