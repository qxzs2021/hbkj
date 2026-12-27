package com.drcom.net;

import java.net.Socket;

/**
 * Android 原生 Network 绑定（真正的设备级出口绑定）。
 *
 * 原理：Socket.bind(源IP) 只决定源地址，路由仍可能被 VPN（如 FlClash 的 TUN）接管；
 * android.net.Network.bindSocket(socket) 会给 socket 打上该网络的 netId 标记，
 * 数据包强制从对应设备（如 wlan0）出站 —— 这才是 curl --interface 的完全等价物。
 *
 * 实现说明：
 *  - 全部使用公开 API（ConnectivityManager.getAllNetworks/getNetworkCapabilities、
 *    Network.bindSocket，API 21/22+），不触碰 hidden API；
 *  - 获取 Context 通过 ActivityThread 反射（root app_process 进程可用；
 *    若某 ROM 禁止，则静默返回 null，调用方降级为源 IP 绑定，不影响功能）；
 *  - 本类引用 android.* —— 只能在 Android 上加载；桌面测试环境通过 try/catch(Throwable)
 *    隔离（NetIf.applyBind 负责）。
 */
public final class AndroidNet {

    private static Object wifiNetwork;
    private static boolean tried = false;
    private static String lastError = "";
    private static String lastStep = "";

    /** 获取 Wi-Fi 网络（排除 VPN 传输层）；不可用返回 null。 */
    public static synchronized Object wifiNetwork() {
        if (tried) return wifiNetwork;
        tried = true;
        try {
            lastStep = "Looper.prepare";
            // ActivityThread.systemMain() 内部会 new Handler 并挂到当前线程的 Looper 上。
            // app_process 的主线程没有 Looper，必须先 prepareMainLooper，否则抛
            // RuntimeException: Can't create handler inside thread that has not called Looper.prepare()
            // ——一旦这里失败，就会退化到源 IP 绑定，VPN 场景下请求必被劫持超时。
            try {
                Class<?> looperC = Class.forName("android.os.Looper");
                looperC.getMethod("prepareMainLooper").invoke(null);
            } catch (Throwable ignore) {
                // 已准备过 / 或该 ROM 不允许，继续往下试
            }

            lastStep = "ActivityThread";
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object sysMain = at.getMethod("systemMain").invoke(null);
            lastStep = "getSystemContext";
            Object ctx = sysMain.getClass().getMethod("getSystemContext").invoke(sysMain);
            lastStep = "getSystemService(connectivity)";
            Object cm = ctx.getClass()
                    .getMethod("getSystemService", String.class).invoke(ctx, "connectivity");
            if (cm == null) {
                lastError = "ConnectivityManager 为 null";
                return null;
            }
            Class<?> cmC = cm.getClass();
            lastStep = "getAllNetworks";
            Object[] nets = (Object[]) cmC.getMethod("getAllNetworks").invoke(cm);
            Class<?> netC = Class.forName("android.net.Network");
            Class<?> capC = Class.forName("android.net.NetworkCapabilities");
            int tWifi = capC.getField("TRANSPORT_WIFI").getInt(null);
            int tVpn = capC.getField("TRANSPORT_VPN").getInt(null);
            java.lang.reflect.Method hasT = capC.getMethod("hasTransport", int.class);
            java.lang.reflect.Method getCap =
                    cmC.getMethod("getNetworkCapabilities", netC);
            lastStep = "scan";
            for (Object n : nets) {
                Object cap = getCap.invoke(cm, n);
                if (cap == null) continue;
                boolean wifi = Boolean.TRUE.equals(hasT.invoke(cap, tWifi));
                boolean vpn = Boolean.TRUE.equals(hasT.invoke(cap, tVpn));
                if (wifi && !vpn) { wifiNetwork = n; lastStep = "ok"; break; }
            }
            if (wifiNetwork == null) {
                lastError = "未找到 Wi-Fi 网络（nets=" + (nets == null ? -1 : nets.length) + "）";
            }
        } catch (Throwable t) {
            wifiNetwork = null;
            lastError = t.getClass().getSimpleName() + ": " + t.getMessage()
                    + (t.getCause() != null ? " / cause=" + t.getCause() : "");
        }
        return wifiNetwork;
    }

    /** 把 socket 绑定到 network；network 为 null 或绑定失败返回 false。 */
    public static boolean bindSocket(Object network, Socket s) {
        if (network == null) return false;
        try {
            network.getClass().getMethod("bindSocket", Socket.class).invoke(network, s);
            return true;
        } catch (Throwable t) {
            lastError = String.valueOf(t);
            return false;
        }
    }

    public static String lastError() { return lastError; }

    /** 失败发生在哪一步（诊断用）。 */
    public static String lastStep() { return lastStep; }

    private AndroidNet() {}
}
