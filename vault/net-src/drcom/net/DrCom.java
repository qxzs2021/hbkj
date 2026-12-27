package com.drcom.net;

import java.net.InetAddress;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Dr.COM 认证协议（保持与原 shell 实现逐字节一致的请求参数与判断逻辑）：
 *   登录  GET {base}/drcom/login?callback=dr1003&DDDDD={stu}%40unicom&upass={pass}
 *             &0MKKey=123456&R1=0&R2=&R3=0&R6=1&para=00&v6ip=&terminal_type=2
 *             &lang=zh-cn&jsVersion=4.2.1&v=4703&lang=zh
 *         判定：响应含 "result":1 → 成功；含 clientip online → 已在线；
 *               否则提取 "msg":"..." 作为失败原因。
 *   注销  GET {base}/drcom/logout?callback=dr1003&language=zh  （判定同上）
 * 会话：Dr.COM 认证为无状态 GET，不使用 Cookie（GuardianSession 即本次调用的独立运行实例）。
 */
public final class DrCom {

    private static final Pattern MSG = Pattern.compile("\"msg\"\\s*:\\s*\"([^\"]*)\"");

    /** 登录。返回 JSON 单行字符串。 */
    public static String login(String baseUrl, String stu, String pass, String ifPrefix) {
        String url = baseUrl + "/drcom/login?callback=dr1003&DDDDD=" + escQuery(stu)
                + "%40unicom&upass=" + escQuery(pass)
                + "&0MKKey=123456&R1=0&R2=&R3=0&R6=1&para=00&v6ip=&terminal_type=2"
                + "&lang=zh-cn&jsVersion=4.2.1&v=4703&lang=zh";
        return auth(url, baseUrl, ifPrefix);
    }

    /**
     * 只转义会破坏查询串语义的字符，其余原样保留。
     *
     * 原 shell 脚本是 `...&upass=${PASS}&...` 直接拼接，密码里一旦出现 & # + % = ? 空格
     * 就会把请求截断或改变参数值（表现为"密码错误"或登录失败）。这里做最小转义：
     * 普通字母数字/@/下划线等一个字节都不变，报文与原脚本完全一致；
     * 只有真正会被解析器误解的字符才变成 %XX，服务端 URL 解码后仍是原值。
     */
    static String escQuery(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (cp < 0x80) {
                char c = (char) cp;
                switch (c) {
                    case '%': b.append("%25"); break;
                    case '&': b.append("%26"); break;
                    case '#': b.append("%23"); break;
                    case '+': b.append("%2B"); break;
                    case '=': b.append("%3D"); break;
                    case '?': b.append("%3F"); break;
                    case ';': b.append("%3B"); break;
                    case ' ': b.append("%20"); break;
                    default:
                        if (c < 0x20 || c == 0x7F) b.append('%').append(String.format("%02X", (int) c));
                        else b.append(c);
                }
            } else {
                // 非 ASCII（中文密码等）：Http 的请求行按 ISO-8859-1 落字节，原样写会变成 '?'，
                // 必须在这里就转成 UTF-8 的 %XX
                byte[] bs = new String(Character.toChars(cp))
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                for (byte x : bs) b.append('%').append(String.format("%02X", x & 0xFF));
            }
        }
        return b.toString();
    }

    /** 注销。 */
    public static String logout(String baseUrl, String ifPrefix) {
        String url = baseUrl + "/drcom/logout?callback=dr1003&language=zh";
        return auth(url, baseUrl, ifPrefix);
    }

    private static String auth(String url, String baseUrl, String ifPrefix) {
        boolean isLogout = url.contains("logout");
        String pfx = (ifPrefix == null || ifPrefix.isEmpty()) ? "wlan" : ifPrefix;
        NetIf.Info nif = NetIf.resolve(pfx);
        // Wi-Fi 预检：无 wlan 接口直接返回，不做注定超时的请求（移动数据无法访问校园内网）
        if (nif == null && pfx.startsWith("wlan")) {
            return "res=nowifi\nerr=当前无 Wi-Fi 连接（移动数据下无法访问校园网认证服务器）";
        }

        Http.Req r = new Http.Req();
        r.url = url;
        r.headers.put("User-Agent", "Mozilla/5.0 (Linux; Android 17; PLC110 Build/PLC110_17.0.0.100(CN01); wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.107 Mobile Safari/537.36");
        r.headers.put("Referer", baseUrl + "/a79.htm");
        r.connectTimeoutMs = 5000;
        r.readTimeoutMs = 10000;
        NetIf.applyBind(r, pfx);

        long t0 = System.currentTimeMillis();
        Http.Resp resp = Http.exec(r);
        long ms = System.currentTimeMillis() - t0;

        // 绑定方式：network = Network.bindSocket（可穿透 VPN）；source-ip = 降级绑定，VPN 场景易失败
        String bindMode = r.binder != null ? "network"
                : (r.bindAddr != null ? "source-ip:" + r.bindAddr.getHostAddress() : "none");

        StringBuilder o = new StringBuilder();
        o.append("res=");
        if (!resp.netOk) {
            // 网络层失败：透传真实异常，不伪装成登录失败
            o.append("net\nerr=").append(esc(resp.err));
            if (nif != null) o.append("\nif=").append(nif.name).append('=').append(nif.ip);
            o.append("\nbind=").append(bindMode);
            if (r.binder == null && nif != null) {
                o.append("\nhint=未拿到 Android Network 绑定，已降级为源 IP 绑定；"
                        + "若开着 VPN，请检查模块是否完整（net/classes.dex）");
            }
            o.append("\nms=").append(ms);
            return o.toString();
        }
        String body = resp.str();
        if (body.contains("\"result\":1")) {
            o.append(isLogout ? "loggedout" : "login");
        } else if (!isLogout && body.contains("clientip online")) {
            o.append("online");
        } else {
            o.append("fail\nmsg=");
            Matcher m = MSG.matcher(body);
            o.append(esc(m.find() ? m.group(1) : "服务器返回未识别的结果"));
        }
        o.append("\nhttp=").append(resp.code);
        if (nif != null) o.append("\nif=").append(nif.name).append('=').append(nif.ip);
        o.append("\nbind=").append(bindMode);
        o.append("\nms=").append(ms);
        return o.toString();
    }

    static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\n", " ").replace("\r", "")
                .replace("\"", "\\\"");
    }

    private DrCom() {}
}
