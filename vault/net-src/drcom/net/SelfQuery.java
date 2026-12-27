package com.drcom.net;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 自助服务门户（Self）单账号查询 —— 与原 query.sh 逐请求等价的 Java 移植。
 *
 * 会话隔离（QuerySession）：本命令每次运行都是独立 JVM 进程 + 独立 CookieManager，
 * 与守护进程（GuardianSession）互不可见；查询无论成败都会注销本会话，
 * 不改变守护的登录状态，不停止守护。
 *
 * 可靠性（v4.0.1）：
 *  - dashboard / getOnlineList / getLoginHistory 三个阶段独立成败标志
 *    （dash_ok / online_ok / hist_ok + 对应 *_err），失败不再伪装成"用量为 0 / 无设备 / 无历史"
 *  - 响应必须是 JSON（首字符 { 或 [），格式异常单独报告 json_err
 *  - 会话建立失败报告真实原因（session_err）
 *  - 所有退出路径（含失败路径）都注销查询会话
 *
 * 密码级联（与 query.sh 一致，全部仅存在于内存）：
 *   1) 用户输入密码：明文 → 其 MD5（各自使用全新会话）
 *   2) 无输入：配置文件存储密码（仅当学号相同）→ 学号后6位明文 → 学号后6位 MD5
 */
public final class SelfQuery {

    private static final String BASE = "http://10.190.20.35:8080/Self";
    private static final String CONF = "/data/adb/modules/campus_auto_login/conf.txt";
    private static final Pattern CHECKCODE =
            Pattern.compile("name=\"checkcode\" value=\"([^\"]*)\"");
    private static final Pattern CONFPAT = Pattern.compile("^(STU|PASS)=(.*)$", Pattern.MULTILINE);

    private final String stu;
    private final String ifPrefix;
    private final String progFile;
    private CookieManager cm;

    private SelfQuery(String stu, String progFile, String ifPrefix) {
        this.stu = stu;
        this.progFile = (progFile == null || progFile.isEmpty()) ? null : progFile;
        this.ifPrefix = ifPrefix;
    }

    private void pset(String v) {
        if (progFile == null) return;
        try {
            FileOutputStream fo = new FileOutputStream(progFile);
            fo.write(v.getBytes(StandardCharsets.UTF_8));
            fo.close();
        } catch (IOException ignore) {}
    }

    private static String md5hex(String s) {
        try {
            byte[] d = MessageDigest.getInstance("MD5")
                    .digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder(32);
            for (byte x : d) b.append(String.format("%02x", x));
            return b.toString();
        } catch (Exception e) { return ""; }
    }

    /** URLEncoder 的旧签名重载（String, String），Android 全版本可用。 */
    private static String enc(String s) {
        try {
            return URLEncoder.encode(s, "UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            return s; // UTF-8 永远可用，不会走到这里
        }
    }

    /** 一个全新会话：取 JSESSIONID + 登录页 checkcode。成功返回 checkcode。 */
    private String newSession() {
        pset("stage=getpage");
        cm = new CookieManager(null, CookiePolicy.ACCEPT_ORIGINAL_SERVER);
        String token = String.valueOf(System.currentTimeMillis());
        get(BASE + "/login/?302=LI", null, null);                          // 1. 种 Cookie
        get(BASE + "/login/randomCode?t=0." + token, null, null);          // 2. 验证码（本会话 Cookie）
        Http.Resp page = get(BASE + "/login/?302=LI", null, null);         // 3. 登录页
        pset("stage=session");
        String jssid = Http.Resp.cookieValue(cm,
                URI.create(BASE + "/login/?302=LI"), "JSESSIONID");
        if (page == null || !page.netOk) {
            diag.append("session-fail:").append(page == null ? "no-resp" : page.err).append(';');
            return "";
        }
        Matcher m = CHECKCODE.matcher(page.str());
        String code = m.find() ? m.group(1) : "";
        if (code.isEmpty() || jssid.isEmpty()) {
            diag.append("session-fail:code-or-jssid-missing;");
            return "";
        }
        this.jssid = jssid;
        return code;
    }

    private String jssid = "";

    private Http.Resp get(String url, String referer, String xhr) {
        Http.Req r = new Http.Req();
        r.url = url;
        r.headers.put("User-Agent", "Mozilla/5.0 (Linux; Android 17; PLC110 Build/PLC110_17.0.0.100(CN01); wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.107 Mobile Safari/537.36");
        if (referer != null) r.headers.put("Referer", referer);
        if (xhr != null) r.headers.put("X-Requested-With", xhr);
        r.cookies = cm;
        r.connectTimeoutMs = 5000;
        r.readTimeoutMs = 15000;
        NetIf.applyBind(r, ifPrefix);
        return Http.exec(r);
    }

    /** POST /login/verify；成功判定与原脚本一致：Location 含 dashboard。diag 追加真实响应信息。 */
    private boolean tryVerify(String checkcode, String password) {
        Http.Req r = new Http.Req();
        r.url = BASE + "/login/verify";
        r.method = "POST";
        r.body = "foo=&bar=&checkcode=" + enc(checkcode)
                + "&account=" + enc(stu) + "&code=&password=" + enc(password);
        r.headers.put("User-Agent", "Mozilla/5.0 (Linux; Android 17; PLC110 Build/PLC110_17.0.0.100(CN01); wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.107 Mobile Safari/537.36");
        r.headers.put("Origin", "http://10.190.20.35:8080");
        r.headers.put("Referer", BASE + "/login/?302=LI");
        r.cookies = cm;
        r.connectTimeoutMs = 5000;
        r.readTimeoutMs = 15000;
        NetIf.applyBind(r, ifPrefix);
        Http.Resp resp = Http.exec(r);
        if (!resp.netOk) { diag.append("net-fail:").append(resp.err).append(';'); return false; }
        String loc = resp.header("Location");
        diag.append("http=").append(resp.code)
            .append(",loc=").append(loc.isEmpty() ? "-" : loc).append(';');
        return loc != null && loc.toLowerCase().contains("dashboard");
    }

    private final StringBuilder diag = new StringBuilder();

    /** 注销查询会话（静默，尽力而为）。 */
    private void logoutSession() {
        if (cm == null) return;
        Http.Req r = new Http.Req();
        r.url = BASE + "/login/logout";
        r.headers.put("User-Agent", "Mozilla/5.0 (Linux; Android 17; PLC110 Build/PLC110_17.0.0.100(CN01); wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.107 Mobile Safari/537.36");
        r.cookies = cm;
        r.connectTimeoutMs = 4000;
        r.readTimeoutMs = 8000;
        NetIf.applyBind(r, ifPrefix);
        Http.exec(r);
    }

    /** 读配置文件中的 STU/PASS（KEY=VALUE，值可带引号）。 */
    private static String[] readConfAccount() {
        try {
            InputStream in = new FileInputStream(CONF);
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) bo.write(buf, 0, n);
            in.close();
            String text = new String(bo.toByteArray(), StandardCharsets.UTF_8);
            String stu = "", pass = "";
            Matcher m = CONFPAT.matcher(text);
            while (m.find()) {
                String v = m.group(2).trim();
                if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) {
                    v = v.substring(1, v.length() - 1);
                }
                if ("STU".equals(m.group(1))) stu = v;
                else pass = v;
            }
            return new String[]{stu, pass};
        } catch (Exception e) {
            return new String[]{"", ""};
        }
    }

    /** 校验响应是否为 JSON（首字符 { 或 [）。 */
    private static boolean jsonShape(String text) {
        String t = text.trim();
        return t.startsWith("{") || t.startsWith("[");
    }

    public static String run(String stu, String progFile, String b64pw, String ifPrefix) {
        SelfQuery q = new SelfQuery(stu, progFile, ifPrefix);
        return q.runInner(b64pw);
    }

    private String runInner(String b64pw) {
        StringBuilder o = new StringBuilder();

        // ---------- 输入校验（与 query.sh 相同规则） ----------
        if (!stu.matches("[0-9]{6,20}")) {
            o.append("res=err\nerr=学号必须为 6-20 位纯数字");
            pset("done");
            return o.toString();
        }
        String custom = "";
        if (b64pw != null && !b64pw.isEmpty() && !"-".equals(b64pw)) {
            if (!b64pw.matches("[A-Za-z0-9+/=]+")) {
                o.append("res=err\nerr=密码参数格式非法");
                pset("done");
                return o.toString();
            }
            try {
                custom = new String(B64.decode(b64pw), StandardCharsets.UTF_8);
            } catch (Exception e) {
                o.append("res=err\nerr=密码参数解码失败");
                pset("done");
                return o.toString();
            }
            if (custom.length() > 64) {
                o.append("res=err\nerr=密码过长");
                pset("done");
                return o.toString();
            }
        }
        String pass6 = stu.length() >= 6 ? stu.substring(stu.length() - 6) : "";
        String md5pw = md5hex(pass6);

        // 守护账号（读模块 conf.txt，仅用于"本账号免输密码"）
        String[] conf = readConfAccount();
        String svStu = conf[0], svPass = conf[1];

        pset("stage=login");

        // ---------- 密码级联（会话与原脚本一一对应） ----------
        String pwKind = "";
        if (!custom.isEmpty()) {
            pset("stage=checkcode");
            String code = newSession();
            if (code.isEmpty() || jssid.isEmpty()) {
                logoutSession();
                o.append("res=err\nerr=获取登录参数失败（无法访问自助服务服务器）\n")
                 .append("session_err=").append(DrCom.esc(diag.toString()));
                pset("done");
                return o.toString();
            }
            pset("stage=verify");
            if (tryVerify(code, custom)) { pwKind = "custom"; }
            else {
                pset("stage=verify_md5");
                String code2 = newSession();
                if (!code2.isEmpty() && tryVerify(code2, md5hex(custom))) pwKind = "custom_md5";
            }
        } else {
            pset("stage=checkcode");
            String code = newSession();
            if (code.isEmpty() || jssid.isEmpty()) {
                logoutSession();
                o.append("res=err\nerr=获取登录参数失败（无法访问自助服务服务器）\n")
                 .append("session_err=").append(DrCom.esc(diag.toString()));
                pset("done");
                return o.toString();
            }
            if (!svPass.isEmpty() && stu.equals(svStu)) {
                pset("stage=verify");
                if (tryVerify(code, svPass)) pwKind = "svpass";
            }
            // 服务端 /login/verify 要的是 MD5，配置密码也要补一次 MD5 尝试，
            // 否则「用配置里的密码查询」必然失败（原实现漏了这一条）
            if (pwKind.isEmpty() && !svPass.isEmpty() && stu.equals(svStu)) {
                pset("stage=verify_md5");
                String c = newSession();
                if (!c.isEmpty() && tryVerify(c, md5hex(svPass))) pwKind = "svpass_md5";
            }
            if (pwKind.isEmpty()) {
                pset("stage=verify2");
                String c2 = newSession();
                if (!c2.isEmpty() && tryVerify(c2, pass6)) pwKind = "last6";
            }
            if (pwKind.isEmpty()) {
                pset("stage=verify_md5");
                String c3 = newSession();
                if (!c3.isEmpty() && tryVerify(c3, md5pw)) pwKind = "last6_md5";
            }
        }

        if (pwKind.isEmpty()) {
            // 查询会话注销（未登录成功也尽力注销已建立的会话）
            logoutSession();
            o.append("res=err\nerr=查询登录失败：学号或密码不正确（已尝试明文与 MD5）");
            if (diag.length() > 0) o.append("\ndiag=").append(DrCom.esc(diag.toString()));
            pset("done");
            return o.toString();
        }

        try {
            // ---------- dashboard 累计用量（失败不再默认 0，独立报告） ----------
            pset("stage=dash");
            String useTime = "0", useFlow = "0", dashErr = "";
            boolean dashOk = false;
            Http.Resp dash = get(BASE + "/dashboard", null, null);
            if (dash.netOk) {
                // 与原 shell 一致：直接在响应里找 "useTime"/"useFlow"，不要求整段是纯 JSON。
                // dashboard 是 JSP 页面，数值嵌在 <script> 里，用 jsonShape 判首字符会把正常响应误判失败。
                String dashStr = dash.str();
                String ut = num(dashStr, "useTime");
                String uf = num(dashStr, "useFlow");
                if (!ut.isEmpty() || !uf.isEmpty()) {
                    useTime = or0(ut);
                    useFlow = or0(uf);
                    dashOk = true;
                } else {
                    String head = dashStr.length() > 160 ? dashStr.substring(0, 160) : dashStr;
                    dashErr = "dashboard 未找到 useTime/useFlow（HTTP " + dash.code
                            + "，" + dashStr.length() + " 字节）：" + head.replace('\n', ' ');
                }
            } else {
                dashErr = dash.err;
            }

            // ---------- getOnlineList（失败独立报告，不误判为无设备） ----------
            pset("stage=online");
            String t1 = String.valueOf(System.currentTimeMillis());
            String onlineB64 = "", onlineErr = "";
            boolean onlineOk = false;
            Http.Resp online = get(BASE + "/dashboard/getOnlineList?t=0." + t1
                    + "&order=asc&_=" + t1, BASE + "/dashboard", "XMLHttpRequest");
            if (online.netOk && jsonShape(online.str())) {
                onlineB64 = B64.encode(online.body);
                onlineOk = true;
            } else {
                onlineErr = online.netOk
                        ? "响应非 JSON（HTTP " + online.code + "）" : online.err;
            }

            // ---------- getLoginHistory（失败独立报告，不误判为无历史） ----------
            pset("stage=history");
            String t2 = String.valueOf(System.currentTimeMillis());
            String histB64 = "", histErr = "";
            boolean histOk = false;
            Http.Resp hist = get(BASE + "/dashboard/getLoginHistory?t=" + t2
                    + "&order=asc&_=" + t2, BASE + "/dashboard", "XMLHttpRequest");
            if (hist.netOk && jsonShape(hist.str())) {
                histB64 = B64.encode(hist.body);
                histOk = true;
            } else {
                histErr = hist.netOk
                        ? "响应非 JSON（HTTP " + hist.code + "）" : hist.err;
            }

            pset("stage=render");
            o.append("res=ok\nstu=").append(stu)
             .append("\nuse_time=").append(useTime)
             .append("\nuse_flow=").append(useFlow)
             .append("\ndash_ok=").append(dashOk ? "1" : "0")
             .append("\nonline_ok=").append(onlineOk ? "1" : "0")
             .append("\nhist_ok=").append(histOk ? "1" : "0");
            if (!dashOk)   o.append("\ndash_err=").append(DrCom.esc(dashErr));
            if (!onlineOk) o.append("\nonline_err=").append(DrCom.esc(onlineErr));
            if (!histOk)   o.append("\nhist_err=").append(DrCom.esc(histErr));
            if (!onlineB64.isEmpty()) o.append("\nonline_b64=").append(onlineB64);
            if (!histB64.isEmpty())   o.append("\nhist_b64=").append(histB64);
        } catch (Exception e) {
            o.append("res=err\nerr=查询数据获取失败 (").append(e).append(")");
        } finally {
            // ---------- 会话注销与清理（无论成败，必须执行） ----------
            logoutSession();
            cm = null;
            pset("done");
        }
        return o.toString();
    }

    private static String or0(String v) { return v.isEmpty() ? "0" : v; }

    private static String num(String s, String key) {
        Matcher m = Pattern.compile("\"" + key + "\":[0-9.]+").matcher(s);
        if (!m.find()) return "";
        // 匹配串形如 "useTime":1234 —— 值从 key.length()+3 开始
        // （1 个引号 + key + 1 个引号 + 1 个冒号）。原来的 +2 会把冒号一起带出来，
        // 得到 ":1234"，前端 Number() 解析成 NaN，累计时长恒显示 0。
        return m.group().substring(key.length() + 3);
    }
}
