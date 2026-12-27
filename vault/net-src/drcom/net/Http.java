package com.drcom.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.CookieManager;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URL;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.GZIPInputStream;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.HttpsURLConnection;

/**
 * 极简 HTTP/1.1 客户端（纯 java.net 实现，无第三方依赖）。
 *
 * 为什么不用 HttpURLConnection：业务要求把请求绑定到指定网络接口（原 curl --interface
 * 的等价能力），而 HttpURLConnection 不暴露 Socket 绑定入口；本类直接使用
 * java.net.Socket 并支持源地址 / Network 对象两级绑定。
 *
 * 可靠性保证（v4.0.1）：
 *  - Content-Length 声明的响应体必须读满，读不满 = 失败（不得标记成功）
 *  - 响应体超过上限 = 失败（不静默截断）
 *  - chunked 终止块缺失 = 失败
 *  - Content-Encoding: gzip 自动解压，解压失败 = 失败
 *  - 1xx 中间响应（100 Continue）自动跳过
 *  - HTTPS：默认信任链 + 主机名校验（两者任一失败即失败）
 *  - Cookie 按传入的 CookieManager 实例隔离（会话隔离的基础）
 */
public final class Http {

    /** 允许调用方注入更高级别的网络绑定（如 android.net.Network.bindSocket）。 */
    public interface SocketBinder {
        void bind(Socket s) throws IOException;
    }

    /** 一次请求的全部参数。CookieManager 实例即"会话"：不同 Session 传不同实例即可隔离。 */
    public static final class Req {
        public String url;
        public String method = "GET";
        public String body = null;                 // 已编码的请求体（表单由调用方编码）
        public final Map<String, String> headers = new LinkedHashMap<>();
        public CookieManager cookies = null;       // 为 null 表示不管理 Cookie
        public int connectTimeoutMs = 5000;
        public int readTimeoutMs = 10000;
        public InetAddress bindAddr = null;        // 源地址绑定（等价 curl --interface <ip>）
        public SocketBinder binder = null;         // 设备级网络绑定（等价 curl --interface <if>，优先于 bindAddr）
        public int maxBodyBytes = 4 * 1024 * 1024;
    }

    /** 响应。body 始终保留原始字节（供 base64 透传），str 为 UTF-8 解码。 */
    public static final class Resp {
        public int code = 0;
        public String status = "";
        public final Map<String, List<String>> headers =
                new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        public byte[] body = new byte[0];
        public String err = "";                    // 失败时的真实异常文本
        public boolean netOk = false;              // 收到【完整】HTTP 响应才为 true

        public String str() {
            return new String(body, java.nio.charset.StandardCharsets.UTF_8);
        }
        public String header(String name) {
            List<String> v = headers.get(name);
            return (v == null || v.isEmpty()) ? "" : v.get(0);
        }
        /** 从 CookieManager 取出某个 Cookie 的值（如 JSESSIONID）。 */
        public static String cookieValue(CookieManager cm, URI uri, String name) {
            if (cm == null) return "";
            try {
                Map<String, List<String>> m =
                        cm.get(uri, new java.util.HashMap<String, List<String>>());
                List<String> cv = m.get("Cookie");
                if (cv == null) return "";
                for (String pair : join("; ", cv).split(";")) {
                    String p = pair.trim();
                    int eq = p.indexOf('=');
                    if (eq > 0 && p.substring(0, eq).trim().equalsIgnoreCase(name)) {
                        return p.substring(eq + 1).trim();
                    }
                }
            } catch (IOException ignore) {}
            return "";
        }
    }

    static String join(String delim, List<String> parts) {
        StringBuilder b = new StringBuilder();
        for (String p : parts) {
            if (b.length() > 0) b.append(delim);
            b.append(p);
        }
        return b.toString();
    }

    /** 执行请求。网络层异常不抛出，统一记录到 Resp.err（真实异常透传）。 */
    public static Resp exec(Req r) {
        Resp out = new Resp();
        URL u;
        try {
            u = new URL(r.url);
        } catch (Exception e) {
            out.err = "URL 非法: " + e; return out;
        }
        String proto = u.getProtocol();
        int port = u.getPort();
        boolean ssl = "https".equals(proto);
        if (port < 0) port = ssl ? 443 : 80;
        String pathQ = u.getFile();
        if (pathQ == null || pathQ.isEmpty()) pathQ = "/";

        Socket s = null;
        try {
            if (ssl) {
                SSLSocket ss = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
                s = ss;
            } else {
                s = new Socket();
            }
            // 绑定优先级：设备级 Network 绑定 > 源地址绑定 > 不绑定
            if (r.binder != null) {
                r.binder.bind(s);
            } else if (r.bindAddr != null) {
                s.bind(new InetSocketAddress(r.bindAddr, 0));
            }
            s.connect(new InetSocketAddress(u.getHost(), port), r.connectTimeoutMs);
            s.setSoTimeout(r.readTimeoutMs);

            if (ssl) {
                SSLSocket ss = (SSLSocket) s;
                ss.startHandshake();
                // 主机名校验（默认验证器会校验证书链 + 主机名/ SAN）
                if (!HttpsURLConnection.getDefaultHostnameVerifier()
                        .verify(u.getHost(), ss.getSession())) {
                    out.err = "HTTPS 证书主机名不匹配: " + u.getHost();
                    return out;
                }
            }

            // ---------- 组装请求头 ----------
            StringBuilder hd = new StringBuilder();
            hd.append(r.method).append(' ').append(pathQ).append(" HTTP/1.1\r\n");
            String hostHdr = u.getHost() + ((port == (ssl ? 443 : 80)) ? "" : ":" + port);
            hd.append("Host: ").append(hostHdr).append("\r\n");
            // 明确不压缩；若服务器强制 gzip，下面也能解压
            hd.append("Accept-Encoding: identity\r\n");
            if (r.cookies != null) {
                try {
                    Map<String, List<String>> ck = r.cookies.get(
                            u.toURI(), new java.util.HashMap<String, List<String>>());
                    List<String> cv = ck.get("Cookie");
                    if (cv != null && !cv.isEmpty()) {
                        hd.append("Cookie: ").append(join("; ", cv)).append("\r\n");
                    }
                } catch (IOException ignore) {}
            }
            byte[] bodyBytes = null;
            if (r.body != null) bodyBytes = r.body.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (bodyBytes != null) {
                hd.append("Content-Length: ").append(bodyBytes.length).append("\r\n");
                if (!r.headers.containsKey("Content-Type"))
                    hd.append("Content-Type: application/x-www-form-urlencoded\r\n");
            }
            hd.append("Connection: close\r\n");
            for (Map.Entry<String, String> e : r.headers.entrySet()) {
                hd.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
            }
            hd.append("\r\n");

            OutputStream os = s.getOutputStream();
            os.write(hd.toString().getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
            if (bodyBytes != null) os.write(bodyBytes);
            os.flush();

            // ---------- 解析响应（跳过 1xx 中间响应） ----------
            InputStream is = s.getInputStream();
            int code = 0;
            String status = "";
            while (true) {
                String statusLine = readLine(is);
                if (statusLine == null || !statusLine.startsWith("HTTP/")) {
                    out.err = "非 HTTP 响应: " + statusLine; return out;
                }
                String[] p = statusLine.split(" ", 3);
                code = Integer.parseInt(p[1]);
                status = p.length > 2 ? p[2] : "";
                if (code >= 100 && code < 200) {
                    // 1xx 中间响应：丢弃其头部，继续读最终响应
                    while (true) {
                        String line = readLine(is);
                        if (line == null || line.isEmpty()) break;
                    }
                    continue;
                }
                break;
            }
            out.code = code;
            out.status = status;
            while (true) {
                String line = readLine(is);
                if (line == null || line.isEmpty()) break;
                int c = line.indexOf(':');
                if (c <= 0) continue;
                String k = line.substring(0, c).trim();
                String v = line.substring(c + 1).trim();
                List<String> list = out.headers.get(k);
                if (list == null) { list = new ArrayList<String>(); out.headers.put(k, list); }
                list.add(v);
            }
            boolean chunked = false;
            List<String> te = out.headers.get("Transfer-Encoding");
            if (te != null && !te.isEmpty() && te.get(0).toLowerCase().contains("chunked")) chunked = true;
            int len = -1;
            List<String> cl = out.headers.get("Content-Length");
            if (cl != null && !cl.isEmpty()) { try { len = Integer.parseInt(cl.get(0).trim()); } catch (Exception ignore) {} }
            List<String> ce = out.headers.get("Content-Encoding");
            boolean gz = ce != null && !ce.isEmpty() && ce.get(0).toLowerCase().contains("gzip");

            byte[] raw = chunked ? readChunked(is, r.maxBodyBytes, out) : readFixed(is, len, r.maxBodyBytes, out);
            if (raw == null) return out;               // out.err 已写明具体失败原因
            if (gz) {
                try {
                    GZIPInputStream gis = new GZIPInputStream(new ByteArrayInputStream(raw));
                    ByteArrayOutputStream bo = new ByteArrayOutputStream(raw.length);
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = gis.read(buf)) != -1) {
                        if (bo.size() + n > r.maxBodyBytes) {
                            out.err = "解压后响应体超过上限 " + r.maxBodyBytes + " 字节"; return out;
                        }
                        bo.write(buf, 0, n);
                    }
                    raw = bo.toByteArray();
                } catch (IOException e) {
                    out.err = "gzip 解压失败 (" + e + ")"; return out;
                }
            }
            out.body = raw;
            out.netOk = true;

            // ---------- Cookie 回写 ----------
            if (r.cookies != null) {
                try {
                    Map<String, List<String>> setc = new LinkedHashMap<String, List<String>>();
                    for (Map.Entry<String, List<String>> e : out.headers.entrySet()) {
                        if ("set-cookie".equalsIgnoreCase(e.getKey())) setc.put("Set-Cookie", e.getValue());
                    }
                    if (!setc.isEmpty()) r.cookies.put(u.toURI(), setc);
                } catch (Exception ignore) {}
            }
            return out;
        } catch (SocketTimeoutException e) {
            out.err = (e.getMessage() != null && e.getMessage().contains("connect")
                    ? "连接超时" : "读取超时") + " (" + e + ")";
            return out;
        } catch (java.net.ConnectException e) {
            out.err = "无法连接服务器 (" + e + ")"; return out;
        } catch (IOException e) {
            out.err = "网络错误 (" + e + ")"; return out;
        } catch (Exception e) {
            out.err = "请求异常 (" + e + ")"; return out;
        } finally {
            try { if (s != null) s.close(); } catch (Exception ignore) {}
        }
    }

    private static String readLine(InputStream is) throws IOException {
        StringBuilder b = new StringBuilder(80);
        int c = -1;
        while ((c = is.read()) != -1) {
            if (c == '\n') break;
            if (c != '\r') b.append((char) c);
        }
        if (c == -1 && b.length() == 0) return null;
        return b.toString();
    }

    /** 定长读取。读不满 = 失败（返回 null 且 out.err 已写明）。 */
    private static byte[] readFixed(InputStream is, int len, int cap, Resp out) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[8192];
        if (len >= 0) {
            if (len > cap) {
                out.err = "响应体 " + len + " 字节，超过上限 " + cap; return null;
            }
            int left = len;
            while (left > 0) {
                int n = is.read(buf, 0, Math.min(buf.length, left));
                if (n < 0) {
                    out.err = "响应体不完整（Content-Length 声明 " + len
                            + " 字节，实际收到 " + bo.size() + "）";
                    return null;
                }
                bo.write(buf, 0, n); left -= n;
            }
        } else {
            int total = 0, n;
            while ((n = is.read(buf)) != -1) {
                total += n;
                if (total > cap) {
                    out.err = "响应体超过上限 " + cap + " 字节"; return null;
                }
                bo.write(buf, 0, n);
            }
        }
        return bo.toByteArray();
    }

    /** chunked 读取。终止块缺失 / 超限 = 失败（返回 null 且 out.err 已写明）。 */
    private static byte[] readChunked(InputStream is, int cap, Resp out) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream(4096);
        while (true) {
            String sizeLine = readLine(is);
            if (sizeLine == null) {
                out.err = "chunked 响应异常终止（未收到终止块）"; return null;
            }
            int semi = sizeLine.indexOf(';');
            String hex = (semi > 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            int size;
            try {
                size = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                out.err = "chunked 块大小非法: " + sizeLine; return null;
            }
            if (size == 0) {
                // 终止块后可能有 trailer 头，读到空行为止
                while (true) {
                    String t = readLine(is);
                    if (t == null || t.isEmpty()) break;
                }
                break;
            }
            if (bo.size() + size > cap) {
                out.err = "响应体超过上限 " + cap + " 字节"; return null;
            }
            byte[] buf = new byte[size];
            int off = 0, n;
            while (off < size && (n = is.read(buf, off, size - off)) != -1) off += n;
            if (off < size) {
                out.err = "chunked 块不完整（声明 " + size + " 字节，实际 " + off + "）"; return null;
            }
            bo.write(buf, 0, off);
            String crlf = readLine(is);
            if (crlf == null) {
                out.err = "chunked 响应异常终止"; return null;
            }
        }
        return bo.toByteArray();
    }

    private Http() {}
}
