package com.drcom.net;

/**
 * CLI 入口（由 app_process 调起，见模块 net/run.sh）。
 *
 * 子命令：
 *   drcom-login  <baseurl> <stu> <pass> [ifPrefix]
 *   drcom-logout <baseurl> [ifPrefix]
 *   self-query   <stu> <progressFile> [base64密码]
 *   accounts                       列出账号池（学号|备注，不含密码）
 *   set-account  <stu>             切换当前账号（写回 conf.txt）
 *   net-probe    [testUrl]
 *
 * 输出统一为 key=value 行（与原 shell 契约一致，WebUI 按行解析）。
 * 任何异常都以 res=err/err= 透传真实信息，不伪装、不静默。
 */
public final class Main {

    public static void main(String[] args) {
        // 输出固定 UTF-8：WebUI 桥接与 Android 均为 UTF-8，不随运行环境改变
        try {
            System.setOut(new java.io.PrintStream(
                    new java.io.FileOutputStream(java.io.FileDescriptor.out), true, "UTF-8"));
        } catch (Exception ignore) {}
        String out;
        try {
            if (args.length == 0) {
                out = "res=err\nerr=缺少子命令";
            } else {
                String cmd = args[0];
                if ("drcom-login".equals(cmd) && args.length >= 4) {
                    out = DrCom.login(args[1], args[2], args[3], arg(args, 4));
                } else if ("drcom-logout".equals(cmd) && args.length >= 2) {
                    out = DrCom.logout(args[1], arg(args, 2));
                } else if ("self-query".equals(cmd) && args.length >= 2) {
                    out = SelfQuery.run(args[1], arg(args, 2), arg(args, 3), arg(args, 4));
                } else if ("accounts".equals(cmd)) {
                    out = Accounts.list();
                } else if ("set-account".equals(cmd) && args.length >= 2) {
                    out = Accounts.use(args[1]);
                } else if ("net-probe".equals(cmd)) {
                    out = probe(arg(args, 1));
                } else {
                    out = "res=err\nerr=参数不足或子命令未知: " + cmd;
                }
            }
        } catch (Throwable t) {
            out = "res=err\nerr=运行时异常: " + t;
        }
        System.out.println(out);
        System.out.flush();
    }

    private static String arg(String[] a, int i) {
        return (i < a.length && a[i] != null && !a[i].isEmpty()
                && !"-".equals(a[i])) ? a[i] : null;
    }

    /** 网络环境自检：Java 版本 / 接口表 / wlan 绑定 / 真实 HTTP 请求。 */
    private static String probe(String testUrl) {
        StringBuilder o = new StringBuilder("res=ok\n");
        o.append("java=").append(System.getProperty("java.vendor")).append(' ')
         .append(System.getProperty("java.version")).append('\n');
        o.append("iflist=").append(NetIf.listAll().replace("\n", " | ").trim()).append('\n');
        NetIf.Info w = NetIf.resolve("wlan");
        if (w != null) o.append("wlan=").append(w.name).append('=').append(w.ip).append('\n');
        else o.append("wlan=none\n");
        String url = (testUrl == null || testUrl.isEmpty())
                ? "http://10.190.23.10/a79.htm" : testUrl;
        long t0 = System.currentTimeMillis();
        Http.Req r = new Http.Req();
        r.url = url;
        r.headers.put("User-Agent", "Mozilla/5.0 (Linux; Android 17; PLC110 Build/PLC110_17.0.0.100(CN01); wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.107 Mobile Safari/537.36");
        NetIf.applyBind(r, "wlan");
        Http.Resp resp = Http.exec(r);
        long ms = System.currentTimeMillis() - t0;
        o.append("bind=").append(r.binder != null ? "network"
                : (r.bindAddr != null ? "source-ip:" + r.bindAddr.getHostAddress() : "none")).append('\n');
        o.append("bindstep=").append(AndroidNet.lastStep()).append('\n');
        o.append("binderr=").append(AndroidNet.lastError()).append('\n');
        if (resp.netOk) {
            o.append("selftest=ok\nhttp=").append(resp.code)
             .append("\nbytes=").append(resp.body.length)
             .append("\nms=").append(ms);
        } else {
            o.append("selftest=fail\nerr=").append(DrCom.esc(resp.err));
        }
        return o.toString();
    }

    private Main() {}
}
