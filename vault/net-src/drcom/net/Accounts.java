package com.drcom.net;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * 账号池（accounts.txt）：一行一个账号，格式 学号|密码|备注。
 *
 * 设置页只做「点一下切换」：选中的学号写回 conf.txt 的 STU/PASS，
 * 守护每个周期都会重新 source 一遍 conf.txt，所以切换后下一周期自动生效，
 * 不需要重启守护，也不改动 service.sh 的任何逻辑。
 *
 * 为什么要 Java 来写 conf.txt：conf.txt 被 shell `source`，密码里若有
 * " $ ` \ 这些字符，shell 侧拼接极容易写坏（写坏的结果是守护静默用错密码）。
 * 这里按 shell 双引号规则转义，保证 source 后拿到的就是原字符串。
 */
public final class Accounts {

    /** 模块目录。允许用 -Ddrcom.mod=... 覆盖，便于在 PC 上跑单元测试。 */
    private static String dir() {
        String d = System.getProperty("drcom.mod");
        return (d == null || d.isEmpty()) ? "/data/adb/modules/campus_auto_login" : d;
    }

    private static String pool() { return dir() + "/accounts.txt"; }

    private static String conf() { return dir() + "/conf.txt"; }

    /** 切换当前账号：把账号池里该学号的密码写进 conf.txt。 */
    public static String use(String stu) {
        if (stu == null || !stu.matches("[0-9]{6,20}")) {
            return "res=err\nerr=学号格式非法（应为 6-20 位数字）";
        }
        String[] hit = find(stu);
        if (hit == null) return "res=err\nerr=账号列表里没有学号 " + stu;
        String pass = hit[0], note = hit[1];

        String conf = read(conf());
        if (conf == null) return "res=err\nerr=读取 conf.txt 失败";

        StringBuilder out = new StringBuilder(conf.length() + 64);
        boolean hadStu = false, hadPass = false;
        // 先剥掉尾部换行再切分：split("\n", -1) 会把末尾换行拆成一个空元素，
        // 原样 append 会让每切换一次账号 conf.txt 就多一个空行，且只增不减。
        String body = conf.replace("\r", "");
        int end = body.length();
        while (end > 0 && body.charAt(end - 1) == '\n') end--;
        body = body.substring(0, end);
        for (String line : body.split("\n", -1)) {
            if (line.startsWith("STU=")) {
                out.append("STU=\"").append(shellQuote(stu)).append('"');
                hadStu = true;
            } else if (line.startsWith("PASS=")) {
                out.append("PASS=\"").append(shellQuote(pass)).append('"');
                hadPass = true;
            } else {
                out.append(line);
            }
            out.append('\n');
        }
        // conf 里原本没有这两个键时补在最前面
        if (!hadStu) out.insert(0, "STU=\"" + shellQuote(stu) + "\"\n");
        if (!hadPass) out.insert(0, "PASS=\"" + shellQuote(pass) + "\"\n");

        if (!write(conf(), out.toString())) {
            return "res=err\nerr=写入 conf.txt 失败（只读或权限不足）";
        }
        return "res=ok\nstu=" + stu + "\nnote=" + (note == null ? "" : note);
    }

    /** 列出账号池（学号|备注），不含密码；active 为 conf.txt 当前学号。 */
    public static String list() {
        StringBuilder o = new StringBuilder("res=ok\n");
        String active = currentStu();
        o.append("active=").append(active == null ? "" : active).append('\n');
        String text = read(pool());
        o.append("haspool=").append(text == null ? "0" : "1").append('\n');
        if (text != null) {
            java.util.LinkedHashSet<String> seen = new java.util.LinkedHashSet<>();
            for (String raw : text.replace("\r", "").split("\n")) {
                String line = raw.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] p = line.split("\\|", -1);
                if (p.length < 2) continue;
                String stu = p[0].trim();
                if (!seen.add(stu)) continue;
                String note = p.length > 2 ? p[2].trim() : "";
                o.append("acc=").append(stu).append('|').append(note).append('\n');
            }
        }
        return o.toString();
    }

    /** conf.txt 里当前的学号；没有则 null。 */
    private static String currentStu() {
        String conf = read(conf());
        if (conf == null) return null;
        for (String line : conf.replace("\r", "").split("\n")) {
            if (line.startsWith("STU=")) {
                String v = line.substring(4).trim();
                if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) {
                    v = v.substring(1, v.length() - 1);
                }
                return v.isEmpty() ? null : v;
            }
        }
        return null;
    }

    /** 在账号池里找学号，返回 {密码, 备注}；找不到返回 null。 */
    private static String[] find(String stu) {
        String text = read(pool());
        if (text == null) return null;
        for (String raw : text.replace("\r", "").split("\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            if (p.length < 2) continue;
            if (p[0].trim().equals(stu)) {
                return new String[]{p[1], p.length > 2 ? p[2].trim() : ""};
            }
        }
        return null;
    }

    /** 按 POSIX 双引号规则转义，保证 `source conf.txt` 后取回原值。 */
    static String shellQuote(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': b.append("\\\\"); break;
                case '"':  b.append("\\\""); break;
                case '$':  b.append("\\$");  break;
                case '`':  b.append("\\`");  break;
                default:   b.append(c);
            }
        }
        return b.toString();
    }

    private static String read(String path) {
        InputStream in = null;
        try {
            in = new FileInputStream(path);
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) bo.write(buf, 0, n);
            return new String(bo.toByteArray(), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        } finally {
            if (in != null) try { in.close(); } catch (Exception ignore) {}
        }
    }

    /** 先写临时文件再改名，避免写一半被守护读到半截 conf。 */
    private static boolean write(String path, String content) {
        File tmp = new File(path + ".tmp");
        FileOutputStream fo = null;
        try {
            fo = new FileOutputStream(tmp);
            fo.write(content.getBytes(StandardCharsets.UTF_8));
            fo.flush();
            fo.close();
            fo = null;
            File dst = new File(path);
            if (!tmp.renameTo(dst)) {
                // rename 失败（跨设备/权限）就退回直接覆盖
                fo = new FileOutputStream(dst);
                fo.write(content.getBytes(StandardCharsets.UTF_8));
                fo.close();
                fo = null;
                tmp.delete();
            }
            try {
                Runtime.getRuntime().exec(new String[]{
                        "/system/bin/chmod", "600", path}).waitFor();
            } catch (Exception ignore) {}
            return true;
        } catch (Exception e) {
            if (fo != null) try { fo.close(); } catch (Exception ignore) {}
            tmp.delete();
            return false;
        }
    }

    private Accounts() {}
}
