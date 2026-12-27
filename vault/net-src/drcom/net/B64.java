package com.drcom.net;

import java.io.ByteArrayOutputStream;

/**
 * 自带 Base64 编解码（纯 API 1 实现）。
 * 原因：java.util.Base64 是 Android API 26+，为保证低版本兼容不使用。
 */
public final class B64 {

    private static final char[] ENC =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();

    public static String encode(byte[] data) {
        StringBuilder out = new StringBuilder(((data.length + 2) / 3) * 4);
        int i = 0;
        while (i < data.length) {
            int rem = data.length - i;
            int b0 = data[i] & 0xFF;
            int b1 = rem > 1 ? data[i + 1] & 0xFF : 0;
            int b2 = rem > 2 ? data[i + 2] & 0xFF : 0;
            out.append(ENC[b0 >> 2]);
            out.append(ENC[((b0 & 0x03) << 4) | (b1 >> 4)]);
            out.append(rem > 1 ? ENC[((b1 & 0x0F) << 2) | (b2 >> 6)] : '=');
            out.append(rem > 2 ? ENC[b2 & 0x3F] : '=');
            i += 3;
        }
        return out.toString();
    }

    public static byte[] decode(String text) {
        int[] rev = new int[128];
        for (int i = 0; i < ENC.length; i++) rev[ENC[i]] = i;
        StringBuilder clean = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
            clean.append(c);
        }
        String t = clean.toString();
        int pad = 0;
        while (t.endsWith("=") && pad < 2) { t = t.substring(0, t.length() - 1); pad++; }
        int len = t.length();
        if (len % 4 == 1) throw new IllegalArgumentException("Base64 长度非法");
        ByteArrayOutputStream out = new ByteArrayOutputStream(len / 4 * 3 + 3);
        int i = 0;
        while (i < len) {
            int c0 = rev[t.charAt(i) & 0x7F];
            int c1 = i + 1 < len ? rev[t.charAt(i + 1) & 0x7F] : 0;
            int c2 = i + 2 < len ? rev[t.charAt(i + 2) & 0x7F] : 0;
            int c3 = i + 3 < len ? rev[t.charAt(i + 3) & 0x7F] : 0;
            out.write((c0 << 2) | (c1 >> 4));
            if (i + 2 < len || pad < 2) out.write(((c1 & 0x0F) << 4) | (c2 >> 2));
            if (i + 3 < len || pad < 1) out.write(((c2 & 0x03) << 6) | c3);
            i += 4;
        }
        return out.toByteArray();
    }

    private B64() {}
}
