package com.hbkj.vault;

import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Account Hub 本地加密内核（root 下经 app_process 运行）。
 *
 * 密钥层次：
 *   1) 运行时包 rt.enc：由固化的模块运行时密钥 Krt（代码内派生，不落盘）做 AES-256-GCM，
 *      解密得到 zip 后解压到 /data/adb/accounthub/rt（仅 root 可读）。
 *   2) 状态保险库 vault.dat：由每设备随机主密钥 Kd 派生的 Kv（HMAC-SHA256）做 AES-256-GCM。
 *      Kd 用 guardKey 包裹后存在 key.enc；guardKey = SHA-256(种子 || device.id)。
 *   3) 账号凭据只存在于 vault.dat 密文中；自动登录时由 creds 子命令解密到内存。
 *   4) 服务端下发凭据使用设备 P-256 公钥端到端加密（ECDH → SHA-256 → AES-GCM），
 *      WebUI / shell 参数 / 状态输出全程不接触明文账号密码；界面只显示代称 alias。
 *
 * 子命令：
 *   selftest
 *   device-id
 *   pubkey                     设备 P-256 公钥（SPKI base64）
 *   state-seal <token> <expMs> <ephPubB64> <credBlobB64> <inviteHash> <claimId> <alias>
 *   state-put <b64明文>        state-load        status        creds
 *   state-set-session <token> <expMs>             state-clear
 *   runtime-unseal <rt.enc> <outDir>
 */
public class Main {
    static final String STATE_DIR = "/data/adb/accounthub";
    static final String KEY_FILE = STATE_DIR + "/key.enc";
    static final String DEV_FILE = STATE_DIR + "/device.id";
    static final String VAULT_FILE = STATE_DIR + "/vault.dat";
    static final String DEVICE_KEY_FILE = STATE_DIR + "/device.key";

    static final String GUARD_SEED = "Hbk7!vAu1t#2026@Guard$Seed%9xQ2mZ";
    static final String RT_SEED_A = "hBk9";
    static final String RT_SEED_B = "vAu1t-Rt-2026";
    static final String RT_SEED_C = "!zQ7#Lm2";

    static final SecureRandom RNG = new SecureRandom();

    public static void main(String[] args) {
        try {
            if (args.length == 0) { usage(); return; }
            switch (args[0]) {
                case "selftest": cmdSelftest(); break;
                case "device-id": cmdDeviceId(); break;
                case "pubkey": cmdPubkey(); break;
                case "state-seal": cmdStateSeal(args[1], args[2], args[3], args[4], args[5], args[6], args[7]); break;
                case "state-put": cmdStatePut(args[1]); break;
                case "state-load": cmdStateLoad(); break;
                case "state-set-session": cmdStateSetSession(args[1], Long.parseLong(args[2])); break;
                case "state-clear": cmdStateClear(); break;
                case "status": cmdStatus(); break;
                case "creds": cmdCreds(); break;
                case "runtime-unseal": cmdRuntimeUnseal(args[1], args[2]); break;
                case "runtime-seal": cmdRuntimeSeal(args[1], args[2]); break;
                default: usage();
            }
        } catch (Exception e) {
            System.out.println("res=err");
            System.out.println("err=" + (e.getMessage() == null ? e.toString() : e.getMessage()));
            System.exit(1);
        }
    }

    static void usage() {
        System.out.println("res=err");
        System.out.println("err=缺少子命令");
    }

    static void ensureStateDir() throws Exception {
        File d = new File(STATE_DIR);
        if (!d.exists()) d.mkdirs();
        chmod700(STATE_DIR);
    }

    static void chmod600(String path) {
        try { Files.setPosixFilePermissions(new File(path).toPath(), PosixFilePermissions.fromString("rw-------")); } catch (Exception ignore) {}
    }

    static void chmod700(String path) {
        try { Files.setPosixFilePermissions(new File(path).toPath(), PosixFilePermissions.fromString("rwx------")); } catch (Exception ignore) {}
    }

    static void chmod644(String path) {
        try { Files.setPosixFilePermissions(new File(path).toPath(), PosixFilePermissions.fromString("rw-r--r--")); } catch (Exception ignore) {}
    }

    static void chmod755(String path) {
        try { Files.setPosixFilePermissions(new File(path).toPath(), PosixFilePermissions.fromString("rwxr-xr-x")); } catch (Exception ignore) {}
    }

    static void writeFile(String path, byte[] data, int mode) throws Exception {
        File f = new File(path);
        File parent = f.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        try (FileOutputStream out = new FileOutputStream(f)) { out.write(data); }
        if (mode == 600) chmod600(path);
        else if (mode == 700) chmod700(path);
    }

    static byte[] readFile(String path) throws Exception {
        File f = new File(path);
        byte[] buf = new byte[(int) f.length()];
        try (FileInputStream in = new FileInputStream(f)) {
            int off = 0;
            while (off < buf.length) { int n = in.read(buf, off, buf.length - off); if (n < 0) break; off += n; }
        }
        return buf;
    }

    static String b64e(byte[] b) { return Base64.encodeToString(b, Base64.NO_WRAP); }
    static byte[] b64d(String s) { return Base64.decode(s, Base64.NO_WRAP); }

    static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    static byte[] hmacSha256(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    static byte[] aesGcmEncrypt(byte[] key, byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    static byte[] aesGcmDecrypt(byte[] key, byte[] blob) throws Exception {
        byte[] iv = new byte[12];
        byte[] ct = new byte[blob.length - 12];
        System.arraycopy(blob, 0, iv, 0, 12);
        System.arraycopy(blob, 12, ct, 0, ct.length);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return c.doFinal(ct);
    }

    static byte[] deviceId(boolean createIfMissing) throws Exception {
        ensureStateDir();
        File f = new File(DEV_FILE);
        if (f.exists() && f.length() > 0) {
            return new String(readFile(DEV_FILE), StandardCharsets.UTF_8).trim().getBytes(StandardCharsets.UTF_8);
        }
        if (!createIfMissing) return "".getBytes(StandardCharsets.UTF_8);
        byte[] raw = new byte[16];
        RNG.nextBytes(raw);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length; i++) {
            if (i == 4 || i == 6 || i == 8 || i == 10) sb.append('-');
            sb.append(String.format("%02x", raw[i] & 0xff));
        }
        String id = sb.toString();
        writeFile(DEV_FILE, id.getBytes(StandardCharsets.UTF_8), 600);
        return id.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] guardKey() throws Exception {
        byte[] id = deviceId(true);
        return sha256((GUARD_SEED + "|" + new String(id, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8));
    }

    static byte[] loadOrCreateKd() throws Exception {
        ensureStateDir();
        File f = new File(KEY_FILE);
        if (f.exists() && f.length() > 0) {
            byte[] wrapped = b64d(new String(readFile(KEY_FILE), StandardCharsets.UTF_8).trim());
            return aesGcmDecrypt(guardKey(), wrapped);
        }
        byte[] kd = new byte[32];
        RNG.nextBytes(kd);
        byte[] wrapped = aesGcmEncrypt(guardKey(), kd);
        writeFile(KEY_FILE, b64e(wrapped).getBytes(StandardCharsets.UTF_8), 600);
        return kd;
    }

    static byte[] kvKey(byte[] kd) throws Exception {
        return hmacSha256(kd, "hbkj-vault-v1".getBytes(StandardCharsets.UTF_8));
    }

    private static final byte[] P256_SPKI_PREFIX = new byte[] {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00
    };

    /** 设备 ECDH P-256 密钥对，私钥加密存 device.key（guardKey 包裹，600） */
    static KeyPair deviceKeyPair() throws Exception {
        ensureStateDir();
        File f = new File(DEVICE_KEY_FILE);
        String text;
        if (f.exists() && f.length() > 0) {
            text = new String(aesGcmDecrypt(guardKey(), b64d(new String(readFile(DEVICE_KEY_FILE), StandardCharsets.UTF_8).trim())), StandardCharsets.UTF_8);
        } else {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"), RNG);
            KeyPair kp = g.generateKeyPair();
            text = b64e(kp.getPrivate().getEncoded()) + "|" + b64e(kp.getPublic().getEncoded());
            writeFile(DEVICE_KEY_FILE, b64e(aesGcmEncrypt(guardKey(), text.getBytes(StandardCharsets.UTF_8))).getBytes(StandardCharsets.UTF_8), 600);
        }
        String[] parts = text.split("\\|");
        if (parts.length != 2) throw new Exception("device-key-broken");
        KeyFactory kf = KeyFactory.getInstance("EC");
        PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(b64d(parts[0])));
        PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(b64d(parts[1])));
        return new KeyPair(pub, priv);
    }

    static void cmdPubkey() throws Exception {
        System.out.println("pub=" + b64e(deviceKeyPair().getPublic().getEncoded()));
    }

    /** 接收服务端用设备公钥加密的 ECDH 密文，在内存里解开并存进 vault.dat */
    static void cmdStateSeal(String token, String expStr, String ephPubB64, String credBlobB64,
                             String inviteHash, String claimId, String alias) throws Exception {
        ensureStateDir();
        byte[] ephRaw = b64d(ephPubB64.trim());
        if (ephRaw.length != 65 || ephRaw[0] != 4) throw new Exception("bad-eph-pub");
        byte[] ephDer = new byte[P256_SPKI_PREFIX.length + ephRaw.length];
        System.arraycopy(P256_SPKI_PREFIX, 0, ephDer, 0, P256_SPKI_PREFIX.length);
        System.arraycopy(ephRaw, 0, ephDer, P256_SPKI_PREFIX.length, ephRaw.length);
        PublicKey ephPub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(ephDer));
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(deviceKeyPair().getPrivate());
        ka.doPhase(ephPub, true);
        byte[] aesKey = sha256(ka.generateSecret());
        byte[] credJson = aesGcmDecrypt(aesKey, b64d(credBlobB64.trim()));
        org.json.JSONObject cred = new org.json.JSONObject(new String(credJson, StandardCharsets.UTF_8));
        org.json.JSONObject acc = new org.json.JSONObject();
        acc.put("username", cred.optString("u", ""));
        acc.put("password", cred.optString("p", ""));
        org.json.JSONObject state = new org.json.JSONObject();
        state.put("authorized", true);
        state.put("token", token);
        state.put("expiresAt", Long.parseLong(expStr));
        state.put("alias", alias);
        state.put("account", acc);
        state.put("invite_hash", inviteHash);
        state.put("claim_id", claimId);
        byte[] vk = kvKey(loadOrCreateKd());
        writeFile(VAULT_FILE, aesGcmEncrypt(vk, state.toString().getBytes(StandardCharsets.UTF_8)), 600);
        System.out.println("res=ok");
    }

    static byte[] runtimeKey() throws Exception {
        String seed = RT_SEED_A + RT_SEED_B + RT_SEED_C;
        return sha256(("hbkj-rt|" + seed).getBytes(StandardCharsets.UTF_8));
    }

    // ---------- 子命令 ----------
    static void cmdSelftest() throws Exception {
        byte[] sample = "hello-accounthub-vault".getBytes(StandardCharsets.UTF_8);
        byte[] g = guardKey();
        boolean gOk = new String(aesGcmDecrypt(g, aesGcmEncrypt(g, sample)), StandardCharsets.UTF_8).equals("hello-accounthub-vault");
        byte[] kd = loadOrCreateKd();
        byte[] vk = kvKey(kd);
        boolean vOk = new String(aesGcmDecrypt(vk, aesGcmEncrypt(vk, sample)), StandardCharsets.UTF_8).equals("hello-accounthub-vault");
        byte[] rk = runtimeKey();
        boolean rOk = new String(aesGcmDecrypt(rk, aesGcmEncrypt(rk, sample)), StandardCharsets.UTF_8).equals("hello-accounthub-vault");
        System.out.println("guard=" + gOk);
        System.out.println("vault=" + vOk);
        System.out.println("runtime=" + rOk);
        System.out.println("kd_len=" + kd.length);
        System.out.println("res=" + ((gOk && vOk && rOk && kd.length == 32) ? "ok" : "fail"));
    }

    static void cmdDeviceId() throws Exception {
        System.out.println("device_id=" + new String(deviceId(true), StandardCharsets.UTF_8));
    }

    static void cmdStatePut(String b64text) throws Exception {
        ensureStateDir();
        byte[] plain = b64d(b64text.trim());
        byte[] vk = kvKey(loadOrCreateKd());
        writeFile(VAULT_FILE, aesGcmEncrypt(vk, plain), 600);
        System.out.println("res=ok");
    }

    static void cmdStateLoad() throws Exception {
        org.json.JSONObject o = new org.json.JSONObject(loadStateText());
        org.json.JSONObject safe = new org.json.JSONObject();
        safe.put("authorized", o.optBoolean("authorized", false));
        safe.put("expiresAt", o.optLong("expiresAt", 0));
        safe.put("alias", o.optString("alias", "校园网账号"));
        safe.put("token", o.optString("token", ""));
        safe.put("claim_id", o.optString("claim_id", ""));
        safe.put("invite_hash", o.optString("invite_hash", ""));
        System.out.print(safe.toString());
    }

    static void cmdStateSetSession(String token, long exp) throws Exception {
        String text = loadStateText();
        org.json.JSONObject o = new org.json.JSONObject(text);
        o.put("token", token);
        o.put("expiresAt", exp);
        cmdStatePut(b64e(o.toString().getBytes(StandardCharsets.UTF_8)));
    }

    static void cmdStateClear() throws Exception {
        File f = new File(VAULT_FILE);
        if (f.exists()) f.delete();
        System.out.println("res=ok");
    }

    static String loadStateText() throws Exception {
        File f = new File(VAULT_FILE);
        if (!f.exists()) return "{}";
        byte[] vk = kvKey(loadOrCreateKd());
        return new String(aesGcmDecrypt(vk, readFile(VAULT_FILE)), StandardCharsets.UTF_8);
    }

    static void cmdStatus() throws Exception {
        ensureStateDir();
        boolean vaultExists = new File(VAULT_FILE).exists();
        boolean auth = false, expired = false;
        String alias = "校园网账号";
        long exp = 0;
        if (vaultExists) {
            try {
                org.json.JSONObject o = new org.json.JSONObject(loadStateText());
                auth = o.optBoolean("authorized", false);
                exp = o.optLong("expiresAt", 0);
                String a = o.optString("alias", "");
                if (a.length() > 0) alias = a;
                if (auth && exp > 0 && exp <= System.currentTimeMillis()) expired = true;
            } catch (Throwable ignore) {}
        }
        System.out.println("authorized=" + ((auth && !expired) ? "1" : "0"));
        System.out.println("expired=" + (expired ? "1" : "0"));
        System.out.println("account=" + alias);
        System.out.println("device=" + new String(deviceId(true), StandardCharsets.UTF_8));
        System.out.println("vault=" + (vaultExists ? "1" : "0"));
        System.out.println("exp=" + exp);
    }

    /** 自动登录用：仅当授权有效且未过期时输出 base64 编码的账号密码（只到标准输出，不落盘） */
    static void cmdCreds() throws Exception {
        String user = "", pass = "";
        try {
            org.json.JSONObject o = new org.json.JSONObject(loadStateText());
            boolean auth = o.optBoolean("authorized", false);
            long exp = o.optLong("expiresAt", 0);
            boolean expired = exp > 0 && exp <= System.currentTimeMillis();
            if (auth && !expired) {
                org.json.JSONObject a = o.optJSONObject("account");
                if (a != null) {
                    user = a.optString("username", "");
                    pass = a.optString("password", "");
                }
            }
        } catch (Throwable ignore) {}
        if (user.length() > 0 && pass.length() > 0) {
            System.out.println("u=" + b64e(user.getBytes(StandardCharsets.UTF_8)));
            System.out.println("p=" + b64e(pass.getBytes(StandardCharsets.UTF_8)));
        } else {
            System.out.println("u=");
            System.out.println("p=");
        }
    }

    static void cmdRuntimeSeal(String zipPath, String outPath) throws Exception {
        byte[] enc = aesGcmEncrypt(runtimeKey(), readFile(zipPath));
        writeFile(outPath, enc, 600);
        System.out.println("res=ok");
        System.out.println("size=" + enc.length);
    }

    static void cmdRuntimeUnseal(String rtEncPath, String outDir) throws Exception {
        byte[] zipBytes = aesGcmDecrypt(runtimeKey(), readFile(rtEncPath));
        File dir = new File(outDir);
        if (!dir.exists()) dir.mkdirs();
        chmod755(outDir);
        try (ZipInputStream zin = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry e;
            int count = 0;
            while ((e = zin.getNextEntry()) != null) {
                if (e.isDirectory()) continue;
                String name = e.getName();
                if (name.contains("..") || name.startsWith("/")) throw new Exception("bad-entry");
                File out = new File(dir, name);
                File parent = out.getParentFile();
                if (parent != null && !parent.exists()) { parent.mkdirs(); chmod755(parent.getAbsolutePath()); }
                try (OutputStream os = new FileOutputStream(out)) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = zin.read(buf)) > 0) os.write(buf, 0, n);
                }
                boolean executable = name.endsWith(".sh") || name.endsWith(".dex");
                if (executable) chmod700(out.getAbsolutePath()); else chmod644(out.getAbsolutePath());
                count++;
            }
            writeFile(outDir + "/.ready", ("v=" + (System.currentTimeMillis() / 1000)).getBytes(StandardCharsets.UTF_8), 600);
            System.out.println("res=ok");
            System.out.println("files=" + count);
        }
    }
}
