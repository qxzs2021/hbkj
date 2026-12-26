// 在构建机加密运行时包 rt.enc（与 Android 端 Main.java 的 runtimeKey/解密严格一致）
// 用法：node seal-runtime.cjs <rt.zip> <rt.enc>
const fs = require('fs');
const crypto = require('crypto');
const [, , inPath, outPath] = process.argv;
const RT_SEED_A = 'hBk9';
const RT_SEED_B = 'vAu1t-Rt-2026';
const RT_SEED_C = '!zQ7#Lm2';
const rk = crypto.createHash('sha256').update('hbkj-rt|' + RT_SEED_A + RT_SEED_B + RT_SEED_C, 'utf8').digest();
const plain = fs.readFileSync(inPath);
const iv = crypto.randomBytes(12);
const c = crypto.createCipheriv('aes-256-gcm', rk, iv);
const ct = Buffer.concat([c.update(plain), c.final()]);
const tag = c.getAuthTag();
// Java 侧输出格式：iv(12) || ciphertext || tag(16)（GCM Cipher.doFinal 把 tag 附在末尾）
fs.writeFileSync(outPath, Buffer.concat([iv, ct, tag]));
console.log('sealed', outPath, fs.statSync(outPath).size, 'bytes');
