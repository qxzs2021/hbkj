// ============================================================
// Account Hub - 加密工具层（WebCrypto 实现，Workers 与 Node 18+ 通用）
//   - AES-256-GCM：账号静态存储加密（密钥来自 MASTER_KEY/BACKUP_KEY，64 位 hex）
//   - SHA-256：邀请码只存哈希，原文不落库
//   - Ed25519：服务端对领取结果做数字签名，客户端用内置公钥验证
// ============================================================

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function unb64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

export function unhex(s) {
  const out = new Uint8Array(s.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

async function importAesKey(hexKey, usages) {
  if (!/^[0-9a-fA-F]{64}$/.test(hexKey || '')) {
    throw new Error('AES 密钥必须是 64 位 hex（32 字节），请用 scripts/keygen.mjs 生成');
  }
  return crypto.subtle.importKey('raw', unhex(hexKey), { name: 'AES-GCM' }, false, usages);
}

/** AES-256-GCM 加密，输出 base64(iv(12B) || ciphertext) */
export async function aesEncrypt(hexKey, plaintext) {
  const key = await importAesKey(hexKey, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return b64(out);
}

/** AES-256-GCM 解密，输入 base64(iv || ciphertext) */
export async function aesDecrypt(hexKey, payloadB64) {
  const key = await importAesKey(hexKey, ['decrypt']);
  const raw = unb64(payloadB64);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, key, raw.slice(12));
  return dec.decode(pt);
}

export async function sha256Hex(text) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return hex(new Uint8Array(d));
}

/** 用 PKCS#8 hex 私钥对规范化字符串做 Ed25519 签名，返回 base64 */
export async function signPayload(pkcs8Hex, canonical) {
  const key = await crypto.subtle.importKey('pkcs8', unhex(pkcs8Hex), { name: 'Ed25519' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key, enc.encode(canonical));
  return b64(new Uint8Array(sig));
}

/** 用 32 字节 raw 公钥 hex 验签（客户端 WebView 兼容：raw 失败自动转 SPKI） */
export async function verifySignature(pubRawHex, canonical, sigB64) {
  const pub = unhex(pubRawHex);
  let key;
  try {
    key = await crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
  } catch (e) {
    const spki = new Uint8Array(44);
    spki.set(unhex('302a300506032b6570032100'), 0);
    spki.set(pub, 12);
    key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  }
  return crypto.subtle.verify({ name: 'Ed25519' }, key, unb64(sigB64), enc.encode(canonical));
}

/** 领取结果的规范化签名字符串（v2：签密文，响应中绝不出现明文账号密码） */
export function canonicalClaimString(p) {
  if (p.cred_blob !== undefined) {
    return ['v2', p.claim_id, p.request_id, p.invite_hash, p.cred_blob, p.eph_pub, String(p.issued_at)].join('|');
  }
  return ['v1', p.claim_id, p.request_id, p.invite_hash, p.username, p.password, String(p.issued_at)].join('|');
}

/** 校验设备 P-256 公钥（base64 的未压缩 65 字节点 0x04||X||Y） */
export function validDevicePub(s) {
  if (typeof s !== 'string' || s.length > 256) return false;
  try {
    const raw = unb64(s);
    if (raw.length === 91 && hex(raw.slice(0, 26)) === '3059301306072a8648ce3d020106082a8648ce3d030107034200') return raw[26] === 4;
    return raw.length === 65 && raw[0] === 4;
  } catch { return false; }
}

/**
 * 用设备 P-256 公钥把账号密码端到端加密：
 *   ECDH(P-256) → SHA-256(shared) → AES-256-GCM({"u":...,"p":...})
 * 返回 { eph_pub, cred_blob }（均为 base64）；响应全程不含明文凭据。
 */
export async function sealCredForDevice(cred, devicePubB64) {
  if (!validDevicePub(devicePubB64)) throw new Error('invalid_device_pub');
  let raw = unb64(devicePubB64);
  if (raw.length === 91) raw = raw.slice(-65);
  const pub = await crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, eph.privateKey, 256);
  const aesRaw = await crypto.subtle.digest('SHA-256', bits);
  const key = await crypto.subtle.importKey('raw', aesRaw, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = enc.encode(JSON.stringify({ u: String(cred.username || ''), p: String(cred.password || '') }));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, pt));
  const blob = new Uint8Array(iv.length + ct.length);
  blob.set(iv, 0);
  blob.set(ct, iv.length);
  return { eph_pub: b64(new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey))), cred_blob: b64(blob) };
}

/** 由 claim_id 生成不含真实账号的代称 */
export function accountAlias(claimId) {
  const n = String(claimId || '').replace(/^CLM0*/, '');
  return '校园网账号 #' + (/^\d+$/.test(n) ? n : '已授权');
}
