// Account Hub - 授权（邀请码）生命周期
//
// 每个邀请码在「首次登录」时绑定到一个可用账号，之后该邀请码代表这个账号：
//   - 同一邀请码可以在多台设备上登录（同一账号，凭据在每台设备本地加密保存）
//   - 服务端为每次登录签发 Ed25519 签名的授权令牌（session token）
//   - /api/auth 校验邀请码 + 设备 ID，返回账号凭据 + 令牌
//   - /api/logout 吊销令牌（设备不再能刷新）
//   - release=true 时把邀请码与账号解除绑定，账号回到库存（仅管理员/重置用）

import { signPayload, sha256Hex } from './crypto-util.js';

export const TOKEN_TTL_MS = 7 * 24 * 3600 * 1000; // 7 天

/**
 * 生成授权令牌。格式：base64url(payload) + "." + base64url(signature)
 * payload 为 JSON：{ v, code_hash, account_id, device_id, iat, exp, jti }
 */
export async function issueToken(env, { code_hash, account_id, device_id, now = Date.now(), ttl = TOKEN_TTL_MS }) {
  const payload = {
    v: 1,
    ch: code_hash,
    aid: account_id,
    did: device_id,
    iat: now,
    exp: now + ttl,
    jti: crypto.randomUUID(),
  };
  const payloadB64 = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  const sig = await signPayload(env.SIGN_PRIVATE_KEY, payloadB64);
  return { token: payloadB64 + '.' + b64url(unb64(sig)), payload };
}

export function decodeTokenPayload(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 2) return null;
  try {
    const json = new TextDecoder().decode(unb64(parts[0]));
    return JSON.parse(json);
  } catch { return null; }
}

export async function verifyTokenSignature(env, token, public_key_hex) {
  const parts = String(token || '').split('.');
  if (parts.length !== 2) return false;
  const payloadB64 = parts[0];
  const sigBytes = unb64(parts[1]);
  let key;
  try {
    key = await crypto.subtle.importKey('raw', unhex(public_key_hex), { name: 'Ed25519' }, false, ['verify']);
  } catch {
    const spki = new Uint8Array(44);
    spki.set(unhex('302a300506032b6570032100'), 0);
    spki.set(unhex(public_key_hex), 12);
    key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  }
  return crypto.subtle.verify({ name: 'Ed25519' }, key, sigBytes, new TextEncoder().encode(payloadB64));
}

function b64url(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64(s) {
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}

function unhex(s) {
  const out = new Uint8Array(s.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
