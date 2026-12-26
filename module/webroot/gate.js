/* Account Hub 登录门
 *  - 模块无邀请码时只显示登录框；登录成功并写入本地加密保险库后才解锁运行时
 *  - 凭据只进 vault.dat（AES-256-GCM），页面不保存密码
 *  - 登录令牌到期前自动续签；退出登录立即清除本机授权
 */
'use strict';
const $ = (id) => document.getElementById(id);
const LS_KEY = 'ah.gate.token';

let deviceId = '';

function ksuExec(cmd) {
  return new Promise((resolve) => {
    const ksu = window.ksu;
    if (!ksu || typeof ksu.exec !== 'function') return resolve(null);
    let done = false;
    const cb = '__gate_cb_' + Date.now() + '_' + Math.floor(Math.random() * 9999);
    const finish = (v) => { if (!done) { done = true; try { delete window[cb]; } catch (e) {} resolve(v); } };
    window[cb] = (errno, stdout, stderr) => finish(String(stdout || '') + (stderr ? '\n' + stderr : ''));
    const timer = setTimeout(() => finish(null), 15000);
    try {
      ksu.exec(cmd, '{}', cb);
    } catch (e) {
      clearTimeout(timer);
      try { finish(String(ksu.exec(cmd))); } catch (e2) { finish(null); }
    }
  });
}

function shQuote(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
function b64utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function b64decodeText(b64) {
  const bin = atob(String(b64 || '').replace(/\s+/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}
function toast(msg) {
  const t = $('toast'); t.textContent = msg; t.style.display = 'block';
  setTimeout(() => { t.style.display = 'none'; }, 2200);
}

async function vault(cmd) {
  const MOD = '/data/adb/modules/campus_auto_login';
  const full = 'sh ' + MOD + '/vault.sh ' + cmd;
  const out = await ksuExec(full);
  return out === null ? '' : out;
}

async function loadConfig() {
  const r = await fetch('config.json', { cache: 'no-store' });
  if (!r.ok) throw new Error('配置缺失');
  return r.json();
}

async function initDevice() {
  const out = await vault('device-id');
  const m = out.match(/device_id=([0-9a-f-]{36})/);
  if (m) deviceId = m[1];
  return deviceId;
}

async function checkStatus() {
  const out = await vault('status');
  const kv = {};
  out.split(/\r?\n/).forEach((l) => { const i = l.indexOf('='); if (i > 0) kv[l.slice(0, i)] = l.slice(i + 1); });
  return kv;
}

function showGate(msg) {
  $('gate').style.display = '';
  $('home').style.display = 'none';
  if (msg) { $('err').textContent = msg; $('err').style.display = 'block'; }
  else $('err').style.display = 'none';
}
function showHome(st) {
  $('gate').style.display = 'none';
  $('home').style.display = '';
  $('accUser').textContent = st.account || '已授权';
  $('accState').textContent = '已登录 · 凭据已加密保存';
}

async function login() {
  // 兼容带连字符或纯 10 位字符输入，统一规范化为 AH-XXXX-XXXX
  const compact = $('invite').value.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const m = compact.match(/^AH([23456789ABCDEFGHJKMNPQRSTUVWXYZ]{8})$/);
  if (!m) {
    showGate('邀请码格式不对，应为 AH-XXXX-XXXX'); return;
  }
  const code = 'AH-' + m[1].slice(0, 4) + '-' + m[1].slice(4);
  if (!deviceId) await initDevice();
  if (!deviceId) { showGate('无法读取设备标识（请从 KernelSU 管理器打开）'); return; }
  const btn = $('btnLogin'); btn.disabled = true; btn.textContent = '登录中…';
  try {
    const cfg = await loadConfig();
    const api = String(cfg.api_base || '').replace(/\/+$/, '');
    const resp = await fetch(api + '/api/auth', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ invite_code: code, device_id: deviceId }),
    });
    const j = await resp.json();
    if (!j.success) {
      const map = { invalid_code: '邀请码无效', code_used: '邀请码已失效', code_expired: '邀请码已过期', code_disabled: '邀请码已被禁用', no_inventory: '暂无可用账号，请联系管理员' };
      showGate((map[j.error] || ('登录失败：' + (j.message || j.error))) + '（' + code + '）');
      return;
    }
    // 校验服务端签名（防中间人）
    const ok = await verifyClaim(j, cfg.public_key_hex);
    if (ok === false) { showGate('签名验证失败，响应可能被篡改'); return; }
    // 写入加密保险库（一次性命令，明文只经 base64 传入）
    const state = { authorized: true, token: j.token, expiresAt: j.token_expires_at, account: { username: j.account.username, password: j.account.password }, invite_hash: j.invite_hash, claim_id: j.claim_id };
    const out = await vault('state-put ' + shQuote(b64utf8(JSON.stringify(state))));
    if (out.indexOf('res=ok') < 0) { showGate('写入本地加密保险库失败'); return; }
    localStorage.setItem(LS_KEY, JSON.stringify({ token: j.token, exp: j.token_expires_at }));
    // 解封运行时（登录后才存在）
    await vault('init');
    $('invite').value = '';
    showHome({ account: j.account.username });
    toast('登录成功，账号已加密保存');
  } catch (e) {
    showGate('网络或系统错误：' + String(e && e.message || e));
  } finally {
    btn.disabled = false; btn.textContent = '登录';
  }
}

async function verifyClaim(j, pubkeyHex) {
  if (!pubkeyHex || pubkeyHex.length !== 64) return null;
  const canonical = ['v1', j.claim_id, j.request_id, j.invite_hash, j.account.username, j.account.password, j.issued_at].join('|');
  const keyBytes = new Uint8Array(pubkeyHex.length / 2);
  for (let i = 0; i < keyBytes.length; i++) keyBytes[i] = parseInt(pubkeyHex.substr(i * 2, 2), 16);
  const spki = new Uint8Array(44);
  spki.set(new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]), 0);
  spki.set(keyBytes, 12);
  const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  const bin = atob(j.signature || '');
  const sig = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) sig[i] = bin.charCodeAt(i);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, sig, new TextEncoder().encode(canonical));
}

async function refreshIfNeeded(st) {
  const now = Date.now();
  const exp = Number(st.exp || 0);
  if (!st.token || !exp || exp - now > 48 * 3600 * 1000) return true;
  try {
    const cfg = await loadConfig();
    const api = String(cfg.api_base || '').replace(/\/+$/, '');
    const r = await fetch(api + '/api/auth/refresh', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: st.token, device_id: deviceId }),
    });
    const j = await r.json();
    if (!j.success) return false;
    const cur = JSON.parse(b64decodeText(await vault('state-get')) || '{}');
    cur.token = j.token; cur.expiresAt = j.token_expires_at;
    await vault('state-put ' + shQuote(b64utf8(JSON.stringify(cur))));
    return true;
  } catch { return true; } // 网络失败不阻断本地使用
}

async function logout() {
  try {
    // 先取令牌并在服务端吊销，再清本机
    const dex = JSON.parse(b64decodeText(await vault('state-get')) || '{}');
    if (dex.token) {
      const cfg = await loadConfig();
      await fetch(String(cfg.api_base).replace(/\/+$/, '') + '/api/logout', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: dex.token }),
      }).catch(() => {});
    }
  } catch (e) {}
  await vault('logout');
  localStorage.removeItem(LS_KEY);
  showGate('已退出登录，本机授权与运行时已清除');
}

function enterPanel() {
  // 进入解封后的运行时面板（同一 WebUI 源内）
  location.href = 'rt/panel.html';
}

document.addEventListener('DOMContentLoaded', async () => {
  $('invite').value = '';
  $('btnLogin').onclick = login;
  $('btnLogout').onclick = logout;
  $('btnEnter').onclick = enterPanel;
  $('invite').addEventListener('keydown', (e) => { if (e.key === 'Enter') login(); });
  $('invite').addEventListener('input', (e) => {
    e.target.value = e.target.value.toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 12);
  });
  await initDevice();
  const st = await checkStatus();
  if (st.authorized === '1') {
    // 需要解锁运行时并校验令牌；过期则重新登录
    let alive = true;
    if (st.token) {
      const ok = await refreshIfNeeded(st);
      if (ok === false) alive = false;
    }
    if (alive) {
      const out = await vault('init');
      if (out.indexOf('res=ok') >= 0) { showHome(st); return; }
    }
    showGate('授权已失效，请重新输入邀请码登录');
  } else {
    showGate('');
  }
});
