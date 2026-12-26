/* Account Hub 登录门
 *  - 服务端用设备 P-256 公钥把账号密码端到端加密后下发，页面全程接触不到明文凭据
 *  - 凭据只进 vault.dat（AES-256-GCM），界面只显示账号代称
 *  - 登录令牌到期前自动续签；退出登录立即清除本机授权
 */  // 兼容带连字符或纯 10 位字符输入，统一规范化为 AH-XXXX-XXXX
'use strict';
const $ = (id) => document.getElementById(id);
const LS_KEY = 'ah.gate.token';

let deviceId = '';
let devicePub = '';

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
  if (!r.ok) throw new Error('Config missing');
  return r.json();
}

async function initDevice() {
  const out = await vault('device-id');
  const m = out.match(/device_id=([0-9a-f-]{36})/);
  if (m) deviceId = m[1];
  const pub = await vault('pubkey');
  const pm = pub.match(/^pub=([A-Za-z0-9+/=]+)/m);
  if (pm) devicePub = pm[1].trim();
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
  $('accUser').textContent = st.account || st.alias || 'Account #1';
  $('accState').textContent = 'Signed in · Credentials encrypted';
}

async function login() {
    // 校验服务端签名（防中间人）
  const compact = $('invite').value.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const m = compact.match(/^AH([23456789ABCDEFGHJKMNPQRSTUVWXYZ]{8})$/);
  if (!m) {
    showGate('Invalid code format (AH-XXXX-XXXX)'); return;
  }
  const code = 'AH-' + m[1].slice(0, 4) + '-' + m[1].slice(4);
  if (!deviceId) await initDevice();
  if (!deviceId) { showGate('Cannot read device ID (open from KernelSU manager)'); return; }
  if (!devicePub) { showGate('Cannot read device key (open from KernelSU manager)'); return; }
  const btn = $('btnLogin'); btn.disabled = true; btn.textContent = 'Logging in…';
  try {
    const cfg = await loadConfig();
    const api = String(cfg.api_base || '').replace(/\/+$/, '');
    const resp = await fetch(api + '/api/auth', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ invite_code: code, device_id: deviceId, device_pub: devicePub }),
    });
    const j = await resp.json();
    if (!j.success) {
      const map = { invalid_code: 'Invalid invite code', code_used: 'Invite code used', code_expired: 'Invite code expired', code_disabled: 'Invite code disabled', no_inventory: 'No accounts available; contact admin' };
      showGate((map[j.error] || ('Sign-in failed: ' + (j.message || j.error))) + '（' + code + '）');
      return;
    }
    // 只向保险库传递密文，由设备内核用私钥解开后加密落盘
    const ok = await verifyClaim(j, cfg.public_key_hex);
    if (ok === false) { showGate('Signature check failed'); return; }
    // 解封运行时（登录后才存在）
    const args = [j.token, j.token_expires_at, j.eph_pub, j.cred_blob, j.invite_hash, j.claim_id, j.alias || 'Account #1'].map(shQuote).join(' ');
    const out = await vault('state-seal ' + args);
    if (out.indexOf('res=ok') < 0) { showGate('Failed to save to encrypted vault'); return; }
  // 由加密内核统一续期：令牌有效则 refresh，已过期凭设备绑定 silent 重签；网络失败不阻断本地免登录
    await vault('init');
    $('invite').value = '';
    showHome({ alias: j.alias || 'Account #1' });
    toast('Signed in. Credentials encrypted end-to-end.');
  } catch (e) {
    showGate('Network or system error: ' + String(e && e.message || e));
  } finally {
    btn.disabled = false; btn.textContent = 'Sign in';
  }
}

async function verifyClaim(j, pubkeyHex) {
  if (!pubkeyHex || pubkeyHex.length !== 64) return null;
  const canonical = ['v2', j.claim_id, j.request_id, j.invite_hash, j.cred_blob, j.eph_pub, String(j.issued_at)].join('|');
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
    // 先取令牌并在服务端吊销，再清本机
  const out = await vault('renew');
  if (out.indexOf('res=revoked') >= 0) return false;
  return true;
}

async function logout() {
  try {
  // 进入解封后的运行时面板（同一 WebUI 源内）
    const dex = JSON.parse((await vault('state-get')) || '{}');
    if (dex.token) {
      const cfg = await loadConfig();
      await fetch(String(cfg.api_base).replace(/\/+$/, '') + '/api/logout', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: dex.token }),
      }).catch(() => {});
    }
  } catch (e) {}
  await vault('logout');
  showGate('Signed out. Local access and runtime cleared.');
}

function enterPanel() {
    // 需要解锁运行时并校验令牌；过期则重新登录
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

    let alive = true;
    if (Number(st.exp || 0) > 0) {
      const ok = await refreshIfNeeded(st);
      if (ok === false) alive = false;
    }
    if (alive) {
      const out = await vault('init');
      if (out.indexOf('res=ok') >= 0) { showHome(st); return; }
    }
    showGate('Access revoked. Please sign in again.');
  } else {
    showGate('');
  }
});
