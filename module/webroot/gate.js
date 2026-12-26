/* HBKJ Net sign-in gate
 *  - Server encrypts credentials end-to-end with the device P-256 public key
 *  - Credentials only enter vault.dat (AES-256-GCM); UI shows a generic alias
 *  - One status call at boot returns device ID, public key and auth state
 *  - state-seal decrypts, seals and unseals the runtime in a single JVM
 */
'use strict';
const $ = (id) => document.getElementById(id);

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
  const out = await ksuExec('sh ' + MOD + '/vault.sh ' + cmd);
  return out === null ? '' : out;
}

async function loadConfig() {
  const r = await fetch('config.json', { cache: 'no-store' });
  if (!r.ok) throw new Error('Config missing');
  return r.json();
}

async function bootStatus() {
  const out = await vault('status');
  const kv = {};
  out.split(/\r?\n/).forEach((l) => { const i = l.indexOf('='); if (i > 0) kv[l.slice(0, i)] = l.slice(i + 1); });
  deviceId = kv.device_id || '';
  devicePub = kv.pub || '';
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
  $('accUser').textContent = enAlias(st.alias);
  $('accState').textContent = 'Signed in · Credentials encrypted';
}
function enAlias(a) {
  const s = String(a || '').replace(/校园网账号/g, 'Account').replace(/校园网/g, 'Campus').trim();
  return s || 'Account #1';
}

async function login() {
  const compact = $('invite').value.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const m = compact.match(/^AH([23456789ABCDEFGHJKMNPQRSTUVWXYZ]{8})$/);
  if (!m) { showGate('Invalid code format (AH-XXXX-XXXX)'); return; }
  const code = 'AH-' + m[1].slice(0, 4) + '-' + m[1].slice(4);
  if (!deviceId) { showGate('Cannot read device ID (open from KernelSU manager)'); return; }
  if (!devicePub) { showGate('Cannot read device key (open from KernelSU manager)'); return; }
  const btn = $('btnLogin'); btn.disabled = true; btn.textContent = 'Signing in…';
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
      showGate((map[j.error] || ('Sign-in failed: ' + (j.message || j.error))) + ' (' + code + ')');
      return;
    }
    const ok = await verifyClaim(j, cfg.public_key_hex);
    if (ok === false) { showGate('Signature check failed'); return; }
    const args = [j.token, j.token_expires_at, j.eph_pub, j.cred_blob, j.invite_hash, j.claim_id, enAlias(j.alias)].map(shQuote).join(' ');
    const out = await vault('state-seal ' + args);
    if (out.indexOf('res=ok') < 0) { showGate('Failed to save to encrypted vault'); return; }
    $('invite').value = '';
    showHome({ alias: enAlias(j.alias) });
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

async function refreshIfNeeded() {
  const out = await vault('renew');
  return out.indexOf('res=revoked') < 0;
}

async function logout() {
  try {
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

function enterPanel() { location.href = 'rt/panel.html'; }

document.addEventListener('DOMContentLoaded', async () => {
  $('invite').value = '';
  $('btnLogin').onclick = login;
  $('btnLogout').onclick = logout;
  $('btnEnter').onclick = enterPanel;
  $('invite').addEventListener('keydown', (e) => { if (e.key === 'Enter') login(); });
  $('invite').addEventListener('input', (e) => {
    e.target.value = e.target.value.toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 12);
  });
  const st = await bootStatus();
  if (st.authorized === '1') {
    let alive = true;
    if (Number(st.exp || 0) > 0) alive = await refreshIfNeeded();
    if (alive) { showHome(st); return; }
    showGate('Access revoked. Please sign in again.');
  } else {
    showGate('');
  }
});
