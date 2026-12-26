/* ============================================================
 * Account Hub WebUI 逻辑
 *  - 配置存 localStorage（KSU WebView 持久）+ 尝试模块目录 config.json
 *  - 领取: POST {api}/api/claim {invite_code, request_id}
 *  - 幂等: request_id 生成后保存，网络失败重试同一 id，可跨断网恢复
 *  - 验签: Ed25519 (WebCrypto) 服务端公钥校验防篡改/钓鱼
 * ============================================================ */
'use strict';

const $ = (id) => document.getElementById(id);
const LS = {
  cfg: 'ah.cfg', records: 'ah.records', rid: 'ah.request_id',
};

/* ---------------- 配置 ---------------- */
function loadCfg() {
  try { return JSON.parse(localStorage.getItem(LS.cfg)) || {}; } catch { return {}; }
}
function saveCfg(cfg) { localStorage.setItem(LS.cfg, JSON.stringify(cfg)); }

function cfg() {
  const c = loadCfg();
  return {
    api: (c.api || '').replace(/\/+$/, ''),
    pubkey: (c.pubkey || '').trim().toLowerCase(),
  };
}

/* ---------------- 本机记录 ---------------- */
function records() { try { return JSON.parse(localStorage.getItem(LS.records)) || []; } catch { return []; } }
function addRecord(rec) {
  const list = records();
  list.unshift(rec);
  localStorage.setItem(LS.records, JSON.stringify(list.slice(0, 20)));
  renderRecords();
}
function renderRecords() {
  const list = records();
  const box = $('local-list');
  if (!list.length) { box.innerHTML = '<p class="hint">暂无记录</p>'; return; }
  box.innerHTML = list.map((r) =>
    `<div class="record"><div class="t">${esc(r.time)} · ${esc(r.claim_id)}</div>` +
    `<div class="u">${esc(r.username)} / ${esc(r.password)}</div></div>`).join('');
}
function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/* ---------------- Toast ---------------- */
let toastTimer = null;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hide');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hide'), 1800);
}

/* ---------------- request_id（幂等） ---------------- */
function currentRequestId() { return localStorage.getItem(LS.rid) || ''; }
function newRequestId() {
  const id = crypto.randomUUID ? crypto.randomUUID()
    : 'rid-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
  localStorage.setItem(LS.rid, id);
  return id;
}

/* ---------------- Ed25519 验签 ---------------- */
async function verifyResponse(resp, pubkeyHex) {
  if (!pubkeyHex || pubkeyHex.length !== 64) return null; // 未配置公钥 → 无法验证
  const canonical = ['v1', resp.claim_id, resp.request_id, resp.invite_hash,
    resp.account.username, resp.account.password, resp.issued_at].join('|');
  const keyBytes = hexToBytes(pubkeyHex);
  // raw 32 字节 → 包 SPKI 头成为可导入格式
  const spki = new Uint8Array(44);
  spki.set(new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]), 0);
  spki.set(keyBytes, 12);
  const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  const sig = b64ToBytes(resp.signature);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, sig, new TextEncoder().encode(canonical));
}
function hexToBytes(h) {
  const a = new Uint8Array(h.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16);
  return a;
}
function b64ToBytes(b) {
  const bin = atob(b);
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}

/* ---------------- 领取 ---------------- */
const ERR_TEXT = {
  invalid_code: '邀请码无效，检查是否抄错',
  code_used: '这个邀请码已被使用',
  code_expired: '邀请码已过期',
  code_disabled: '邀请码已被管理员停用',
  no_inventory: '库存已领完，等管理员补货',
  not_found: '没有找到这个领取请求（request_id 不对）',
};

async function doClaim(code) {
  const { api, pubkey } = cfg();
  if (!api) { showErr('请先在「设置」里填 API 地址'); return; }
  if (!/^AH-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$/.test(code)) {
    showErr('邀请码格式不对，应为 AH-XXXX-XXXX'); return;
  }

  const rid = currentRequestId() || newRequestId();
  const btn = $('btn-claim');
  btn.disabled = true;
  btn.textContent = '领取中…';
  $('claim-error').classList.add('hide');

  try {
    const r = await fetch(api + '/api/claim', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ invite_code: code, request_id: rid }),
    });
    const j = await r.json();

    if (!j.success) {
      if (j.error === 'code_used' || j.error === 'invalid_code' || j.error === 'code_expired' || j.error === 'code_disabled') {
        // 这个邀请码废了，换码时换新 request_id
        localStorage.removeItem(LS.rid);
      }
      showErr(ERR_TEXT[j.error] || ('领取失败: ' + (j.message || j.error)));
      return;
    }

    const ok = await verifyResponse(j, pubkey);
    if (ok === false) { showErr('签名验证失败！响应可能被篡改，请勿使用'); return; }

    // 成功 → 清 rid，记录本机
    localStorage.removeItem(LS.rid);
    const now = new Date().toLocaleString('zh-CN', { hour12: false });
    addRecord({ username: j.account.username, password: j.account.password, claim_id: j.claim_id, time: now });

    $('claim-form').classList.add('hide');
    $('claim-result').classList.remove('hide');
    $('r-user').textContent = j.account.username;
    $('r-pass').textContent = j.account.password;
    $('r-claim').textContent = j.claim_id + (ok === true ? ' · 签名已验证' : '');
    $('r-time').textContent = now;
  } catch (e) {
    // 网络失败：request_id 已保存，用户直接重试即可断网恢复
    showErr('网络失败：' + e.message + '。直接再点一次「领取账号」会自动恢复（不会重复扣码）。');
  } finally {
    btn.disabled = false;
    btn.textContent = '领取账号';
  }
}

function showErr(msg) {
  const e = $('claim-error');
  e.textContent = msg;
  e.classList.remove('hide');
}

/* ---------------- 连接状态 ---------------- */
async function pingStatus() {
  const { api } = cfg();
  const el = $('conn-status');
  if (!api) { el.textContent = '未配置 API'; return; }
  try {
    const r = await fetch(api + '/api/status');
    const j = await r.json();
    if (!j.success) { el.textContent = '服务异常'; return; }
    const left = j.inventory.available;
    const low = left <= 2;
    el.textContent = `已连接 · 库存 ${left} · 可用邀请码 ${j.inventory.invites_unused}` + (low ? ' ⚠ 库存告急' : '');
    el.classList.toggle('warn', low);
  } catch { el.textContent = '连接失败'; }
}

/* ---------------- 事件绑定 ---------------- */
document.addEventListener('click', (ev) => {
  const t = ev.target;

  if (t.id === 'btn-claim') doClaim($('invite-input').value.trim().toUpperCase());

  if (t.id === 'btn-claim-again') {
    $('claim-result').classList.add('hide');
    $('claim-form').classList.remove('hide');
    $('invite-input').value = '';
    $('invite-input').focus();
  }

  if (t.dataset && t.dataset.copy) {
    const text = $(t.dataset.copy).textContent;
    (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject())
      .then(() => toast('已复制'))
      .catch(() => {
        // WebView 无剪贴板权限时退化：选中让用户手动复制
        const sel = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents($(t.dataset.copy));
        sel.removeAllRanges();
        sel.addRange(range);
        toast('已选中文本，长按复制');
      });
  }

  if (t.id === 'btn-save-cfg') {
    saveCfg({ api: $('cfg-api').value.trim(), pubkey: $('cfg-pubkey').value.trim() });
    $('cfg-status').textContent = '已保存 ' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
    pingStatus();
  }

  if (t.id === 'btn-clear-local') {
    if (confirm('确定清空本机领取记录？（不影响服务端）')) {
      localStorage.removeItem(LS.records);
      renderRecords();
    }
  }
});

// 输入框回车触发领取；自动补 AH- 前缀
$('invite-input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') doClaim($('invite-input').value.trim().toUpperCase());
});
$('invite-input').addEventListener('input', (e) => {
  let v = e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (v.length > 0 && !v.startsWith('AH')) v = 'AH' + v.replace(/^A?H?/, '');
  e.target.value = v;
});

/* ---------------- 启动 ---------------- */
async function loadBundledConfig() {
  if (loadCfg().api) return;
  try {
    const r = await fetch('config.json', { cache: 'no-store' });
    if (!r.ok) return;
    const j = await r.json();
    const api = String(j.api_base || j.api || '').trim();
    const pubkey = String(j.public_key_hex || j.pubkey || '').trim();
    if (!api && !pubkey) return;
    saveCfg({ api, pubkey });
  } catch { /* 无预置配置就留空，用户在设置里手填 */ }
}

(async function init() {
  await loadBundledConfig();
  const c = loadCfg();
  $('cfg-api').value = c.api || '';
  $('cfg-pubkey').value = c.pubkey || '';
  renderRecords();
  pingStatus();
})();
