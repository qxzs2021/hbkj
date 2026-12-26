// ============================================================
// Account Hub - 核心业务 Durable Object（SQLite 存储）
//
// 为什么用 DO 而不是 D1：DO 是单实例串行处理（输入门 + 同步 SQL），
// 「一次性邀请码 + 一对一账号分配」在它里面天然不会超发。
// D1 留给后期统计分析，本版本不依赖 D1。
//
// 并发正确性关键：claim() 的「查-改-写」段落里没有任何 await，
// DO 输入门保证同一时刻只有一个请求在跑，这段代码就是原子的。
// ============================================================

import { aesEncrypt, aesDecrypt, sha256Hex, signPayload, canonicalClaimString } from './crypto-util.js';
import { backupToGithub } from './github-backup.js';

const INVITE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ'; // 去掉易混淆的 0/1/I/L/O

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    encrypted_data TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'available',
    claimed_at INTEGER
  )`,
  `CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'unused',
    expires_at INTEGER,
    used_at INTEGER
  )`,
  `CREATE TABLE IF NOT EXISTS claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL UNIQUE,
    invite_id INTEGER NOT NULL,
    account_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
];

function err(error, message, httpStatus) {
  return { success: false, error, message, ...(httpStatus ? { httpStatus } : {}) };
}

/** 密码学安全随机邀请码 AH-XXXX-XXXX（无 0/1/I/L/O） */
function genInviteCode() {
  const pick4 = () => {
    let s = '';
    while (s.length < 4) {
      const a = crypto.getRandomValues(new Uint32Array(1))[0];
      const limit = Math.floor(0x100000000 / INVITE_ALPHABET.length) * INVITE_ALPHABET.length;
      if (a >= limit) continue; // 拒绝采样，消除取模偏差
      s += INVITE_ALPHABET[a % INVITE_ALPHABET.length];
    }
    return s;
  };
  return `AH-${pick4()}-${pick4()}`;
}

export class AccountHubDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env || {};
    this.sql = ctx.storage.sql;
    this.ready = false;
  }

  q(sql, ...params) {
    const cur = this.sql.exec(sql, ...params);
    return cur.toArray ? cur.toArray() : Array.from(cur);
  }

  ensureSchema() {
    if (this.ready) return;
    for (const s of SCHEMA) this.q(s);
    this.ready = true;
  }

  async fetch(req) {
    this.ensureSchema();
    const url = new URL(req.url);
    let body = {};
    if (req.method === 'POST') {
      try { body = await req.json(); } catch (e) { body = {}; }
    }
    try {
      const data = await this.route(url, req.method, body);
      return new Response(JSON.stringify(data), {
        status: (data && data.httpStatus) || 200,
        headers: { 'content-type': 'application/json; charset=utf-8' },
      });
    } catch (e) {
      return new Response(JSON.stringify({ success: false, error: 'internal', message: String((e && e.message) || e) }), {
        status: 500,
        headers: { 'content-type': 'application/json; charset=utf-8' },
      });
    }
  }

  route(url, method, body) {
    const path = url.pathname;
    if (method === 'GET' && path === '/status') return this.statusInfo();
    if (method === 'POST' && path === '/claim') return this.claim(body);
    if (method === 'GET' && path.startsWith('/claim/')) return this.restore(decodeURIComponent(path.slice('/claim/'.length)));
    if (path.startsWith('/admin/')) {
      const sub = path.slice('/admin'.length);
      if (method === 'POST' && sub === '/import') return this.importAccounts(body);
      if (method === 'POST' && sub === '/invites') return this.genInvites(body);
      if (method === 'POST' && sub === '/disable-invite') return this.disableInvite(body);
      if (method === 'GET' && sub === '/inventory') return this.inventory();
      if (method === 'GET' && sub === '/records') return this.records(url.searchParams);
      if (method === 'POST' && sub === '/backup') return this.backup();
    }
    return err('not_found', '未知路径', 404);
  }

  // ---------- 公开接口 ----------

  statusInfo() {
    const inv = this.invCounts();
    return {
      success: true,
      service: 'Account Hub',
      version: this.env.VERSION || '0.2',
      time: Date.now(),
      inventory: { available: inv.accAvailable, claimed: inv.accClaimed, invites_unused: inv.invUnused },
      public_key: this.env.PUBLIC_KEY_HEX || null,
    };
  }

  /** 领取：幂等（request_id 复用返回原结果）、事务分配（账号绝不超发） */
  async claim(body) {
    const code = String(body.invite_code || '').trim().toUpperCase().replace(/\s+/g, '');
    const request_id = String(body.request_id || '').trim();
    if (!code) return err('invalid_request', '邀请码不能为空');
    if (!/^[A-Za-z0-9-]{8,64}$/.test(request_id)) return err('invalid_request', 'request_id 不合法');

    const invite_hash = await sha256Hex(code);
    const now = Date.now();

    // ===== 同步事务段（无 await，DO 输入门下原子执行）=====
    let row = this.q(
      `SELECT c.claim_id, c.request_id, c.created_at, a.encrypted_data, i.code_hash AS invite_hash
       FROM claims c
       JOIN accounts a ON a.id = c.account_id
       JOIN invites  i ON i.id = c.invite_id
       WHERE c.request_id = ?`,
      request_id
    );
    if (row.length) {
      row = { ...row[0], replay: true };
    } else {
      const inv = this.q(`SELECT * FROM invites WHERE code_hash = ?`, invite_hash);
      if (!inv.length) return err('invalid_code', '邀请码无效');
      const it = inv[0];
      if (it.status === 'disabled') return err('code_disabled', '邀请码已被禁用');
      if (it.status === 'used') return err('code_used', '该邀请码已被使用');
      if (it.status === 'expired' || (it.expires_at && it.expires_at < now)) return err('code_expired', '邀请码已过期');

      const acc = this.q(`SELECT id, encrypted_data FROM accounts WHERE status = 'available' ORDER BY id LIMIT 1`);
      if (!acc.length) return err('no_inventory', '暂无可用库存，请稍后再来');

      const nextId = this.q(`SELECT COALESCE(MAX(id), 0) + 1 AS n FROM claims`)[0].n;
      const claim_id = 'CLM' + String(nextId).padStart(6, '0');

      this.q(`UPDATE accounts SET status = 'claimed', claimed_at = ? WHERE id = ?`, now, acc[0].id);
      this.q(`UPDATE invites SET status = 'used', used_at = ? WHERE id = ?`, now, it.id);
      this.q(
        `INSERT INTO claims (id, claim_id, request_id, invite_id, account_id, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
        nextId, claim_id, request_id, it.id, acc[0].id, now
      );
      row = { claim_id, request_id, created_at: now, encrypted_data: acc[0].encrypted_data, invite_hash, replay: false };
    }
    // ===== 事务段结束（数据已落库；以下只是读内存 + 异步加解密签名）=====

    return this.buildClaimResponse(row);
  }

  /** 网络中断恢复：按 request_id 查询已有领取结果 */
  async restore(request_id) {
    if (!/^[A-Za-z0-9-]{8,64}$/.test(request_id)) return err('invalid_request', 'request_id 不合法');
    const row = this.q(
      `SELECT c.claim_id, c.request_id, c.created_at, a.encrypted_data, i.code_hash AS invite_hash
       FROM claims c
       JOIN accounts a ON a.id = c.account_id
       JOIN invites  i ON i.id = c.invite_id
       WHERE c.request_id = ?`,
      request_id
    );
    if (!row.length) return err('not_found', '没有找到领取记录', 404);
    return this.buildClaimResponse({ ...row[0], replay: true });
  }

  async buildClaimResponse(row) {
    const cred = JSON.parse(await aesDecrypt(this.env.MASTER_KEY, row.encrypted_data));
    const payload = {
      claim_id: row.claim_id,
      request_id: row.request_id,
      invite_hash: row.invite_hash,
      username: cred.username,
      password: cred.password,
      issued_at: row.created_at,
    };
    const signature = await signPayload(this.env.SIGN_PRIVATE_KEY, canonicalClaimString(payload));
    return {
      success: true,
      replay: !!row.replay,
      claim_id: payload.claim_id,
      request_id: payload.request_id,
      invite_hash: payload.invite_hash,
      issued_at: payload.issued_at,
      account: { username: payload.username, password: payload.password },
      signature,
    };
  }

  // ---------- 管理接口（边缘 Worker 已先做 x-admin-token 鉴权）----------

  async importAccounts(body) {
    const list = Array.isArray(body.accounts) ? body.accounts : [];
    if (!list.length) return err('invalid_request', 'accounts 不能为空');
    if (list.length > 1000) return err('invalid_request', '单次最多导入 1000 条');
    let imported = 0;
    const skipped = [];
    for (const it of list) {
      const username = String((it && it.username) || '').trim();
      const password = String((it && it.password) ?? '');
      if (!username) { skipped.push({ username, reason: 'empty' }); continue; }
      if (this.q(`SELECT id FROM accounts WHERE username = ?`, username).length) {
        skipped.push({ username, reason: 'duplicate' });
        continue;
      }
      const encData = await aesEncrypt(this.env.MASTER_KEY, JSON.stringify({ username, password }));
      this.q(`INSERT INTO accounts (username, encrypted_data, status) VALUES (?, ?, 'available')`, username, encData);
      imported++;
    }
    return { success: true, imported, skipped };
  }

  async genInvites(body) {
    const count = Math.max(1, Math.min(1000, parseInt(body.count, 10) || 1));
    const ttlHours = body.ttl_hours == null ? 72 : Math.max(0, parseInt(body.ttl_hours, 10) || 0);
    const expires_at = ttlHours > 0 ? Date.now() + ttlHours * 3600e3 : null;
    const codes = [];
    for (let i = 0; i < count; i++) {
      let code, hash;
      do {
        code = genInviteCode();
        hash = await sha256Hex(code);
      } while (this.q(`SELECT 1 AS x FROM invites WHERE code_hash = ?`, hash).length);
      this.q(`INSERT INTO invites (code_hash, status, expires_at) VALUES (?, 'unused', ?)`, hash, expires_at);
      codes.push(code);
    }
    return { success: true, count, expires_at, codes };
  }

  async disableInvite(body) {
    const code = String(body.invite_code || '').trim().toUpperCase().replace(/\s+/g, '');
    if (!code) return err('invalid_request', 'invite_code 不能为空');
    const hash = await sha256Hex(code);
    const r = this.q(`SELECT id, status FROM invites WHERE code_hash = ?`, hash);
    if (!r.length) return err('invalid_code', '邀请码不存在');
    if (r[0].status !== 'unused') return err('code_used', '仅未使用的邀请码可禁用');
    this.q(`UPDATE invites SET status = 'disabled' WHERE id = ?`, r[0].id);
    return { success: true, disabled: r[0].id };
  }

  invCounts() {
    const now = Date.now();
    const one = (tbl, where, ...p) => this.q(`SELECT COUNT(*) AS n FROM ${tbl} WHERE ${where}`, ...p)[0].n;
    return {
      accAvailable: one('accounts', `status = 'available'`),
      accClaimed: one('accounts', `status = 'claimed'`),
      accTotal: this.q(`SELECT COUNT(*) AS n FROM accounts`)[0].n,
      invUnused: one('invites', `status = 'unused' AND (expires_at IS NULL OR expires_at >= ?)`, now),
      invUsed: one('invites', `status = 'used'`),
      invDisabled: one('invites', `status = 'disabled'`),
      invExpired: one('invites', `status = 'unused' AND expires_at IS NOT NULL AND expires_at < ?`, now),
      invTotal: this.q(`SELECT COUNT(*) AS n FROM invites`)[0].n,
    };
  }

  inventory() {
    const c = this.invCounts();
    const todayStart = new Date(); todayStart.setHours(0, 0, 0, 0);
    const claimsTotal = this.q(`SELECT COUNT(*) AS n FROM claims`)[0].n;
    const claimsToday = this.q(`SELECT COUNT(*) AS n FROM claims WHERE created_at >= ?`, todayStart.getTime())[0].n;
    return {
      success: true,
      accounts: { available: c.accAvailable, claimed: c.accClaimed, total: c.accTotal },
      invites: { unused: c.invUnused, used: c.invUsed, disabled: c.invDisabled, expired: c.invExpired, total: c.invTotal },
      claims: { total: claimsTotal, today: claimsToday },
    };
  }

  records(searchParams) {
    const limit = Math.max(1, Math.min(200, parseInt((searchParams && searchParams.get('limit')) || '50', 10) || 50));
    const rows = this.q(
      `SELECT claim_id, request_id, account_id, invite_id, created_at FROM claims ORDER BY id DESC LIMIT ?`,
      limit
    );
    return { success: true, claims: rows };
  }

  /** 导出全库 → AES-256-GCM 加密 → 上传 GitHub 私有仓库 */
  async backup() {
    const dump = {
      generated_at: Date.now(),
      accounts: this.q(`SELECT id, username, encrypted_data, status, claimed_at FROM accounts`),
      invites: this.q(`SELECT id, code_hash, status, expires_at, used_at FROM invites`),
      claims: this.q(`SELECT id, claim_id, request_id, invite_id, account_id, created_at FROM claims`),
    };
    const files = await backupToGithub(this.env, dump);
    return { success: true, files };
  }
}
