// ============================================================
// Account Hub - 本地全场景测试（无需 wrangler / 网络 / Cloudflare 账号）
//
// 用 node:sqlite 适配 DO 的 storage.sql 接口，直接实例化 AccountHubDO，
// 加解密与签名走真实 WebCrypto（node 18+ 内置），覆盖：
//   导入账号 / 生成邀请码 / 正常领取 / 重复领取 / 幂等重放 /
//   断网恢复 / 库存耗尽 / 过期 / 禁用 / 并发领取不超发 / 签名验证
// 运行：node server/test/local-test.mjs
// ============================================================

import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import { AccountHubDO } from '../src/do.js';
import { canonicalClaimString, verifySignature } from '../src/crypto-util.js';

// ---------- node:sqlite 适配 DO storage.sql ----------
class NodeSqlAdapter {
  constructor(db) { this.db = db; }
  exec(sql, ...params) {
    const head = sql.trim().slice(0, 6).toLowerCase();
    const isQuery = head === 'select' || head === 'pragma';
    const stmt = this.db.prepare(sql);
    if (isQuery) return { toArray: () => stmt.all(...params) };
    stmt.run(...params);
    return { toArray: () => [] };
  }
}

function makeEnv() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex');
  const pubRaw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  return {
    VERSION: '0.2',
    MASTER_KEY: crypto.randomBytes(32).toString('hex'),
    BACKUP_KEY: crypto.randomBytes(32).toString('hex'),
    SIGN_PRIVATE_KEY: pkcs8,
    PUBLIC_KEY_HEX: pubRaw,
  };
}

function makeDO(env) {
  const db = new DatabaseSync(':memory:');
  return new AccountHubDO({ storage: { sql: new NodeSqlAdapter(db) } }, env);
}

const call = (dobj, path, body) =>
  dobj
    .fetch(new Request('https://do.internal' + path, {
      method: body !== undefined ? 'POST' : 'GET',
      headers: { 'content-type': 'application/json' },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }))
    .then((r) => r.json());

// ---------- 断言 ----------
let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra) {
  if (cond) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; failures.push(name); console.log(`  FAIL  ${name}${extra !== undefined ? '  -> ' + JSON.stringify(extra) : ''}`); }
}

async function verifyServerSig(env, resp) {
  const canonical = canonicalClaimString({
    claim_id: resp.claim_id,
    request_id: resp.request_id,
    invite_hash: resp.invite_hash,
    cred_blob: resp.cred_blob,
    eph_pub: resp.eph_pub,
    issued_at: resp.issued_at,
  });
  return verifySignature(env.PUBLIC_KEY_HEX, canonical, resp.signature);
}

const device = (() => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), priv: privateKey };
})();

function openCred(resp) {
  const prefix = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
  const ephPub = crypto.createPublicKey({ key: Buffer.concat([prefix, Buffer.from(resp.eph_pub, 'base64')]), format: 'der', type: 'spki' });
  const shared = crypto.diffieHellman({ privateKey: device.priv, publicKey: ephPub });
  const key = crypto.createHash('sha256').update(shared).digest();
  const raw = Buffer.from(resp.cred_blob, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(raw.length - 16));
  return JSON.parse(Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]).toString('utf8'));
}

// ---------- 用例 ----------
const env = makeEnv();
const d = makeDO(env);

console.log('== 1. 管理员导入账号 ==');
{
  const r = await call(d, '/admin/import', { accounts: [
    { username: 'account001', password: 'pw-001' },
    { username: 'account002', password: 'pw-002' },
    { username: 'account003', password: 'pw-003' },
    { username: 'account004', password: 'pw-004' },
    { username: 'account005', password: 'pw-005' },
  ]});
  check('导入 5 个账号成功', r.success === true && r.imported === 5, r);
  const r2 = await call(d, '/admin/import', { accounts: [
    { username: 'account001', password: 'dup' },
    { username: 'account006', password: 'pw-006' },
  ]});
  check('重复用户名被跳过', r2.imported === 1 && r2.skipped.length === 1 && r2.skipped[0].reason === 'duplicate', r2);
  check('数据库中是密文（encrypted_data 不含明文密码）', !d.q(`SELECT encrypted_data FROM accounts WHERE username='account001'`)[0].encrypted_data.includes('pw-001'));
}

console.log('== 2. 生成邀请码 ==');
{
  const r = await call(d, '/admin/invites', { count: 3, ttl_hours: 72 });
  check('生成 3 个邀请码', r.success === true && r.codes.length === 3, r);
  check('邀请码格式 AH-XXXX-XXXX（无 0/1/I/L/O）', r.codes.every((c) => /^AH-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$/.test(c)), r.codes);
  check('库里只存哈希不存原文', !JSON.stringify(d.q(`SELECT code_hash FROM invites`)).includes(r.codes[0]));
  global.invites = r.codes;
}

console.log('== 3. 状态与库存 ==');
{
  const r = await call(d, '/status');
  check('status 可用库存 = 6', r.success && r.inventory.available === 6, r);
  check('status 未用邀请码 = 3', r.inventory.invites_unused === 3, r);
}

console.log('== 4. 领取主流程 ==');
{
  const bad = await call(d, '/claim', { invite_code: 'AH-0000-0000', request_id: 'req-bad-0001' });
  check('错误邀请码 -> invalid_code', bad.success === false && bad.error === 'invalid_code', bad);

  const c1 = await call(d, '/claim', { invite_code: global.invites[0], request_id: 'req-100000001', device_pub: device.pub });
  check('领取成功 + 返回 claim_id', c1.success === true && /^CLM\d{6}$/.test(c1.claim_id), c1);
  check('响应中不含明文账号密码', !JSON.stringify(c1).includes('account001') && !JSON.stringify(c1).includes('pw-001'), Object.keys(c1));
  check('设备私钥解出的账号在库存里', ['account001','account002','account003','account004','account005','account006'].includes(openCred(c1).u), c1);
  check('服务端 Ed25519 签名可验证', (await verifyServerSig(env, c1)) === true);

  const again = await call(d, '/claim', { invite_code: global.invites[0], request_id: 'req-100000002', device_pub: device.pub });
  check('同一邀请码再次领取 -> code_used', again.success === false && again.error === 'code_used', again);

  const replay = await call(d, '/claim', { invite_code: global.invites[0], request_id: 'req-100000001', device_pub: device.pub });
  check('相同 request_id 幂等重放（同一 claim_id、同一密文）', replay.success === true && replay.claim_id === c1.claim_id && openCred(replay).u === openCred(c1).u && replay.replay === true, replay);

  const restored = await call(d, '/claim/req-100000001', { device_pub: device.pub });
  check('断网恢复 GET /claim/{request_id}', restored.success === true && restored.claim_id === c1.claim_id && openCred(restored).u === openCred(c1).u, restored);

  const nf = await call(d, '/claim/req-unknown-x', { device_pub: device.pub });
  check('未知 request_id -> not_found(404)', nf.success === false && nf.error === 'not_found' && nf.httpStatus === 404, nf);
}

console.log('== 5. 并发领取不超发 ==');
{
  const r10 = await call(d, '/admin/import', { accounts: Array.from({ length: 10 }, (_, i) => ({ username: `bulk-${String(i).padStart(3, '0')}`, password: `bp-${i}` })) });
  const i10 = await call(d, '/admin/invites', { count: 10, ttl_hours: 1 });
  check('再导入 10 账号 + 10 邀请码', r10.imported === 10 && i10.codes.length === 10);
  const rs = await Promise.all(i10.codes.map((code, i) => call(d, '/claim', { invite_code: code, request_id: `race-2026-${String(i).padStart(3, '0')}`, device_pub: device.pub })));
  const ok = rs.filter((x) => x.success);
  check('10 并发全部成功', ok.length === 10, rs.map((x) => x.error || 'ok'));
  const names = new Set(ok.map((x) => openCred(x).u));
  check('分配到的账号互不重复（不超发）', names.size === 10, [...names]);
  check('每个响应签名都有效', (await Promise.all(ok.map((x) => verifyServerSig(env, x)))).every((v) => v === true));
}

console.log('== 6. 清空库存 / 耗尽 / 过期 / 禁用 ==');
{
  // 把剩余可用账号全部领走
  let avail = (await call(d, '/status')).inventory.available;
  let drained = 0;
  for (let i = 0; i < avail; i++) {
    const inv = await call(d, '/admin/invites', { count: 1, ttl_hours: 72 });
    const r = await call(d, '/claim', { invite_code: inv.codes[0], request_id: `drain-2026-${String(i).padStart(3, '0')}`, device_pub: device.pub });
    if (!r.success) break;
    drained++;
  }
  check(`清空库存（额外领取 ${drained} 个）`, drained === avail, { avail, drained });
  check('清空后 available = 0', (await call(d, '/status')).inventory.available === 0);

  const dry = await call(d, '/admin/invites', { count: 1, ttl_hours: 72 });
  const dryRes = await call(d, '/claim', { invite_code: dry.codes[0], request_id: 'req-dry-000001', device_pub: device.pub });
  check('库存为空 -> no_inventory', dryRes.success === false && dryRes.error === 'no_inventory', dryRes);

  const exp = await call(d, '/admin/invites', { count: 1, ttl_hours: 72 });
  d.q(`UPDATE invites SET expires_at = ? WHERE id = (SELECT MAX(id) FROM invites WHERE status = 'unused')`, Date.now() - 1000);
  const expRes = await call(d, '/claim', { invite_code: exp.codes[0], request_id: 'req-exp-000001', device_pub: device.pub });
  check('过期邀请码 -> code_expired', expRes.success === false && expRes.error === 'code_expired', expRes);

  const dis = await call(d, '/admin/invites', { count: 1, ttl_hours: 72 });
  await call(d, '/admin/disable-invite', { invite_code: dis.codes[0] });
  const disRes = await call(d, '/claim', { invite_code: dis.codes[0], request_id: 'req-dis-000001', device_pub: device.pub });
  check('禁用邀请码 -> code_disabled', disRes.success === false && disRes.error === 'code_disabled', disRes);
}

console.log('== 7. 管理查询 ==');
{
  const inv = await call(d, '/admin/inventory');
  check('inventory 统计齐全', inv.success && inv.accounts.total === 16 && inv.claims.total === 16, inv);
  const rec = await call(d, '/admin/records?limit=5');
  check('records 返回最近领取（不含明文密码）', rec.success && rec.claims.length === 5 && !JSON.stringify(rec).includes('pw-'), rec);
}

console.log(`\n===== 结果: ${passed} 通过, ${failed} 失败 =====`);
if (failed) { failures.forEach((f) => console.log('  失败项: ' + f)); process.exit(1); }
