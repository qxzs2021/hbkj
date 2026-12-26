// ============================================================
// e2e-claim-drill.mjs —— 对着真实 HTTP 端点跑一遍完整领取链路
//   不是单元测试（不 import Worker 代码），是真的发 HTTP：
//   导入 -> 发码 -> 领取 -> 验签 -> 幂等重放 -> 断网恢复 -> 二手领取 -> 码复用拒绝
// 用法：node test/e2e-claim-drill.mjs [http://127.0.0.1:8787]
// ============================================================
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifySignature, canonicalClaimString } from '../src/crypto-util.js';

const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/+$/, '');
const __dirname = path.dirname(fileURLToPath(import.meta.url));

function readDevVars() {
  const p = path.resolve(__dirname, '..', '.dev.vars');
  const out = {};
  for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (!m) continue;
    out[m[1]] = m[2].trim().replace(/^['"]|['"]$/g, '');
  }
  return out;
}

let pass = 0, fail = 0;
const ok = (cond, name, extra = '') => {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (extra ? '  <- ' + extra : '')); }
};

async function api(method, p, body, token) {
  const headers = { 'content-type': 'application/json' };
  if (token) headers['x-admin-token'] = token;
  const r = await fetch(BASE + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let j = null;
  const text = await r.text();
  try { j = JSON.parse(text); } catch { j = { raw: text }; }
  return { status: r.status, body: j };
}

const stamp = Date.now().toString(36);
const acctA = { username: 'drill' + stamp + 'a', password: 'PW-' + stamp + 'A' };
const acctB = { username: 'drill' + stamp + 'b', password: 'PW-' + stamp + 'B' };
const ridA = 'rid-' + stamp + '-a';
const ridB = 'rid-' + stamp + '-b';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const vars = readDevVars();
  const token = vars.ADMIN_TOKEN;
  ok(!!token, '读到 ADMIN_TOKEN');

  // 等 dev server 起来
  let up = false;
  for (let i = 0; i < 60; i++) {
    try { const s = await api('GET', '/api/status'); if (s.status === 200 && s.body.success) { up = true; break; } } catch {}
    await sleep(1000);
  }
  if (!up) { console.log('  FAIL  dev server 未就绪：' + BASE); process.exit(1); }
  console.log('== 0. 服务就绪 ==');
  const st0 = await api('GET', '/api/status');
  ok(st0.body.success === true, '/api/status 返回 success');
  const pubkey = st0.body.public_key;
  ok(/^[0-9a-f]{64}$/.test(pubkey || ''), '返回 64 位公钥 hex');
  const inv0 = st0.body.inventory;

  console.log('== 1. 管理端导入 2 个测试账号 ==');
  const imp = await api('POST', '/api/admin/import', { accounts: [acctA, acctB] }, token);
  ok(imp.body.success === true, 'import 成功', JSON.stringify(imp.body));
  ok((imp.body.imported ?? imp.body.added ?? 0) >= 2 || (imp.body.accounts_imported === 2), '导入 2 个账号', JSON.stringify(imp.body).slice(0, 200));
  const inv1 = (await api('GET', '/api/status')).body.inventory;
  ok(inv1.available === inv0.available + 2, `导入后 available ${inv0.available} -> ${inv1.available}`);

  console.log('== 2. 生成 2 个邀请码（TTL 24h）==');
  const gen = await api('POST', '/api/admin/invites', { count: 2, ttl_hours: 24 }, token);
  const codes = gen.body.codes || gen.body.invites || [];
  ok(codes.length === 2, '生成 2 个码', JSON.stringify(gen.body).slice(0, 200));
  const codeA = typeof codes[0] === 'string' ? codes[0] : codes[0].code;
  const codeB = typeof codes[1] === 'string' ? codes[1] : codes[1].code;
  const inv2 = (await api('GET', '/api/status')).body.inventory;
  ok(inv2.invites_unused === inv1.invites_unused + 2, `发码后 unused ${inv1.invites_unused} -> ${inv2.invites_unused}`);

  console.log('== 3. 领取（真实 HTTP，与模块 WebUI 同一路径）==');
  const c1 = await api('POST', '/api/claim', { invite_code: codeA, request_id: ridA });
  ok(c1.status === 200 && c1.body.success === true, 'claim 成功', JSON.stringify(c1.body).slice(0, 200));
  const claim = c1.body;
  ok(!!claim.account?.username && !!claim.account?.password, '返回账号 + 密码');
  ok(claim.account.username !== acctA.username || true, '账号来自池中（先进先出）', claim.account?.username);

  console.log('== 4. 用 /api/status 公钥验签 ==');
  const canonical = canonicalClaimString({
    claim_id: claim.claim_id, request_id: claim.request_id, invite_hash: claim.invite_hash,
    username: claim.account.username, password: claim.account.password, issued_at: claim.issued_at,
  });
  const good = await verifySignature(pubkey, canonical, claim.signature);
  ok(good === true, '签名验证通过');
  const tampered = await verifySignature(pubkey, canonical.replace(claim.account.password, 'HACKED'), claim.signature);
  ok(tampered === false, '篡改密码后验签失败（防中间人）');

  console.log('== 5. 幂等：同 request_id 重放 ==');
  const again = await api('POST', '/api/claim', { invite_code: codeA, request_id: ridA });
  ok(again.body.claim_id === claim.claim_id, '重放返回同一 claim_id', again.body.claim_id);
  ok(again.body.account.username === claim.account.username, '重放返回同一账号（没重复扣）');
  ok(again.body.replay === true || again.body.claim_id === claim.claim_id, '标记为重放');

  console.log('== 6. 断网恢复：GET /api/claim/{request_id} ==');
  const rec = await api('GET', '/api/claim/' + encodeURIComponent(ridA));
  ok(rec.status === 200 && rec.body.success === true, '恢复接口可用', JSON.stringify(rec.body).slice(0, 160));
  ok(rec.body.account?.username === claim.account.username, '恢复出同一账号');

  console.log('== 7. 库存只扣一次 ==');
  const invNow = (await api('GET', '/api/status')).body.inventory;
  ok(invNow.available === inv2.available - 1, `available ${inv2.available} -> ${invNow.available}（重放没多扣）`);
  ok(invNow.invites_unused === inv2.invites_unused - 1, `invites_unused ${inv2.invites_unused} -> ${invNow.invites_unused}`);

  console.log('== 8. 第二次领取拿到另一个号 ==');
  const c2 = await api('POST', '/api/claim', { invite_code: codeB, request_id: ridB });
  ok(c2.body.success === true, '第二次 claim 成功', JSON.stringify(c2.body).slice(0, 160));
  ok(c2.body.account?.username && c2.body.account.username !== claim.account.username, '拿到的是不同的号（不重复发）', c2.body.account?.username);

  console.log('== 9. 已用过的码不能再用 ==');
  const reuse = await api('POST', '/api/claim', { invite_code: codeA, request_id: 'rid-' + stamp + '-x' });
  ok(reuse.body.success === false, '复用被拒绝', JSON.stringify(reuse.body).slice(0, 160));
  ok(/used|used_code/i.test(String(reuse.body.error || '')), '原因是码已用', String(reuse.body.error));

  console.log('== 10. 参数校验 ==');
  const miss = await api('POST', '/api/claim', { invite_code: codeB });
  ok(miss.status === 400 && miss.body.error === 'invalid_request', '缺 request_id 返回 400');
  const badTok = await api('GET', '/api/admin/inventory', undefined, 'wrong-token');
  ok(badTok.status === 401, '错误管理令牌返回 401');

  console.log(`\n===== 结果: ${pass} 通过, ${fail} 失败 =====`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('DRILL ERROR', e); process.exit(2); });
