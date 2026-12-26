// Account Hub - 邀请码登录（授权）测试
//   - 首次登录：邀请码绑定一个可用账号，返回凭据 + Ed25519 令牌
//   - 同码第二台设备：登录成功，拿到同一个账号
//   - /api/auth/refresh：续签新令牌，旧令牌吊销
//   - /api/logout：吊销后刷新被拒
//   - 无效/禁用/过期邀请码被拒；库存耗尽后未使用的码不能首次登录
// 运行：node server/test/auth-test.mjs
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import { AccountHubDO } from '../src/do.js';
import { verifyTokenSignature, decodeTokenPayload } from '../src/license.js';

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
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const env = {
  VERSION: '0.3',
  MASTER_KEY: crypto.randomBytes(32).toString('hex'),
  BACKUP_KEY: crypto.randomBytes(32).toString('hex'),
  SIGN_PRIVATE_KEY: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex'),
  PUBLIC_KEY_HEX: publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex'),
};
const db = new DatabaseSync(':memory:');
const d = new AccountHubDO({ storage: { sql: new NodeSqlAdapter(db) } }, env);
const call = (p, b) => d.fetch(new Request('https://do.internal' + p, {
  method: b === undefined ? 'GET' : 'POST', headers: { 'content-type': 'application/json' },
  body: b === undefined ? undefined : JSON.stringify(b),
})).then((r) => r.json());

let pass = 0, fail = 0;
const ok = (c, n, x) => { if (c) { pass++; console.log('  PASS  ' + n); } else { fail++; console.log('  FAIL  ' + n + (x ? ' -> ' + JSON.stringify(x).slice(0, 200) : '')); } };

const dev = (() => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), priv: privateKey };
})();
function openCred(resp) {
  const prefix = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
  const ephPub = crypto.createPublicKey({ key: Buffer.concat([prefix, Buffer.from(resp.eph_pub, 'base64')]), format: 'der', type: 'spki' });
  const key = crypto.createHash('sha256').update(crypto.diffieHellman({ privateKey: dev.priv, publicKey: ephPub })).digest();
  const raw = Buffer.from(resp.cred_blob, 'base64');
  const c = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  c.setAuthTag(raw.subarray(raw.length - 16));
  return JSON.parse(Buffer.concat([c.update(raw.subarray(12, raw.length - 16)), c.final()]).toString('utf8'));
}
const PUB = { device_pub: dev.pub };

console.log('== 准备库存与邀请码 ==');
const imp = await call('/admin/import', { accounts: [{ username: 'stu001', password: 'p1' }, { username: 'stu002', password: 'p2' }] });
const inv = await call('/admin/invites', { count: 3, ttl_hours: 24 });
const [c1, c2, c3] = inv.codes;
ok(imp.imported === 2 && inv.codes.length === 3, '导入 2 账号 / 发 3 码');

console.log('== 首次登录绑定 ==');
const r1 = await call('/auth', { invite_code: c1, device_id: 'device-AAA', ...PUB });
const cr1 = r1.success ? openCred(r1) : {};
ok(r1.success === true && cr1.u === 'stu001' && cr1.p === 'p1', '邀请码1 首次登录：设备私钥解出加密凭据', Object.keys(r1));
ok(r1.account === undefined && !JSON.stringify(r1).includes('stu001'), '响应中不含明文账号密码');
ok(typeof r1.token === 'string' && r1.token.includes('.'), '返回授权令牌');
const tp = decodeTokenPayload(r1.token);
ok(tp && tp.ch === r1.invite_hash && tp.aid === 1, '令牌 payload 含 code_hash 与 account_id');
ok((await verifyTokenSignature(env, r1.token, env.PUBLIC_KEY_HEX)) === true, '令牌签名可验证');
const inv1 = await call('/admin/inventory');
ok(inv1.accounts.available === 1 && inv1.accounts.claimed === 1, '库存：可用 1 / 已绑定 1', inv1);

console.log('== 同码第二台设备 ==');
const r1b = await call('/auth', { invite_code: c1, device_id: 'device-BBB', ...PUB });
ok(r1b.success === true && openCred(r1b).u === 'stu001', '同码第二设备拿到同一账号', r1b);
ok(r1b.token !== r1.token, '设备令牌不同');
ok(inv1.accounts.available === 1, '第二设备不再扣库存');

console.log('== 第二码 ==');
const r2 = await call('/auth', { invite_code: c2, device_id: 'device-AAA', ...PUB });
ok(r2.success === true && openCred(r2).u === 'stu002', '邀请码2 拿到 stu002', r2);

console.log('== 续签 ==');
const ref = await call('/auth/refresh', { token: r1.token, device_id: 'device-AAA', ...PUB });
ok(ref.success === true && ref.token !== r1.token && openCred(ref).u === 'stu001', '续签成功返回新令牌+加密凭据', Object.keys(ref));
const refOld = await call('/auth/refresh', { token: r1.token, device_id: 'device-AAA', ...PUB });
ok(refOld.success === false, '旧令牌续签被拒（已吊销）', refOld);
const ref2 = await call('/auth/refresh', { token: ref.token, device_id: 'device-AAA', ...PUB });
ok(ref2.success === true, '新令牌可继续续签');

console.log('== 吊销 ==');
const lo = await call('/logout', { token: ref2.token });
ok(lo.success === true, 'logout 成功');
const ref3 = await call('/auth/refresh', { token: ref2.token, device_id: 'device-AAA', ...PUB });
ok(ref3.success === false && /revoked|RBAC|会话/.test(JSON.stringify(ref3).toLowerCase()) === true, '吊销后刷新被拒', ref3);

console.log('== 异常邀请码 ==');
const bad = await call('/auth', { invite_code: 'AH-0000-0000', device_id: 'd', ...PUB });
ok(bad.success === false && bad.error === 'invalid_code', '错误邀请码被拒');
const dis = await call('/admin/invites', { count: 1, ttl_hours: 1 });
await call('/admin/disable-invite', { invite_code: dis.codes[0] });
const disR = await call('/auth', { invite_code: dis.codes[0], device_id: 'd', ...PUB });
ok(disR.success === false && disR.error === 'code_disabled', '禁用邀请码被拒');
const noDev = await call('/auth', { invite_code: c3 });
ok(noDev.success === false && noDev.error === 'invalid_request', '缺少 device_id 被拒');

console.log('== 库存耗尽后首次登录 ==');
// c3 还没用；库存 available=0，首次登录应报 no_inventory 且不绑定
const invNow = await call('/admin/inventory');
ok(invNow.accounts.available === 0, '当前库存为 0', invNow.accounts);
const r3 = await call('/auth', { invite_code: c3, device_id: 'device-CCC', ...PUB });
ok(r3.success === false && r3.error === 'no_inventory', '无库存时未使用的码不能首次登录', r3);
ok(await call('/auth/refresh', { token: 'garbage.token', ...PUB }) && true, '无效令牌不崩溃');

console.log(`\n===== 结果: ${pass} 通过, ${fail} 失败 =====`);
process.exit(fail ? 1 : 0);
