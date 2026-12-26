// 对真实 HTTP 端点（本地 wrangler dev）跑邀请码登录全链路
// 用法：node test/http-auth-drill.mjs [http://127.0.0.1:8787]
import fs from 'node:fs';
import path from 'node:path';

const BASE = (process.argv[2] || 'http://127.0.0.1:8787').replace(/\/+$/, '');
const devVars = fs.readFileSync(path.join(process.env.LOCALAPPDATA || process.env.HOME, 'Temp/ah-dev/.dev.vars'), 'utf8');
const token = (devVars.match(/^ADMIN_TOKEN=(.*)$/m) || [])[1].trim().replace(/^['"]|['"]$/g, '');

async function api(method, p, body, withAdmin) {
  const headers = { 'content-type': 'application/json' };
  if (withAdmin) headers['x-admin-token'] = token;
  const r = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  try { return { status: r.status, ...JSON.parse(text) }; } catch { return { status: r.status, raw: text }; }
}

let pass = 0, fail = 0;
const ok = (c, n, x) => { if (c) { pass++; console.log('  PASS  ' + n); } else { fail++; console.log('  FAIL  ' + n + ' -> ' + JSON.stringify(x).slice(0, 260)); } };

const inv = await api('POST', '/api/admin/invites', { count: 1, ttl_hours: 24 }, true);
const code = inv.codes && inv.codes[0];
ok(!!code, '发一个测试邀请码', inv);

const st0 = await api('GET', '/api/status');
const a = await api('POST', '/api/auth', { invite_code: code, device_id: 'drill-device-A' });
ok(a.success === true, '设备A 用邀请码登录成功', a);
ok(a.account && /^\d+$/.test(a.account.username), '下发账号为数字学号', a.account);
ok(typeof a.token === 'string' && a.token.length > 40, '返回授权令牌');
ok(typeof a.signature === 'string' && a.signature.length > 20, '返回 Ed25519 签名');
console.log('      下发账号:', a.account && a.account.username, '| claim:', a.claim_id);

const st1 = await api('GET', '/api/status');
ok(st1.inventory.available === st0.inventory.available - 1, '首次登录绑定并扣 1 个库存', { before: st0.inventory, after: st1.inventory });

const b = await api('POST', '/api/auth', { invite_code: code, device_id: 'drill-device-B' });
ok(b.success === true && b.account.username === a.account.username, '同码第二台设备拿到同一账号', b);
ok(b.token !== a.token, '两台设备令牌不同');
const st2 = await api('GET', '/api/status');
ok(st2.inventory.available === st1.inventory.available, '第二台设备不再扣库存', st2.inventory);

const ref = await api('POST', '/api/auth/refresh', { token: a.token, device_id: 'drill-device-A' });
ok(ref.success === true && ref.token !== a.token && ref.account.username === a.account.username, '令牌续签成功', ref);
const refOld = await api('POST', '/api/auth/refresh', { token: a.token, device_id: 'drill-device-A' });
ok(refOld.success === false, '旧令牌已吊销', refOld);

const lo = await api('POST', '/api/logout', { token: ref.token });
ok(lo.success === true, 'logout 成功', lo);
const refRevoked = await api('POST', '/api/auth/refresh', { token: ref.token, device_id: 'drill-device-A' });
ok(refRevoked.success === false, '吊销后刷新被拒', refRevoked);

const badCode = await api('POST', '/api/auth', { invite_code: 'AH-0000-0000', device_id: 'x' });
ok(badCode.success === false && badCode.error === 'invalid_code', '错误邀请码被拒', badCode);
const noDevice = await api('POST', '/api/auth', { invite_code: code });
ok(noDevice.status === 400 && noDevice.error === 'invalid_request', '缺 device_id 返回 400', noDevice);

fs.writeFileSync(path.join(process.env.TEMP || '/tmp', 'auth-drill.json'), JSON.stringify({ code, account: a.account, token: b.token }));
console.log(`\n===== 结果: ${pass} 通过, ${fail} 失败 =====`);
process.exit(fail ? 1 : 0);
