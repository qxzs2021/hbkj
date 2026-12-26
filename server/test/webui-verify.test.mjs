// 模拟浏览器端 verifyResponse（module/webroot/app.js 里的实现），
// 用服务端 local-test 同款 DO 产出的响应验证 SPKI 包装路径正确。
import { AccountHubDO } from '../src/do.js';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

class NodeSqlAdapter {
  constructor(db) { this.db = db; }
  exec(sql, ...params) {
    const isQuery = sql.trim().slice(0, 6).toLowerCase() === 'select';
    const stmt = this.db.prepare(sql);
    if (isQuery) return { toArray: () => stmt.all(...params) };
    stmt.run(...params);
    return { toArray: () => [] };
  }
}

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const env = {
  VERSION: '0.2',
  MASTER_KEY: crypto.randomBytes(32).toString('hex'),
  BACKUP_KEY: crypto.randomBytes(32).toString('hex'),
  SIGN_PRIVATE_KEY: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex'),
  PUBLIC_KEY_HEX: publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex'),
};
const db = new DatabaseSync(':memory:');
const d = new AccountHubDO({ storage: { sql: new NodeSqlAdapter(db) } }, env);
const call = (p, b) => d.fetch(new Request('https://do.internal' + p, {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b),
})).then((r) => r.json());

const dev = (() => {
  const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
})();
await call('/admin/import', { accounts: [{ username: 'webui-test-1', password: 'pass-xyz' }] });
const inv = await call('/admin/invites', { count: 1, ttl_hours: 1 });
const resp = await call('/claim', { invite_code: inv.codes[0], request_id: 'webui-test-0001', device_pub: dev });
if (!resp.success) { console.log('FAIL 领取失败', resp); process.exit(1); }

// ---- 下面逐行复制自 module/webroot/app.js 的 verifyResponse ----
async function verifyResponse(resp, pubkeyHex) {
  if (!pubkeyHex || pubkeyHex.length !== 64) return null;
  const canonical = ['v2', resp.claim_id, resp.request_id, resp.invite_hash,
    resp.cred_blob, resp.eph_pub, String(resp.issued_at)].join('|');
  const keyBytes = (() => { const h = pubkeyHex; const a = new Uint8Array(h.length / 2);
    for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16); return a; })();
  const spki = new Uint8Array(44);
  spki.set(new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]), 0);
  spki.set(keyBytes, 12);
  const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  const sigBin = atobShim(resp.signature);
  const sig = new Uint8Array(sigBin.length);
  for (let i = 0; i < sigBin.length; i++) sig[i] = sigBin.charCodeAt(i);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, sig, new TextEncoder().encode(canonical));
}
function atobShim(b) { return Buffer.from(b, 'base64').toString('binary'); }
// ---- 复制结束 ----

const okTrue = await verifyResponse(resp, env.PUBLIC_KEY_HEX);
const okFalse = await verifyResponse({ ...resp, cred_blob: resp.cred_blob.slice(0, -2) + 'AA' }, env.PUBLIC_KEY_HEX);
console.log(okTrue === true ? 'PASS 浏览器路径验签通过' : 'FAIL 浏览器路径验签失败: ' + okTrue);
console.log(okFalse === false ? 'PASS 篡改密文后验签拒绝' : 'FAIL 篡改后仍通过: ' + okFalse);
process.exit(okTrue === true && okFalse === false ? 0 : 1);
