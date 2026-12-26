#!/usr/bin/env node
// ============================================================
// Account Hub 密钥生成器
//   node tools/gen-keys.mjs
// 生成:
//   MASTER_KEY / BACKUP_KEY  : 32 字节随机 hex（AES-256-GCM 密钥）
//   SIGN_PRIVATE_KEY         : Ed25519 pkcs8 hex（Worker 签名用）
//   PUBLIC_KEY_HEX           : Ed25519 raw 32B hex（WebUI 验签用）
//   ADMIN_TOKEN              : 管理接口令牌
// 输出:
//   server/.dev.vars         （本地 wrangler dev 用，已在 .gitignore）
//   并打印 npx wrangler secret put 命令清单（线上部署用）
// ============================================================
import { webcrypto as wc } from 'node:crypto';
import { writeFileSync, existsSync, renameSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const hex = (buf) => Buffer.from(buf).toString('hex');
const randomKey = () => hex(wc.getRandomValues(new Uint8Array(32)));

const kp = await wc.subtle.generateKey('ed25519', true, ['sign', 'verify']);
const pkcs8 = hex(await wc.subtle.exportKey('pkcs8', kp.privateKey));
const spki = new Uint8Array(await wc.subtle.exportKey('spki', kp.publicKey));
const pubRaw = hex(spki.slice(-32)); // SPKI 固定 12 字节头 + 32 字节 raw
const adminToken = randomKey();

const secrets = {
  MASTER_KEY: randomKey(),
  BACKUP_KEY: randomKey(),
  SIGN_PRIVATE_KEY: pkcs8,
  ADMIN_TOKEN: adminToken,
  // GITHUB_TOKEN: ghp_xxx  ← 备份仓库 PAT（repo 权限），自己填
};

const here = dirname(fileURLToPath(import.meta.url));
const devVarsPath = join(here, '..', 'server', '.dev.vars');

if (existsSync(devVarsPath)) {
  renameSync(devVarsPath, devVarsPath + '.' + Date.now() + '.bak');
  console.log('! 已存在 .dev.vars，备份为 .dev.vars.*.bak（旧密钥加密的数据需旧密钥解密）');
}
writeFileSync(
  devVarsPath,
  Object.entries(secrets).map(([k, v]) => `${k}='${v}'`).join('\n')
    + "\n# GITHUB_TOKEN='ghp_你的备份仓库PAT'\n",
  { mode: 0o600 }
);

console.log('='.repeat(62));
console.log('已生成 server/.dev.vars（本地 dev 直接可用）');
console.log('='.repeat(62));
console.log('\n线上部署：先创建 Worker，再逐条执行（每条会提示粘贴值）:\n');
for (const [k, v] of Object.entries(secrets)) {
  console.log(`  npx wrangler secret put ${k}`);
  console.log(`    值: ${v}\n`);
}
console.log('  npx wrangler secret put GITHUB_TOKEN');
console.log('    值: 你的 GitHub PAT（对 AccountHub-Storage 有 Contents 读写权限）\n');
console.log('-'.repeat(62));
console.log(`WebUI 公钥（填进手机 WebUI「设置→服务端公钥」）:\n  PUBLIC_KEY_HEX = ${pubRaw}`);
console.log(`管理令牌（admin.html 登录用，自己保存）:\n  ADMIN_TOKEN = ${adminToken}`);
