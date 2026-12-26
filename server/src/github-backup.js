// ============================================================
// Account Hub - GitHub 私有仓库加密备份
//   - 全库 dump 打包成一份 JSON，AES-256-GCM（BACKUP_KEY）加密
//   - GitHub Contents API 上传 backups/backup-<ts>.enc + manifests/latest.json
//   - 需要 Secret：GITHUB_TOKEN（对该仓库有 Contents 读写权限）
//   - 需要 Var：GITHUB_REPO（owner/repo）、GITHUB_BRANCH（默认 main）
// ============================================================

import { aesEncrypt, b64 } from './crypto-util.js';

async function putFile(env, path, contentB64, message) {
  const api = `https://api.github.com/repos/${env.GITHUB_REPO}/contents/${path}`;
  const headers = {
    'Authorization': `Bearer ${env.GITHUB_TOKEN}`,
    'Accept': 'application/vnd.github+json',
    'User-Agent': 'AccountHub-Worker',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
  };

  let sha;
  const g = await fetch(api, { headers });
  if (g.ok) sha = (await g.json()).sha;
  else if (g.status !== 404) throw new Error(`GitHub GET ${g.status}: ${await g.text()}`);

  const res = await fetch(api, {
    method: 'PUT',
    headers,
    body: JSON.stringify({ message, content: contentB64, sha, branch: env.GITHUB_BRANCH || 'main' }),
  });
  if (!res.ok) throw new Error(`GitHub PUT ${res.status}: ${await res.text()}`);
  return res.ok;
}

export async function backupToGithub(env, dump) {
  if (!env.GITHUB_TOKEN || !env.GITHUB_REPO) throw new Error('未配置 GITHUB_TOKEN / GITHUB_REPO，备份不可用');
  if (!env.BACKUP_KEY) throw new Error('未配置 BACKUP_KEY，备份不可用');

  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const path = `backups/backup-${ts}.enc`;

  const encText = await aesEncrypt(env.BACKUP_KEY, JSON.stringify(dump));
  await putFile(env, path, b64(new TextEncoder().encode(encText)), `AccountHub backup ${ts}`);

  const manifest = { latest: path, generated_at: dump.generated_at, size: encText.length, repo: env.GITHUB_REPO };
  await putFile(env, 'manifests/latest.json', b64(new TextEncoder().encode(JSON.stringify(manifest, null, 2))), `update manifest ${ts}`);

  return [
    { path, size: encText.length },
    { path: 'manifests/latest.json', size: JSON.stringify(manifest).length },
  ];
}
