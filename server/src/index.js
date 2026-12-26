// ============================================================
// Account Hub - Cloudflare Worker 入口
//   /api/status              GET   公开：服务状态 + 库存 + 公钥
//   /api/claim               POST  公开：凭邀请码领取（幂等）
//   /api/claim/{request_id}  GET   公开：断网恢复查询
//   /api/admin/*             POST/GET  管理端：x-admin-token 鉴权
// 全部业务写入转发到单实例 Durable Object（串行，账号不超发）。
// ============================================================

import { AccountHubDO } from './do.js';
export { AccountHubDO };
import { validDevicePub } from './crypto-util.js';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Admin-Token',
  'Access-Control-Max-Age': '86400',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...CORS },
  });
}

const err = (error, message, status) => json({ success: false, error, message }, status);

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });

    const url = new URL(request.url);
    const p = url.pathname;
    if (!p.startsWith('/api/')) return err('not_found', '未知路径', 404);
    if (!env.POOL) return err('internal', 'POOL 绑定缺失，检查 wrangler.toml 的 durable_objects 配置', 500);

    const stub = env.POOL.idFromName('pool');
    const pool = env.POOL.get(stub);
    const fwd = (path, body) =>
      pool
        .fetch(
          new Request('https://do.internal' + path, {
            method: body !== undefined ? 'POST' : 'GET',
            headers: { 'content-type': 'application/json' },
            body: body !== undefined ? JSON.stringify(body) : undefined,
          })
        )
        .then((r) => r.json());

    try {
      if (p === '/api/status' && request.method === 'GET') return json(await fwd('/status'));

      if (p === '/api/claim' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        if (!body.invite_code || !body.request_id || !validDevicePub(body.device_pub)) {
          return err('invalid_request', '需要 invite_code、request_id 与有效的设备公钥 device_pub', 400);
        }
        if (String(body.invite_code).length > 32 || String(body.request_id).length > 64) {
          return err('invalid_request', '参数超长', 400);
        }
        return json(await fwd('/claim', body));
      }

      const m = p.match(/^\/api\/claim\/([A-Za-z0-9-]+)$/);
      if (m && request.method === 'GET') {
        const body = await request.json().catch(() => ({}));
        if (!validDevicePub(body.device_pub)) return err('invalid_request', '需要有效的设备公钥 device_pub', 400);
        return json(await fwd('/claim/' + encodeURIComponent(m[1]), { device_pub: body.device_pub }));
      }

      // ===== 邀请码登录（模块 WebUI 使用）=====
      if (p === '/api/auth' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        if (!body.invite_code || !body.device_id || !validDevicePub(body.device_pub)) {
          return err('invalid_request', '需要 invite_code、device_id 与有效的设备公钥 device_pub', 400);
        }
        if (String(body.invite_code).length > 32 || String(body.device_id).length > 128) return err('invalid_request', '参数超长', 400);
        return json(await fwd('/auth', body));
      }
      if (p === '/api/auth/refresh' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        if (!body.token || !validDevicePub(body.device_pub)) return err('invalid_request', '需要 token 与有效的设备公钥 device_pub', 400);
        return json(await fwd('/auth/refresh', body));
      }
      if (p === '/api/auth/silent' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        if (!body.invite_hash || !body.device_id || !validDevicePub(body.device_pub)) {
          return err('invalid_request', '需要 invite_hash、device_id 与有效的设备公钥 device_pub', 400);
        }
        return json(await fwd('/auth/silent', body));
      }
      if (p === '/api/logout' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        return json(await fwd('/logout', body));
      }

      if (p.startsWith('/api/admin/')) {
        const token = request.headers.get('x-admin-token') || '';
        if (!env.ADMIN_TOKEN || token !== env.ADMIN_TOKEN) return err('unauthorized', '管理员鉴权失败', 401);
        const sub = p.slice('/api/admin'.length);

        if (request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          return json(await fwd('/admin' + sub, body));
        }
        if (request.method === 'GET') {
          return json(await fwd('/admin' + sub + url.search));
        }
        return err('invalid_request', '管理接口只支持 GET/POST', 405);
      }

      return err('not_found', '未知路径', 404);
    } catch (e) {
      return err('internal', String((e && e.message) || e), 500);
    }
  },
};
