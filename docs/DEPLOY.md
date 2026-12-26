# Account Hub 部署与使用

## 架构一览

```
┌─ 安卓（KernelSU/Magisk 模块 WebUI）─┐        ┌─ Cloudflare Workers + Durable Object ─┐      ┌─ GitHub 私有仓库 ─┐
│  输入邀请码 → POST /api/claim       │ ─────▶ │  分配账号（SQLite 事务，绝不超发）      │ ───▶ │  backups/*.enc     │
│  验证 Ed25519 签名 → 展示账号       │ ◀───── │  AES-256-GCM 加密存储 + 响应签名        │      │  manifests/latest  │
└────────────────────────────────────┘        └───────────────────────────────────────┘      └───────────────────┘
```

- **账号静态存储**：AES-256-GCM（MASTER_KEY），库里永远没有明文密码。
- **邀请码**：只存 SHA-256 哈希，格式 `AH-XXXX-XXXX`（去掉易混字符 0/1/I/L/O），可设 TTL 或永久。
- **领取原子性**：所有账号在一个 Durable Object 实例里，请求串行进入，`claim()` 的同步段（查重放→查邀请码→锁定账号→三表写入）无任何 `await`，天然事务，并发领取绝不超发。
- **幂等与断网恢复**：客户端为每个邀请码生成 `request_id` 并持久保存；请求失败重试同一 id，服务端返回原结果；换码才换 id。
- **防篡改**：每次成功领取，服务端用 Ed25519 私钥对 `claim_id|request_id|invite_hash|username|password|issued_at` 签名，WebUI 用内置公钥验签——中间人改包直接报错。
- **备份**：`POST /api/admin/backup` 把全库导出、用 BACKUP_KEY 加密后推到 GitHub 私有仓库 `AccountHub-Storage`。

## 目录结构

```
hbkj/
├─ module/                KernelSU / Magisk 模块（打包即刷）
│  ├─ module.prop  customize.sh  uninstall.sh
│  ├─ META-INF/com/google/android/{update-binary,updater-script}
│  └─ webroot/            WebUI（index.html + app.js + style.css + assets/logo.svg）
├─ server/                Cloudflare Worker
│  ├─ src/index.js        入口 + 路由 + 管理令牌校验
│  ├─ src/do.js           AccountHubDO：三表 SQLite + 分配/幂等/签名
│  ├─ src/crypto-util.js  AES-256-GCM / Ed25519 / SHA-256
│  ├─ src/github-backup.js加密备份到 GitHub 私有仓库
│  ├─ wrangler.toml       DO 绑定 + migrations（new_sqlite_classes）
│  ├─ admin.html          管理台（本地打开，填 API 地址 + 管理令牌）
│  └─ test/               本地全场景测试（node:sqlite 模拟 DO，27 项断言）
├─ tools/gen-keys.mjs     一键生成全部密钥
└─ docs/DEPLOY.md         本文件
```

## 服务端部署（5 步）

```powershell
cd server
npm install                    # 装 wrangler
npx wrangler login             # 浏览器授权 Cloudflare（一次性）

# 1. 生成密钥（写入 server/.dev.vars 并打印线上要用的值）
node ../tools/gen-keys.mjs

# 2. 创建 Worker 并把密钥逐个灌进去（照 gen-keys 打印的清单执行）
npx wrangler deploy            # 第一次 deploy 会同时建 DO 和绑定
npx wrangler secret put MASTER_KEY
npx wrangler secret put BACKUP_KEY
npx wrangler secret put SIGN_PRIVATE_KEY
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put GITHUB_TOKEN     # 备份仓库 PAT（Contents 读写）

# 3. 再 deploy 一次让 secrets 生效
npx wrangler deploy
# 输出形如: https://account-hub.<你的子域>.workers.dev
```

### 备份仓库 PAT

GitHub → Settings → Developer settings → Personal access tokens → Fine-grained：
只勾仓库 `qxzs2021/AccountHub-Storage`，权限给 `Contents: Read and write`。

### 验证服务端

```powershell
# 状态（无需令牌）
curl https://account-hub.<子域>.workers.dev/api/status

# 管理接口（需 x-admin-token）
curl -H "x-admin-token: <ADMIN_TOKEN>" https://.../api/admin/inventory
```

## 导入账号 / 发码

本地打开 `server/admin.html` → 填 API 地址和 ADMIN_TOKEN →

1. 「导入账号」：每行 `用户名----密码`
2. 「生成邀请码」：数量 + 有效期（0 = 永久）。**明文只显示这一次**，生成后立刻复制分发。
3. 需要回收就「禁用邀请码」。

## 模块安装（手机端）

1. 打包（或直接用仓库 `dist/AccountHub-KernelSU.zip`）：

   ```powershell
   Compress-Archive -Path module\* -DestinationPath dist\AccountHub-KernelSU.zip
   ```

2. KernelSU 管理器 → 模块 → 从存储安装 → 选 zip → 重启。
   （Magisk 一样能刷：update-binary 走官方 install_module 流程。）
3. 打开模块 WebUI → 「设置」：
   - API 地址：`https://account-hub.<子域>.workers.dev`
   - 服务端公钥：`gen-keys.mjs` 输出里的 `PUBLIC_KEY_HEX`
4. 回到「领取」，粘邀请码 → 领取。账号密码落在本机记录里。

## 本地测试

```powershell
node server/test/local-test.mjs          # 27 项：导入/发码/领取/幂等/断网恢复/过期/禁用/并发不超发/验签
node server/test/webui-verify.test.mjs   # 浏览器端验签路径单测
npx wrangler dev                         # 真实 workerd 环境
```

## API 速查

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/api/status` | 无 | 库存概览 `{accounts:{available...}, invites:{unused...}}` |
| POST | `/api/claim` | 无 | `{invite_code, request_id}` → 账号 + Ed25519 签名；同 request_id 幂等重放 |
| GET | `/api/claim/:request_id` | 无 | 断网恢复：按 request_id 返回原结果（404=无此请求） |
| POST | `/api/admin/import` | token | `{accounts:[{username,password}]}`，≤1000/次 |
| POST | `/api/admin/invites` | token | `{count, ttl_hours}`，返回明文码（仅此一次） |
| POST | `/api/admin/disable-invite` | token | `{invite_code}`，仅未使用的可禁用 |
| GET | `/api/admin/inventory` | token | 全量统计 |
| GET | `/api/admin/records?limit=` | token | 最近领取记录（不含明文密码） |
| POST | `/api/admin/backup` | token | 全库加密备份到 GitHub |

错误码：`invalid_request` / `invalid_code` / `code_used` / `code_expired` / `code_disabled` / `no_inventory` / `not_found(404)` / `unauthorized(401)`。

## 安全模型（为什么这样设计）

| 威胁 | 对策 |
|---|---|
| 数据库泄露 | 账号密文存储（AES-256-GCM），邀请码只有哈希 |
| 响应被中间人篡改/钓鱼 | Ed25519 签名 + WebUI 内置公钥验证 |
| 重复领取 / 超发 | 邀请码一次性 + DO 串行事务分配 |
| 断网导致「到底领到没」 | request_id 幂等，恢复接口按 id 重放原结果 |
| 备份泄露 | 备份整体 AES-256-GCM 加密后才进 GitHub，密钥只在 Worker Secret 里 |
| 管理接口被扫 | `x-admin-token` 40 位随机 hex，401 拒绝 |

密钥轮换注意：换 MASTER_KEY 后旧密文解不开，换 SIGN_PRIVATE_KEY 后旧响应验不过——都要先备份再换，并且同步更新手机端公钥。

## 常见问题

**Q: 领取时提示「网络失败」再点一次会重复扣码吗？**
不会。重试携带同一个 request_id，服务端直接把第一次的结果原样返回（响应里有 `"replay": true`）。

**Q: 库存没了邀请码会作废吗？**
不会。`no_inventory` 时邀请码保持未使用状态，补货后同一个码仍可用。

**Q: Worker 重启/迁移丢数据吗？**
DO SQLite 是持久化的。保险起见可定期在管理台点「立即备份到 GitHub」。

**Q: 想换域名/子域？**
改手机 WebUI 设置里的 API 地址即可，claim 记录与 request_id 都在本机，不受影响。
