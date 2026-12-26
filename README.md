# Account Hub（hbkj free network）

账号分发中心：**KernelSU/Magisk 模块 WebUI + Cloudflare Workers（Durable Objects SQLite）+ GitHub 私有备份**。
管理员批量导入账号 → 生成一次性邀请码 → 成员在手机 WebUI 输码领取 → 拿到带签名的账号密码，断网也不怕。

[部署文档](docs/DEPLOY.md) · 本地测试 27 项全过

## 特性

- 🔐 **密文存储**：账号 AES-256-GCM 加密入库，邀请码只存 SHA-256 哈希，库泄了也没明文
- ✍️ **响应签名**：每次领取返回 Ed25519 签名，手机 WebUI 用内置公钥验证，防中间人篡改
- 🔁 **幂等领取**：`request_id` 绑定领取，失败重试 / 断网重连都返回同一结果，绝不重复扣码
- 🚦 **绝不超发**：单个 Durable Object 串行事务分配，并发领不重复
- 🎟️ **一次性邀请码**：`AH-XXXX-XXXX` 格式（去易混字符），支持 TTL / 永久 / 禁用
- ☁️ **加密备份**：一键把全库加密推到 GitHub 私有仓库
- 📱 **模块即用**：KernelSU 原生 WebUI，兼容 Magisk（自带 update-binary）

## 快速开始

```powershell
# 服务端
cd server && npm install && npx wrangler login
node ../tools/gen-keys.mjs          # 生成全部密钥
npx wrangler deploy && npx wrangler secret put MASTER_KEY   # 照工具打印的清单逐个灌密钥
# 管理台：浏览器打开 server/admin.html

# 手机端
# KernelSU 管理器 → 模块 → 安装 dist/AccountHub-KernelSU.zip
# WebUI 设置里填 API 地址 + PUBLIC_KEY_HEX，输邀请码领取
```

完整步骤、API 表、安全模型、FAQ 见 **[docs/DEPLOY.md](docs/DEPLOY.md)**。

## 仓库结构

```
module/    KernelSU/Magisk 模块（module.prop / customize.sh / webroot/ / META-INF/）
server/    Cloudflare Worker（src/index.js 路由 · src/do.js 分配核心 · src/crypto-util.js · src/github-backup.js）
server/test/   本地全场景测试（node 原生跑，无需 wrangler）
tools/     gen-keys.mjs 密钥生成器
docs/      部署文档
```

## 本地验证

```powershell
node server/test/local-test.mjs          # 导入/发码/领取/幂等/断网恢复/过期/禁用/并发不超发/验签
node server/test/webui-verify.test.mjs   # WebUI 端验签路径
node server/test/e2e-claim-drill.mjs http://127.0.0.1:8787   # 真发 HTTP 跑全链路（先 npx wrangler dev）
```

## 日常运维

```powershell
# 批量导入 + 发码 + 库存告警（支持 账号----密码 / 账号|密码 / Tab 分隔，# 开头为注释）
powershell -ExecutionPolicy Bypass -File tools/mint-codes.ps1 `
  -BaseUrl https://account-hub.musy-hub.workers.dev -AdminToken <ADMIN_TOKEN> -Codes 5
```

## License

MIT
