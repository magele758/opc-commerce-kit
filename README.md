# OPC-Commerce-Kit — 60 秒内给软件加上全球收款和断网可验的授权码

60 秒内给你的桌面软件、Chrome 插件或命令行工具加上全球收款，并签发断网也能核对的授权码；同时扣掉模型用量和通道费，算出这笔单的真毛利。

## 90 秒快速体验

需要 Node.js 23.6 或更高（本机用 v26.7.0 跑通）。不用 `npm install`。下面的命令会克隆仓库、跑完测试，并在临时库里记一笔订单和模型用量。

```bash
git clone --depth 1 https://github.com/magele758/opc-commerce-kit.git
cd opc-commerce-kit
node --test src/*.test.ts
node src/cli.ts --db /tmp/opc-commerce-demo.db order \
  --product opc-studio \
  --order-id ord_demo_01 \
  --customer cust_demo_01 \
  --plan pro \
  --gross-minor 4900 \
  --fee-minor 295 \
  --features offline_mode,local_ai \
  --max-devices 2
node src/cli.ts --db /tmp/opc-commerce-demo.db cost \
  --product opc-studio \
  --category llm_tokens \
  --amount-minor 605 \
  --note "Monthly LLM inference tokens"
node src/cli.ts --db /tmp/opc-commerce-demo.db summary --product opc-studio
```

## 诚实对比（/vs）

| 维度 | 本项目 | 常见替代方案 / 旧工作流 |
| --- | --- | --- |
| 断网核对授权 | 客户端只凭公钥核对授权码，断网仍可用 | 手写明文激活码容易被复制；在线授权服务在能联网时吊销更快 |
| 真毛利 | 入账时扣掉模型用量和通道费 | 只看 Stripe 或 Lemon Squeezy 流水会漏掉 Token 成本，越卖越亏 |
| 税、发票、拒付 | 不做报税、发票和拒付申诉 | Paddle、Lemon Squeezy 商家后台仍然更适合处理税、发票和拒付 |
| 客服查单 | 没有坐席、工单和多人权限 | 收款平台自带的商家后台仍然更适合客服查单和沟通退款 |

## 不适用边界（When Not to Use）

- 不适合要平台代扣税、开发票、处理信用卡拒付的团队。本库只把收款回调收成同一张本地订单。
- 不适合必须靠在线心跳、服务器一停就要立刻锁死全部已安装客户端的产品。
- 不适合只在网页里收款、没有桌面软件、插件或命令行需要离线核对授权的场景。
- Limitations: 不代收信用卡，也不读取模型供应商账单。模型用量和通道费要你自己记一笔，漏记就会把毛利算高。
- When not to use: 如果上面三条就是你的主任务，请继续用收款平台后台，不要接这套本地账本。

## 实机演示与验证

仓库里没有截图或 GIF。60 秒体验就是上一节的命令。本机先跑通 `node --test src/*.test.ts`（9 项测试通过），再用临时库写入毛额 4900 美分、通道费 295 美分、模型用量 605 美分。`summary` 给出成本 900 美分、净额 4000 美分、毛利率 81.63%。这是同一组输入可以复现的 benchmark。

## 唯一出口

桥接尖刀：`opc-commerce-kit`

---

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D23.6%20Native%20TS-339933.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)

## 为什么需要 `opc-commerce-kit`？（Why）

一人公司（OPC）与独立 AI 产品在商业化落地时，往往卡在四个割裂的工程环节：

1. **全球收款回调碎片化**：Lemon Squeezy、Paddle、Creem 等 Merchant of Record (MoR) 平台的签名校验算法与 JSON 结构各不相同。
2. **离线/桌面/CLI 授权验签重**：传统 License 服务强依赖联网或臃肿第三方 SDK；客户端需要一个单文件、零依赖的 Ed25519 公钥离线验签器（支持过期时间、Feature Gate、设备席位上限）。
3. **AI 产品毛利黑盒（FinOps Unit Economics）**：只看流水（GMV/MRR）不看 LLM Token 成本、推理算力与 MoR 手续费，极易陷入“越卖越亏”。
4. **经营中台与归因分析断层**：订单、席位激活与退款数据需要自动流转至 `opc-os`（增长漏斗与商业试炼收款举证）与 `data_analysis`（17 列标准 Trace 归因分析）。

`opc-commerce-kit` 基于现代 Node.js 原生内置模块（`node:sqlite`、`node:crypto` Ed25519、`node:http`、`node:test`、原生 TypeScript 执行）构建，**无需 `npm install` 任何运行时依赖即可开箱运行**。

---

## 核心架构（Architecture）

```
  Lemon Squeezy / Paddle / Creem / Direct API
                      │
                      ▼  HMAC-SHA256 Constant-Time Verify
             ┌─────────────────┐
             │  providers.ts   │  Normalized Order / Refund Union
             └────────┬────────┘
                      │
                      ▼  SQLite WAL (node:sqlite DatabaseSync)
             ┌─────────────────┐
             │    store.ts     │──► Ed25519 Keypair (Persisted in commerce_keys)
             │ Orders / Costs  │──► OPCL1.<payload_b64url>.<sig_b64url>
             │ Seats / Refunds │──► Multi-Currency FinOps Gross Margin %
             └───────┬─────────┘
                     │
          ┌──────────┴──────────┐
          ▼                     ▼
  ┌───────────────┐     ┌──────────────────┐
  │    opc-os     │     │  data_analysis   │
  │ Growth Events │     │ 17-Column Traces │
  │ Trial Receipt │     │ Funnel / Cohort  │
  └───────────────┘     └──────────────────┘
```

---

## 快速开始（Quick Start — Zero Install）

无需安装任何第三方依赖，直接使用 Node.js（`>= 23.6` / `v24+` / `v26+`，内置 `node:sqlite` 与原生 TS 支持）运行：

```bash
# 1. 运行全量测试套件
node --test src/*.test.ts

# 2. 启动商业化与授权 API 服务（默认绑定 127.0.0.1:52331）
node src/cli.ts serve

# 3. 录入一笔订单并自动签发 OPCL1 离线授权码
node src/cli.ts order \
  --product opc-studio \
  --order-id ord_demo_01 \
  --customer cust_demo_01 \
  --plan pro \
  --gross-minor 4900 \
  --fee-minor 295 \
  --features offline_mode,local_ai \
  --max-devices 2

# 4. 记录 AI 产品的 LLM Token 成本（FinOps 单元经济核算）
node src/cli.ts cost \
  --product opc-studio \
  --category llm_tokens \
  --amount-minor 605 \
  --note "Monthly LLM inference tokens"

# 5. 查看产品净收入与毛利率（Gross Margin %）汇总
node src/cli.ts summary --product opc-studio
```

---

## 离线授权令牌规范（`OPCL1` Offline License Spec）

令牌格式（Token Format）：

```text
OPCL1.<payload_base64url>.<ed25519_signature_base64url>
```

- 签名原文（Signing Input）：ASCII `OPCL1.<payload_base64url>`（域隔离防混淆）。
- 签名算法：PureEdDSA `Ed25519`（SPKI 公钥 / PKCS#8 私钥 PEM），`keyId` 为 SPKI DER 的 `SHA-256` 前 12 位十六进制字符。

### `LicensePayload` Schema

```ts
export interface LicensePayload {
  licenseId: string;
  product: string;
  plan: string;
  customerId: string;
  orderId?: string;
  features: string[];
  maxDevices: number;
  issuedAt: string;          // ISO-8601 UTC
  expiresAt: string | null;  // ISO-8601 UTC or null for lifetime license
}
```

### 客户端零依赖离线验签示例（Client SDK Usage）

桌面端（Electron / Tauri Node Sidecar）、CLI 工具或自托管服务可直接引入 `opc-commerce-kit/license`：

```ts
import { verifyLicenseOffline } from "opc-commerce-kit/license";

const PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA...
-----END PUBLIC KEY-----`;

const result = verifyLicenseOffline(userLicenseKey, PUBLIC_KEY_PEM, {
  product: "opc-studio",
  requiredFeature: "local_ai",
});

if (!result.valid) {
  throw new Error(`License check failed: ${result.reason}`);
}

console.log("Licensed to:", result.payload?.customerId, "Plan:", result.payload?.plan);
```

---

## HTTP API 参考（REST Endpoints）

默认监听 `http://127.0.0.1:52331`，原生支持 `localhost` / `127.0.0.1` 跨域（CORS）。

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | 健康检查，返回服务版本、`keyId`、`publicKeyPem` 与全局 `stats` |
| `GET` | `/api/v1/public-key` | 获取当前激活的 Ed25519 公钥（`{ keyId, publicKeyPem }`） |
| `GET` | `/api/v1/summary` | 查看 FinOps 单元经济、毛利率、有效/吊销授权与活跃设备数（支持 `?product=...`） |
| `GET` | `/api/v1/orders` | 查询订单列表（支持 `?product=...`） |
| `POST` | `/api/v1/orders` | 幂等创建订单、自动签发 `OPCL1` 授权码、记录 `mor_fee`，并在配置 `OPC_OS_URL` 时自动同步 |
| `POST` | `/api/v1/webhooks/:provider` | 接收并验签 `lemonsqueezy` / `paddle` / `creem` / `generic` 支付或退款回调 |
| `GET` | `/api/v1/refunds` | 查询退款列表（支持 `?product=...`） |
| `POST` | `/api/v1/refunds` | 幂等记录退款，自动吊销关联授权码（`revoked = 1`）并释放已激活席位 |
| `GET` | `/api/v1/costs` | 查询成本台账（支持 `?product=...`） |
| `POST` | `/api/v1/costs` | 记录成本项（`llm_tokens` \| `infra` \| `channel_fee` \| `mor_fee` \| `other`） |
| `GET` | `/api/v1/licenses` | 查询授权码列表（支持 `?product=...`） |
| `POST` | `/api/v1/licenses/issue` | 手动签发离线授权码（如内测邀请、赞助商授权、大客户合同） |
| `POST` | `/api/v1/licenses/verify` | 在线验签（同时校验 Ed25519 签名、过期时间、功能位与数据库吊销状态） |
| `POST` | `/api/v1/licenses/activate` | 激活设备席位（校验未吊销、未过期、独立设备数 `<= maxDevices`，同 `deviceId` 幂等） |
| `POST` | `/api/v1/licenses/deactivate` | 解绑释放指定设备席位 |
| `POST` | `/api/v1/licenses/revoke` | 按 `licenseId` 手动吊销授权码 |
| `GET` | `/api/v1/export/traces` | 导出对齐 `data_analysis` `TRACE_COLUMNS` 的 17 列标准事件流 |
| `POST` | `/api/v1/sync/opc-os` | 批量重推订单至 `opc-os` 增长漏斗与商业试炼举证接口 |
| `POST` | `/api/v1/sync/data-analysis` | 将 17 列标准 Trace 推送至 `data_analysis`（`/api/v1/import/traces`） |

---

## MoR 支付平台 Webhook 接入（Webhook Integration）

支持四大回调源，全部采用常量时间 `timingSafeEqual` HMAC-SHA256 校验：

| Provider | Endpoint | Signature Header | Environment Variable |
| :--- | :--- | :--- | :--- |
| **Lemon Squeezy** | `POST /api/v1/webhooks/lemonsqueezy` | `X-Signature` (Hex HMAC) | `LEMONSQUEEZY_WEBHOOK_SECRET` |
| **Paddle Billing** | `POST /api/v1/webhooks/paddle` | `Paddle-Signature` (`ts=...;h1=...`) | `PADDLE_WEBHOOK_SECRET` |
| **Creem** | `POST /api/v1/webhooks/creem` | `creem-signature` / `X-Signature` | `CREEM_WEBHOOK_SECRET` |
| **Generic** | `POST /api/v1/webhooks/generic` | `X-Webhook-Signature` / `X-Signature` | `GENERIC_WEBHOOK_SECRET` |

> **本地联调提示**：在本地开发未配置 `GENERIC_WEBHOOK_SECRET` 时，可显式设置环境变量 `ALLOW_UNSIGNED_GENERIC=1` 或调用沙箱端点 `POST /api/v1/webhooks/generic/sandbox`。生产环境默认拒绝一切无签名回调。

---

## 生态桥接（Ecosystem Bridges: `opc-os` & `data_analysis`）

### 1. 自动同步 `opc-os` 经营台账

配置环境变量后，`POST /api/v1/orders`、Webhook 入单或 `opc-commerce sync --target opc-os` 会自动推送：

- `OPC_OS_URL=http://127.0.0.1:4173`
- `OPC_OS_TOKEN=tok_example_01`
- `OPC_OS_TRIAL_ID=trial_demo_01`（可选：同步生成商业试炼收款证据 `kind: "receipt"`）

推送端点：
- `POST ${OPC_OS_URL}/api/zoom/growth/events`
- `POST ${OPC_OS_URL}/api/opc/business/trials/${trialId}/evidence`

### 2. 对齐 `data_analysis` 17 列标准 Trace

`exportTraces()` 与 `POST /api/v1/sync/data-analysis` 严格输出以下 17 列 `TRACE_COLUMNS`，自动通过 `trace_id` / `parent_span_id` 串联同一笔订单的付款、设备激活与退款全生命周期：

`event_id`, `trace_id`, `span_id`, `parent_span_id`, `session_id`, `user_id`, `event_type`, `event_name`, `service_name`, `page_path`, `page_url`, `page_title`, `status_code`, `duration_ms`, `created_at`, `timestamp_ms`, `properties`

---

## CLI 命令速查（CLI Reference）

```bash
opc-commerce serve [--port 52331] [--host 127.0.0.1] [--db data/commerce.db]
opc-commerce keygen [--out-dir ./keys]
opc-commerce issue --product <slug> --customer <id> [--plan pro] [--features a,b] [--max-devices 2]
opc-commerce verify --token <OPCL1...> [--product <slug>] [--feature <name>] [--public-key-file pub.pem]
opc-commerce order --product <slug> --order-id <id> --customer <id> --gross-minor <cents> [--fee-minor <cents>]
opc-commerce cost --product <slug> --category <llm_tokens|infra|channel_fee|mor_fee|other> --amount-minor <cents>
opc-commerce summary [--product <slug>]
opc-commerce export-ledger [--db data/commerce.db] [--format json|csv] [--product <slug>] [--out ledger.csv]
opc-commerce export-traces [--product <slug>] [--out traces.json]
opc-commerce sync [--target all|opc-os|data-analysis] [--product <slug>]
```

---

## License

MIT © OPC Commerce Kit Contributors
