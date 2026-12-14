# OPC-Commerce-Kit — 零依赖全球收款回调、断网可验授权码与产品真毛利引擎

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D23.6%20Native%20TS-339933.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)

面向一人公司（OPC）桌面软件、Chrome 插件与命令行工具的零依赖商业化套件：把多平台 MoR 收款回调归一化到本地 SQLite、签发断网也能靠公钥验签的 Ed25519 授权码（`OPCL1`），并按**产品与币种**扣减通道费和 LLM Token 成本算出真毛利。**零外部运行时依赖（无需 `npm install`），30 秒内可在本地跑通完整 CLI 闭环。**

## 唯一尖刀出口（Single Wedge Exit）

- **桥接尖刀**：`opc-commerce-kit`
- **唯一入口与落地路径**：本仓库只保留 `opc-commerce-kit` 这一个尖刀出口——先在本地零依赖跑通「测试 → 记账并签发 `OPCL1` 授权码 → 验签与功能门控 → 按产品与币种核算真毛利」最小闭环，不强绑任何外部中台或 SaaS 后台。文末的 HTTP 同步适配器仅作可选扩展，不构成额外入口。
- **立即体验**：直接运行下方「30 秒可复现命令」，零安装验证全部核心能力。

## 实机演示与可复现体验证明（30 秒内跑通）

![OPC-Commerce-Kit 30 秒实机终端演示](./assets/demo.gif)

> 上图为实机 CLI 执行的精简摘要视图（`compact stdout view`）；完整可复制命令与对应 JSON 输出见下文。

在 **30 秒内**（本机 Node.js `v26.7.0` 实测在已检出仓库内跑完全套 5 步、6 条命令共耗时约 **0.72 秒**，零 `npm install`），你可以亲手体验并验证以下 4 个确定性结果：

1. **第 0–10 秒（零安装跑绿测试）**：运行 `node --test src/*.test.ts`，约 `220ms` 内看到 **17 项测试 / 7 个套件全部通过**（覆盖 Ed25519 签发与边界验签、MoR Webhook 验签、SQLite 持久化、CSV 防公式注入导出与 `doctor` 体检）。
2. **第 10–18 秒（手动演示入账并签发 `OPCL1` 授权码）**：用 `order` 写入 1 笔 `4900` 美分演示订单（含 `295` 美分 `mor_fee`），立刻签发一条 `OPCL1.<payload>.<sig>` 授权码并存入 `$TOKEN`。
3. **第 18–24 秒（验签与功能门控）**：把 `$TOKEN` 交给 `verify --product opc-studio --feature local_ai`，确认返回 `"valid": true` 与解析出的 `customerId`、`features`（脱离服务端离线验签时，可改传 `--public-key-file pub.pem` 或在客户端直接调用 `verifyLicenseOffline()`）。
4. **第 24–30 秒（产品级真毛利核算与健康体检）**：用 `cost --cost-id cost_demo_llm_01` 幂等记入 `605` 美分 `llm_tokens` 成本，运行 `summary` 得到可复现的产品+币种汇总结果（`grossMinor: 4900`、`costMinor: 900`、`netMinor: 4000`、`grossMarginPct: 81.63`、`activeLicenses: 1`），再用 `doctor` 确认 `dbIntegrity: "ok"`、`warnings: []`。

### 可复现命令（无需 `npm install` 或 `jq`）

声明支持基线为 Node.js `>= 23.6.0`（本机使用 `v26.7.0` 实测通过）。若你已在当前仓库检出目录中，可直接从第 1 步开始执行（或在全新环境先执行 `git clone --depth 1 https://github.com/magele758/opc-commerce-kit.git && cd opc-commerce-kit`）：

```bash
# 1. 运行全量测试套件（17 项测试 / 7 个套件）
node --test src/*.test.ts

# 2. 写入临时库一笔演示订单，并将自动签发的 OPCL1 授权码存入 $TOKEN
rm -f /tmp/opc-commerce-demo.db /tmp/opc-commerce-demo.db-wal /tmp/opc-commerce-demo.db-shm
TOKEN=$(node src/cli.ts --db /tmp/opc-commerce-demo.db order \
  --product opc-studio \
  --order-id ord_demo_01 \
  --customer cust_demo_01 \
  --plan pro \
  --gross-minor 4900 \
  --fee-minor 295 \
  --features offline_mode,local_ai \
  --max-devices 2 \
  | node -e 'const d = JSON.parse(require("node:fs").readFileSync(0, "utf8")); console.log(d.license.licenseKey);')

# 3. 校验 $TOKEN（Ed25519 签名 + 产品 + local_ai 功能位 + 本地吊销状态）
node src/cli.ts --db /tmp/opc-commerce-demo.db verify \
  --product opc-studio \
  --feature local_ai \
  --token "$TOKEN"

# 4. 记一笔带 --cost-id 的幂等 LLM Token 成本，核对产品+币种真毛利（81.63%）并运行健康体检
node src/cli.ts --db /tmp/opc-commerce-demo.db cost \
  --cost-id cost_demo_llm_01 \
  --product opc-studio \
  --category llm_tokens \
  --amount-minor 605 \
  --note "Monthly LLM inference tokens"
node src/cli.ts --db /tmp/opc-commerce-demo.db summary --product opc-studio
node src/cli.ts --db /tmp/opc-commerce-demo.db doctor
```

`summary` 实机 JSON 输出（同组输入可稳定复现，重复执行同 `--cost-id` 不重复记账）：

```json
{
  "products": ["opc-studio"],
  "product": "opc-studio",
  "currencies": [
    {
      "currency": "USD",
      "grossMinor": 4900,
      "refundMinor": 0,
      "costMinor": 900,
      "costByCategory": { "llm_tokens": 605, "infra": 0, "channel_fee": 0, "mor_fee": 295, "other": 0 },
      "netMinor": 4000,
      "grossMarginPct": 81.63
    }
  ],
  "orderCount": 1,
  "refundCount": 0,
  "activeLicenses": 1,
  "revokedLicenses": 0,
  "activeDevices": 0
}
```

## 与替代方案的诚实对比（/vs）

| 替代方案 / 旧工作流 | `opc-commerce-kit` 更适合的地方 | 对手仍然更好的地方 |
| :--- | :--- | :--- |
| **MoR 商家后台**（Paddle / Lemon Squeezy / Creem） | 把多平台 Webhook 归一化到同一本地 SQLite 账本，同时自动签发离线 `OPCL1` 授权码并按产品与币种扣减 LLM Token 成本算真毛利 | 全球收单、代扣代缴 VAT / 销售税、合规税务发票、拒付申诉与客服查单退款，MoR 官方后台仍然不可替代 |
| **在线 License SaaS**（Keygen / LicenseSpring / 自建心跳） | 零依赖、客户端只内置一份 Ed25519 公钥即可断网验签与功能门控，无额外 SaaS 月费与客户端校验网络延迟 | 实时在线吊销、浮动并发席位强一致回收、精细化设备审计看板与企业级 RBAC，在线授权服务仍然更好 |
| **支付流水 + 手工表格**（Stripe / MoR 报表 + Excel） | 用同一组 CLI / API 管理订单（按 `product` + `orderId` 幂等）、退款吊销、设备席位与成本项（传入同一 `--cost-id` / `costId` 可幂等去重），且 CSV 台账导出内置防电子表格公式注入 | 临时一次性手工调账、跨多银行账户合并对账以及非技术财务人员直接编辑，电子表格仍然更灵活 |

## 不适合谁 / Limitations / When not to use

### 不适合谁（When not to use）

- **需要平台代收信用卡、全球报税、开票与处理拒付的团队**：本套件不充当 Merchant of Record，也不代收信用卡，只负责接收并归一化 MoR Webhook 回调。
- **要求实时心跳、服务器一停或退款瞬间就毫秒级锁死全部离线客户端的产品**：`OPCL1` 令牌专为断网可验设计，离线客户端在令牌到期前只凭公钥校验，无法实时感知服务端吊销；并且默认签发（包含上方演示命令）的 `expiresAt` 为 `null`（永久令牌），离线模式下即使服务端已吊销也**永远不会自动失效**。只有显式传入较短 `--expires-at` / `expiresAt` 才能把离线吊销延迟窗口收窄到到期时间之前（仍非即时吊销；若需即时生效的吊销校验，需通过 `POST /api/v1/licenses/verify` 或同库 CLI `verify` / `store.verifyLicense()` 实时读取 SQLite 吊销状态）。
- **纯 Web SaaS、没有桌面端 / Chrome 插件 / CLI 离线授权需求的产品**：直接用 Lemon Squeezy / Paddle / Stripe 后台配合业务库字段即可，不必额外引入本地授权账本。
- **需要现成多人客服坐席、工单流转、RBAC 权限与可视化财务后台的成熟团队**：请继续使用收款平台商家后台或专业财务/CRM 系统。

### 已知限制（Limitations）

- **Node.js 运行时基线与源码级 TS 导出**：`package.json` 声明支持基线为 Node.js `>= 23.6.0`（`doctor` 也会对低于 `23.6` 的版本发出 warning），依赖 Node 原生 TypeScript 类型擦除与内置 `node:sqlite`（`DatabaseSync`），不支持这些内置能力的旧版 Node 无法零依赖直接运行。此外，`package.json` 的 `exports` 与 `bin.opc-commerce` 均直接指向 `./src/*.ts` 源码（未预编译 `dist/*.js`）：在本仓库检出目录中运行 `node src/cli.ts ...` 或直接拷贝单文件 `src/license.ts` 可零依赖执行；若通过 `npm install`（含全局安装）落入 `node_modules` 再执行裸包导入或 `opc-commerce` 命令，plain Node 会因 `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING` 拒绝擦除 `node_modules` 内的 `.ts`，此时需改用检出目录直跑或配合打包器 / TS 运行时（如 Vite / esbuild / tsx / Bun）。
- **离线验签与席位计数边界**：`verifyLicenseOffline()` 在纯离线模式下校验 Ed25519 签名、载荷结构（含 `maxDevices` 正整数声明）、过期时间、产品标识与功能位；**实际设备席位数量上限（`<= maxDevices`）由服务端 SQLite 激活接口（`POST /api/v1/licenses/activate` / `deactivate`）在线强制执行**。
- **按币种汇总成本（可选按产品过滤），不自动拉取外部账单**：`summary` 传入 `--product` 或 `?product=` 时按该产品分币种聚合营收、退款和成本；未传产品过滤参数时默认将全部产品合并按币种汇总，不做单笔订单维度的 LLM Token 成本分摊。套件也不会自动拉取 OpenAI / Anthropic / 云厂商账单 API，模型 Token 等成本需业务侧通过 `cost` CLI 或 `POST /api/v1/costs` 写入（重试需复用同一 `--cost-id` / `costId` 才去重，漏记会高估毛利率）。
- **单机 SQLite 存储、单激活私钥托管与无内置 Web UI**：默认落盘单文件 SQLite WAL（`data/commerce.db`），不内置多节点分布式高可用；Ed25519 私钥持久化在本地 SQLite `commerce_keys` 表中（单激活密钥模型，生产需自行管理文件权限与备份）；服务默认监听 `127.0.0.1:52331`，仅提供 CLI、SDK 与 JSON REST API，不附带 Web 管理界面。
- **Generic Webhook 沙箱放行边界**：在未解析到 generic webhook 密钥（无论是服务端 `webhookSecrets.generic` 选项还是 `GENERIC_WEBHOOK_SECRET` / `WEBHOOK_SECRET` 环境变量）时，`POST /api/v1/webhooks/generic/sandbox` 无论部署环境如何都会放行无签名回调；生产部署务必配置该密钥，或在反向代理层屏蔽 `/api/v1/webhooks/generic/sandbox`。

---

## 为什么需要 `opc-commerce-kit`？（Why）

一人公司（OPC）与独立 AI 产品在商业化落地时，通常卡在三个割裂的工程环节：

1. **全球收款回调碎片化**：Lemon Squeezy、Paddle、Creem 等 Merchant of Record (MoR) 平台的签名校验算法与 JSON 结构各不相同。
2. **离线/桌面/CLI 授权验签重**：传统 License 服务强依赖联网或臃肿第三方 SDK；客户端需要一个单文件、零依赖的 Ed25519 公钥离线验签器（支持过期时间、Feature Gate、声明式 `maxDevices` 字段，并可按需配合服务端席位激活）。
3. **AI 产品毛利黑盒（FinOps Unit Economics）**：只看流水（GMV / MRR）不看 LLM Token 成本、推理算力与 MoR 手续费，极易陷入“越卖越亏”。

`opc-commerce-kit` 基于现代 Node.js 原生内置模块（`node:sqlite`、`node:crypto` Ed25519、`node:http`、`node:test`、原生 TypeScript 执行）构建，**无需 `npm install` 任何运行时依赖即可在本仓库开箱运行**；同时也保留可选的 CSV/JSON 台账导出与下游 HTTP 同步适配器，方便按需对接内部分析系统。

---

## 核心架构（Architecture）

```text
  Lemon Squeezy / Paddle / Creem / Generic Webhooks         Direct HTTP API / CLI
                      │                                               │
                      ▼  HMAC-SHA256 Constant-Time Verify             │
             ┌─────────────────┐                                      │
             │  providers.ts   │  Normalized Order / Refund Union     │
             └────────┬────────┘                                      │
                      │                                               │
                      └───────────────────────┬───────────────────────┘
                                              ▼  SQLite WAL (node:sqlite DatabaseSync)
                                     ┌─────────────────┐
                                     │    store.ts     │──► Ed25519 Keypair (commerce_keys)
                                     │ Orders / Costs  │──► OPCL1.<payload_b64url>.<sig_b64url>
                                     │ Seats / Refunds │──► FinOps Gross Margin % (by Currency / Product)
                                     └────────┬────────┘
                                              │
                                              ▼  Single Wedge Output (CLI / SDK / Local REST API)
                                     ┌───────────────────────────────┐
                                     │       opc-commerce-kit        │
                                     │ Offline Verify · Ledger · API │
                                     └────────┬──────────────────────┘
                                              │  (Optional export / HTTP sync adapters, off by default)
                                              ▼
                               JSON / CSV Ledger · 17-Column Traces · Webhook Sync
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

因为本包直接导出源码级 TypeScript（`./src/license.ts`），桌面端（Electron / Tauri Node Sidecar）、CLI 工具或自托管服务可直接拷贝/引入单文件 `src/license.ts` 在 Node `>= 23.6` 零依赖执行（若从 `node_modules` 以裸包名 `opc-commerce-kit/license` 导入，需经由 Vite / esbuild / tsx / Bun 等打包或 TS 运行时处理，避免触发 Node 的 `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`）：

```ts
import { verifyLicenseOffline } from "./src/license.ts";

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

启动服务：`node src/cli.ts serve`（默认监听 `http://127.0.0.1:52331`，原生支持 `localhost` / `127.0.0.1` 跨域 CORS）。

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | 健康检查，返回服务版本、`keyId`、`publicKeyPem` 与全局 `stats` |
| `GET` | `/api/v1/public-key` | 获取当前激活的 Ed25519 公钥（`{ keyId, publicKeyPem }`） |
| `GET` | `/api/v1/summary` | 查看 FinOps 单元经济、毛利率、有效/吊销授权与活跃设备数（默认跨产品按币种汇总，传 `?product=...` 时按单产品分币种汇总） |
| `GET` | `/api/v1/orders` | 查询订单列表（支持 `?product=...`） |
| `POST` | `/api/v1/orders` | 按 `(product, orderId)` 幂等创建订单、自动签发 `OPCL1` 授权码，并在 `feeMinor > 0` 时记录 `mor_fee`（配置 `OPC_OS_URL` 时可选同步） |
| `POST` | `/api/v1/webhooks/:provider` | 接收并验签 `lemonsqueezy` / `paddle` / `creem` / `generic` 支付或退款回调（另提供 `/api/v1/webhooks/generic/sandbox` 沙箱路由） |
| `GET` | `/api/v1/refunds` | 查询退款列表（支持 `?product=...`） |
| `POST` | `/api/v1/refunds` | 幂等记录退款，将关联订单标记为 `refunded`、吊销该订单关联的授权码（`revoked = 1`），并释放首个匹配授权码的已激活席位 |
| `GET` | `/api/v1/costs` | 查询成本台账（支持 `?product=...`） |
| `POST` | `/api/v1/costs` | 记录成本项（`llm_tokens` \| `infra` \| `channel_fee` \| `mor_fee` \| `other`；复用同一 `costId` 时幂等） |
| `GET` | `/api/v1/licenses` | 查询授权码列表（支持 `?product=...`） |
| `POST` | `/api/v1/licenses/issue` | 手动签发离线授权码（如内测邀请、赞助商授权、大客户合同） |
| `POST` | `/api/v1/licenses/verify` | 在线验签（同时校验 Ed25519 签名、过期时间、功能位与数据库吊销状态） |
| `POST` | `/api/v1/licenses/activate` | 在线激活设备席位（校验未吊销、未过期、独立设备数 `<= maxDevices`，同 `deviceId` 幂等） |
| `POST` | `/api/v1/licenses/deactivate` | 解绑释放指定设备席位 |
| `POST` | `/api/v1/licenses/revoke` | 按 `licenseId` 手动吊销授权码 |
| `GET` | `/api/v1/export/traces` | 返回 17 列标准 `TRACE_COLUMNS` 的 `{ columns, count, records }` |
| `POST` | `/api/v1/sync/opc-os` | （可选）批量推送订单至外部 `OPC_OS_URL` 并返回同步报告 |
| `POST` | `/api/v1/sync/data-analysis` | （可选）将 17 列 Trace 推送至外部 `DATA_ANALYSIS_URL` 并返回同步报告 |

---

## MoR 支付平台 Webhook 接入（Webhook Integration）

支持四大回调源，配置对应密钥后均采用常量时间 `timingSafeEqual` HMAC-SHA256 校验：

| Provider | Endpoint | Signature Header | Environment Variable |
| :--- | :--- | :--- | :--- |
| **Lemon Squeezy** | `POST /api/v1/webhooks/lemonsqueezy` | `X-Signature` (Hex HMAC) | `LEMONSQUEEZY_WEBHOOK_SECRET` |
| **Paddle Billing** | `POST /api/v1/webhooks/paddle` | `Paddle-Signature` (`ts=...;h1=...`) / `X-Signature` | `PADDLE_WEBHOOK_SECRET` |
| **Creem** | `POST /api/v1/webhooks/creem` | `creem-signature` / `X-Creem-Signature` / `X-Signature` | `CREEM_WEBHOOK_SECRET` |
| **Generic** | `POST /api/v1/webhooks/generic` | `X-Webhook-Signature` / `X-Signature` | `GENERIC_WEBHOOK_SECRET` / `WEBHOOK_SECRET` |

> **安全与沙箱提示**：在未解析到 generic webhook 密钥（无论是服务端 `webhookSecrets.generic` 选项还是 `GENERIC_WEBHOOK_SECRET` / `WEBHOOK_SECRET` 环境变量）时，`POST /api/v1/webhooks/generic` 默认返回 `401`（显式开启 `ALLOW_UNSIGNED_GENERIC=1`、`--allow-unsigned-generic` 或服务端 `allowUnsignedGeneric: true` 选项时才会放行无签名）；而沙箱端点 `POST /api/v1/webhooks/generic/sandbox` 在未解析到 generic webhook secret 时**无论部署环境如何都会放行无签名回调**。生产部署务必配置该密钥，或在反向代理层屏蔽 `/api/v1/webhooks/generic/sandbox`。

---

## 可选下游同步适配器（Optional Sync Adapters）

以下同步能力默认关闭，需通过环境变量、服务端 `createCommerceServer` 选项、请求体参数或 CLI 参数（如 `order --opc-os-url`、`sync`）显式配置目标地址后才会启用，不影响 `opc-commerce-kit` 独立使用：

1. **可选订单同步（`OPC_OS_URL`）**：配置 `OPC_OS_URL` 与 `OPC_OS_TOKEN` 后，入单或 `node src/cli.ts sync --target opc-os` 会向 `${OPC_OS_URL}/api/zoom/growth/events` 推送订单事件；**仅在额外提供 `trialId` / `OPC_OS_TRIAL_ID` 时**，才会同时向 `${OPC_OS_URL}/api/opc/business/trials/${trialId}/evidence` 补推商业试炼收款证据。
2. **可选 17 列标准 Trace 导出与同步（`DATA_ANALYSIS_URL`）**：
   - `GET /api/v1/export/traces` 与 `node src/cli.ts export-traces` 返回包含 17 列 `TRACE_COLUMNS`（`event_id`, `trace_id`, `span_id`, `parent_span_id`, `session_id`, `user_id`, `event_type`, `event_name`, `service_name`, `page_path`, `page_url`, `page_title`, `status_code`, `duration_ms`, `created_at`, `timestamp_ms`, `properties`）的 `{ columns, count, records }` 包装对象；底层 `store.exportTraces()` 直接返回 `TraceRecord[]` 数组。
   - `POST /api/v1/sync/data-analysis`（及 `node src/cli.ts sync --target data-analysis`）将上述 Trace 推送至 `${DATA_ANALYSIS_URL}/api/v1/import/traces`，并返回包含推送状态与计数的同步报告。

---

## CLI 命令速查（CLI Reference）

在检出仓库目录中直接使用 `node src/cli.ts` 零依赖执行（由于 `package.json` 的 `bin.opc-commerce` 指向原始 `./src/cli.ts`，通过 npm 安装到 `node_modules` 下的 `opc-commerce` 命令在 plain Node 下会触发 `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`，推荐直接用 `node src/cli.ts` 运行）：

```bash
node src/cli.ts serve [--port 52331] [--host 127.0.0.1] [--db data/commerce.db]
node src/cli.ts keygen [--out-dir ./keys]
node src/cli.ts issue --product <slug> --customer <id> [--plan pro] [--features a,b] [--max-devices 2]
node src/cli.ts verify --token <OPCL1...> [--product <slug>] [--feature <name>] [--public-key-file pub.pem]
node src/cli.ts order --product <slug> --order-id <id> --customer <id> --gross-minor <cents> [--fee-minor <cents>]
node src/cli.ts cost [--cost-id <id>] --product <slug> --category <llm_tokens|infra|channel_fee|mor_fee|other> --amount-minor <cents>
node src/cli.ts summary [--product <slug>]
node src/cli.ts doctor [--db data/commerce.db]
node src/cli.ts export-ledger [--db data/commerce.db] [--format json|csv] [--product <slug>] [--out ledger.csv]
node src/cli.ts export-traces [--product <slug>] [--out traces.json]
node src/cli.ts sync [--target all|opc-os|data-analysis] [--product <slug>]
```

---

## License

MIT © OPC Commerce Kit Contributors
