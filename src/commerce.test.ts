import assert from "node:assert/strict";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { DatabaseSync } from "node:sqlite";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { runCli } from "./cli.ts";
import {
  CommerceStore,
  LEDGER_COLUMNS,
  TRACE_COLUMNS,
  buildDoctorReport,
  computeWebhookSignature,
  createCommerceServer,
  deriveKeyId,
  escapeCsvCell,
  formatLedgerCsv,
  generateLicenseKeyPair,
  normalizeWebhookPayload,
  signLicense,
  verifyLicenseOffline,
  verifyWebhookSignature,
  type DoctorReport,
  type LedgerEntry,
  type LicensePayload,
} from "./index.ts";

const LOCAL_TMP_ROOT = fileURLToPath(new URL("../.test-tmp", import.meta.url));

async function startMockServer(
  handler: (req: {
    method: string;
    url: string;
    headers: Record<string, string | string[] | undefined>;
    body: unknown;
  }) => { status?: number; body?: unknown },
): Promise<{ url: string; close: () => Promise<void>; server: Server }> {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const raw = Buffer.concat(chunks).toString("utf8");
    const parsed = raw ? JSON.parse(raw) : null;
    const reply = handler({
      method: req.method ?? "GET",
      url: req.url ?? "/",
      headers: req.headers,
      body: parsed,
    });
    const out = JSON.stringify(reply.body ?? { ok: true });
    res.writeHead(reply.status ?? 200, { "content-type": "application/json" });
    res.end(out);
  });

  await new Promise<void>((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => resolvePromise());
  });
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    server,
    close: () =>
      new Promise<void>((resolvePromise, rejectPromise) => {
        server.close((err) => (err ? rejectPromise(err) : resolvePromise()));
      }),
  };
}

describe("Ed25519 Offline License Authority & Verifier SDK", () => {
  it("generates deterministic keyId, signs OPCL1 tokens, and enforces offline constraints", () => {
    const kp = generateLicenseKeyPair();
    assert.equal(kp.keyId.length, 12);
    assert.match(kp.keyId, /^[0-9a-f]{12}$/);
    assert.equal(deriveKeyId(kp.publicKeyPem), kp.keyId);

    const payload: LicensePayload = {
      licenseId: "lic_demo_001",
      product: "opc-studio",
      plan: "pro",
      customerId: "cust_demo_01",
      orderId: "ord_demo_01",
      features: ["offline_mode", "local_llm", "batch_export"],
      maxDevices: 2,
      issuedAt: "2026-02-01T00:00:00.000Z",
      expiresAt: "2027-02-01T00:00:00.000Z",
    };

    const token = signLicense(payload, kp.privateKeyPem);
    assert.ok(token.startsWith("OPCL1."));
    assert.equal(token.split(".").length, 3);

    // Valid verification
    const ok = verifyLicenseOffline(token, kp.publicKeyPem, {
      product: "opc-studio",
      requiredFeature: "local_llm",
      now: "2026-06-01T00:00:00.000Z",
    });
    assert.equal(ok.valid, true);
    assert.deepEqual(ok.payload, payload);

    // Product mismatch
    const wrongProduct = verifyLicenseOffline(token, kp.publicKeyPem, {
      product: "other-product",
      now: "2026-06-01T00:00:00.000Z",
    });
    assert.equal(wrongProduct.valid, false);
    assert.equal(wrongProduct.reason, "product_mismatch");

    // Expiry rejection
    const expired = verifyLicenseOffline(token, kp.publicKeyPem, {
      now: "2027-02-01T00:00:00.000Z",
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.reason, "license_expired");

    // Missing required feature
    const missingFeat = verifyLicenseOffline(token, kp.publicKeyPem, {
      requiredFeature: "enterprise_sso",
      now: "2026-06-01T00:00:00.000Z",
    });
    assert.equal(missingFeat.valid, false);
    assert.equal(missingFeat.reason, "missing_required_feature");

    // Payload tamper rejection
    const [prefix, pB64, sB64] = token.split(".");
    const forgedPayloadB64 = Buffer.from(
      JSON.stringify({ ...payload, maxDevices: 999 }),
      "utf8",
    ).toString("base64url");
    const tamperedPayloadToken = `${prefix}.${forgedPayloadB64}.${sB64}`;
    const tamperedRes = verifyLicenseOffline(tamperedPayloadToken, kp.publicKeyPem, {
      now: "2026-06-01T00:00:00.000Z",
    });
    assert.equal(tamperedRes.valid, false);
    assert.equal(tamperedRes.reason, "invalid_signature");

    // Signature tamper rejection
    const flippedChar = sB64[0] === "A" ? "B" : "A";
    const tamperedSigToken = `${prefix}.${pB64}.${flippedChar}${sB64.slice(1)}`;
    const tamperedSigRes = verifyLicenseOffline(tamperedSigToken, kp.publicKeyPem, {
      now: "2026-06-01T00:00:00.000Z",
    });
    assert.equal(tamperedSigRes.valid, false);
    assert.equal(tamperedSigRes.reason, "invalid_signature");

    // Wrong public key rejection
    const otherKp = generateLicenseKeyPair();
    const wrongKeyRes = verifyLicenseOffline(token, otherKp.publicKeyPem, {
      now: "2026-06-01T00:00:00.000Z",
    });
    assert.equal(wrongKeyRes.valid, false);
    assert.equal(wrongKeyRes.reason, "invalid_signature");
  });
});

describe("MoR Payment Webhook Verifier & Normalizer", () => {
  it("verifies and normalizes Lemon Squeezy order and refund webhooks", () => {
    const secret = "whsec_ls_synthetic_test";
    const rawOrder = JSON.stringify({
      meta: {
        event_name: "order_created",
        custom_data: {
          product: "opc-writer",
          plan: "pro_annual",
          customer_id: "cust_ls_01",
          features: "ai_draft,offline_sync",
          max_devices: 3,
          expires_at: "2027-05-01T00:00:00.000Z",
        },
      },
      data: {
        id: "ls_ord_9001",
        attributes: {
          currency: "usd",
          total: 9900,
          fee: 545,
          created_at: "2026-05-01T12:00:00.000Z",
          urls: {
            receipt: "https://example.com/ls/receipt/ls_ord_9001",
          },
        },
      },
    });

    const sig = computeWebhookSignature("lemonsqueezy", rawOrder, secret);
    assert.equal(verifyWebhookSignature("lemonsqueezy", rawOrder, sig, secret), true);
    assert.equal(verifyWebhookSignature("lemonsqueezy", `${rawOrder} `, sig, secret), false);
    assert.equal(verifyWebhookSignature("lemonsqueezy", rawOrder, sig, "wrong_secret"), false);

    const normalizedOrder = normalizeWebhookPayload("lemonsqueezy", JSON.parse(rawOrder));
    assert.equal(normalizedOrder.kind, "order");
    assert.equal(normalizedOrder.provider, "lemonsqueezy");
    assert.equal(normalizedOrder.orderId, "ls_ord_9001");
    assert.equal(normalizedOrder.product, "opc-writer");
    assert.equal(normalizedOrder.plan, "pro_annual");
    assert.equal(normalizedOrder.customerId, "cust_ls_01");
    assert.equal(normalizedOrder.currency, "USD");
    assert.equal(normalizedOrder.grossMinor, 9900);
    assert.equal(normalizedOrder.feeMinor, 545);
    assert.deepEqual(normalizedOrder.features, ["ai_draft", "offline_sync"]);
    assert.equal(normalizedOrder.maxDevices, 3);

    const rawRefund = JSON.stringify({
      meta: {
        event_name: "order_refunded",
        custom_data: {
          product: "opc-writer",
          customer_id: "cust_ls_01",
        },
      },
      data: {
        id: "ls_ord_9001",
        attributes: {
          currency: "USD",
          refunded_amount: 9900,
          status: "refunded",
          updated_at: "2026-05-03T12:00:00.000Z",
        },
      },
    });
    const normalizedRefund = normalizeWebhookPayload("lemonsqueezy", JSON.parse(rawRefund));
    assert.equal(normalizedRefund.kind, "refund");
    assert.equal(normalizedRefund.orderId, "ls_ord_9001");
    assert.equal(normalizedRefund.amountMinor, 9900);
  });

  it("verifies and normalizes Paddle ts=...;h1=... order and adjustment refund webhooks", () => {
    const secret = "pdl_ntfset_synthetic_test";
    const rawPaddleOrder = JSON.stringify({
      event_id: "evt_pdl_01",
      event_type: "transaction.completed",
      occurred_at: "2026-05-02T08:30:00.000Z",
      data: {
        id: "txn_pdl_1001",
        customer_id: "ctm_demo_02",
        currency_code: "USD",
        custom_data: {
          product: "opc-vision",
          plan: "lifetime",
          features: ["hd_render", "commercial_use"],
          maxDevices: 2,
        },
        details: {
          totals: {
            grand_total: "5900",
            fee: "345",
            currency_code: "USD",
          },
        },
      },
    });

    const sig = computeWebhookSignature("paddle", rawPaddleOrder, secret, {
      timestampSeconds: 1777710600,
    });
    assert.match(sig, /^ts=1777710600;h1=[0-9a-f]{64}$/);
    assert.equal(verifyWebhookSignature("paddle", rawPaddleOrder, sig, secret), true);
    assert.equal(verifyWebhookSignature("paddle", rawPaddleOrder, "ts=1777710600;h1=deadbeef", secret), false);

    const normOrder = normalizeWebhookPayload("paddle", JSON.parse(rawPaddleOrder));
    assert.equal(normOrder.kind, "order");
    assert.equal(normOrder.eventId, "evt_pdl_01");
    assert.equal(normOrder.orderId, "txn_pdl_1001");
    assert.equal(normOrder.grossMinor, 5900);
    assert.equal(normOrder.feeMinor, 345);
    assert.equal(normOrder.maxDevices, 2);

    const rawPaddleRefund = JSON.stringify({
      event_id: "evt_pdl_02",
      event_type: "adjustment.updated",
      occurred_at: "2026-05-04T08:30:00.000Z",
      data: {
        id: "adj_pdl_2001",
        transaction_id: "txn_pdl_1001",
        action: "refund",
        customer_id: "ctm_demo_02",
        currency_code: "USD",
        reason: "customer_request",
        custom_data: { product: "opc-vision" },
        totals: { total: "5900" },
      },
    });
    const normRefund = normalizeWebhookPayload("paddle", JSON.parse(rawPaddleRefund));
    assert.equal(normRefund.kind, "refund");
    assert.equal(normRefund.eventId, "evt_pdl_02");
    assert.equal(normRefund.refundId, "adj_pdl_2001");
    assert.equal(normRefund.orderId, "txn_pdl_1001");
    assert.equal(normRefund.amountMinor, 5900);
  });

  it("verifies and normalizes Creem and Generic webhooks safely", () => {
    const creemSecret = "creem_whsec_synthetic";
    const rawCreem = JSON.stringify({
      id: "evt_creem_101",
      eventType: "checkout.completed",
      created_at: 1777720000000,
      object: {
        id: "chk_creem_101",
        order: {
          id: "ord_creem_101",
          amount: 2900,
          fee: 190,
          currency: "USD",
        },
        customer: {
          id: "cust_creem_01",
        },
        metadata: {
          product: "opc-agent",
          plan: "starter",
          features: ["cli", "mcp"],
          maxDevices: 1,
        },
      },
    });

    const creemSig = computeWebhookSignature("creem", rawCreem, creemSecret);
    assert.equal(verifyWebhookSignature("creem", rawCreem, creemSig, creemSecret), true);
    const normCreem = normalizeWebhookPayload("creem", JSON.parse(rawCreem));
    assert.equal(normCreem.kind, "order");
    assert.equal(normCreem.orderId, "ord_creem_101");
    assert.equal(normCreem.grossMinor, 2900);
    assert.equal(normCreem.feeMinor, 190);

    // Generic unsigned safety check
    assert.equal(verifyWebhookSignature("generic", "{}", undefined, undefined), false);
    assert.equal(
      verifyWebhookSignature("generic", "{}", undefined, undefined, { allowUnsignedGeneric: true }),
      true,
    );
  });
});

describe("SQLite Key Persistence & Full HTTP Commercial Lifecycle", () => {
  it("persists Ed25519 keypair across restarts in SQLite", () => {
    const dbFile = join(LOCAL_TMP_ROOT, "persist-check.db");
    rmSync(LOCAL_TMP_ROOT, { recursive: true, force: true });
    try {
      const store1 = new CommerceStore(dbFile);
      const key1 = store1.getPublicKey();
      const { license } = store1.recordOrder({
        product: "opc-persist",
        orderId: "ord_p_1",
        customerId: "cust_p_1",
        grossMinor: 1900,
      });
      store1.close();

      const store2 = new CommerceStore(dbFile);
      const key2 = store2.getPublicKey();
      assert.equal(key2.keyId, key1.keyId);
      assert.equal(key2.publicKeyPem, key1.publicKeyPem);
      const verifyAfterRestart = store2.verifyLicense(license.licenseKey, {
        product: "opc-persist",
      });
      assert.equal(verifyAfterRestart.valid, true);
      store2.close();
    } finally {
      rmSync(LOCAL_TMP_ROOT, { recursive: true, force: true });
    }
  });

  it("executes end-to-end HTTP lifecycle: order -> license -> seat limits -> FinOps margin -> refund -> opc-os & data_analysis bridges", async () => {
    const opcOsCalls: Array<{ url: string; auth: string | undefined; body: unknown }> = [];
    const dataAnalysisCalls: Array<{ url: string; body: unknown }> = [];

    const mockOpcOs = await startMockServer((req) => {
      opcOsCalls.push({
        url: req.url,
        auth: typeof req.headers.authorization === "string" ? req.headers.authorization : undefined,
        body: req.body,
      });
      return { status: 200, body: { accepted: true } };
    });

    const mockDataAnalysis = await startMockServer((req) => {
      dataAnalysisCalls.push({ url: req.url, body: req.body });
      return { status: 200, body: { imported: true } };
    });

    const paddleSecret = "pdl_secret_http_test";
    const store = new CommerceStore(":memory:");
    const app = createCommerceServer({
      store,
      host: "127.0.0.1",
      port: 0,
      webhookSecrets: {
        paddle: paddleSecret,
      },
      opcOsUrl: mockOpcOs.url,
      opcOsToken: "tok_synthetic_opc_os",
      opcOsTrialId: "trial_saas_2026",
      dataAnalysisUrl: mockDataAnalysis.url,
    });

    const { url: baseUrl } = await app.start(0, "127.0.0.1");

    try {
      // 1. Health & CORS check
      const healthRes = await fetch(`${baseUrl}/api/health`, {
        headers: { Origin: "http://localhost:3000" },
      });
      assert.equal(healthRes.status, 200);
      assert.equal(healthRes.headers.get("access-control-allow-origin"), "http://localhost:3000");
      const healthJson = (await healthRes.json()) as {
        ok: boolean;
        service: string;
        keyId: string;
        publicKeyPem: string;
      };
      assert.equal(healthJson.ok, true);
      assert.equal(healthJson.service, "opc-commerce-kit");

      const pubKeyRes = await fetch(`${baseUrl}/api/v1/public-key`);
      const pubKeyJson = (await pubKeyRes.json()) as { keyId: string; publicKeyPem: string };
      assert.equal(pubKeyJson.keyId, healthJson.keyId);

      // 2. Create order (gross $49.00 = 4900, MoR fee $2.95 = 295, maxDevices = 2)
      const orderPayload = {
        product: "opc-coder",
        orderId: "ord_http_01",
        provider: "lemonsqueezy",
        plan: "pro",
        customerId: "cust_demo_01",
        currency: "USD",
        grossMinor: 4900,
        feeMinor: 295,
        features: ["agent_loop", "offline_eval"],
        maxDevices: 2,
        at: "2026-06-10T10:00:00.000Z",
        reference: "https://example.com/orders/ord_http_01",
      };

      const createOrderRes = await fetch(`${baseUrl}/api/v1/orders`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(orderPayload),
      });
      assert.equal(createOrderRes.status, 201);
      const createdOrderData = (await createOrderRes.json()) as {
        created: boolean;
        order: { orderId: string; licenseId: string };
        license: { licenseId: string; licenseKey: string; maxDevices: number };
        sync: { ok: boolean };
      };
      assert.equal(createdOrderData.created, true);
      assert.equal(createdOrderData.sync.ok, true);

      // Idempotent duplicate order check
      const dupOrderRes = await fetch(`${baseUrl}/api/v1/orders`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(orderPayload),
      });
      assert.equal(dupOrderRes.status, 200);
      const dupOrderData = (await dupOrderRes.json()) as {
        created: boolean;
        license: { licenseId: string };
      };
      assert.equal(dupOrderData.created, false);
      assert.equal(dupOrderData.license.licenseId, createdOrderData.license.licenseId);

      // Verify mock opc-os received growth event + trial receipt evidence
      assert.equal(opcOsCalls.length, 4); // 2 per POST /api/v1/orders call
      assert.equal(opcOsCalls[0]?.url, "/api/zoom/growth/events");
      assert.equal(opcOsCalls[0]?.auth, "Bearer tok_synthetic_opc_os");
      assert.deepEqual(opcOsCalls[0]?.body, {
        product: "opc-coder",
        customerId: "cust_demo_01",
        eventId: "commerce-order-ord_http_01",
        kind: "order",
        orderId: "ord_http_01",
        at: "2026-06-10T10:00:00.000Z",
        reference: "https://example.com/orders/ord_http_01",
      });
      assert.equal(opcOsCalls[1]?.url, "/api/opc/business/trials/trial_saas_2026/evidence");
      assert.deepEqual(opcOsCalls[1]?.body, {
        eventId: "receipt-ord_http_01",
        kind: "receipt",
        currency: "USD",
        minor: 4900,
        note: "订单收款 ord_http_01 (pro)",
        reference: "https://example.com/orders/ord_http_01",
      });

      // 3. Offline verification using public key from /api/v1/public-key
      const licenseKey = createdOrderData.license.licenseKey;
      const offlineVerify = verifyLicenseOffline(licenseKey, pubKeyJson.publicKeyPem, {
        product: "opc-coder",
        requiredFeature: "agent_loop",
      });
      assert.equal(offlineVerify.valid, true);

      // 4. Device seat limit enforcement (maxDevices = 2)
      // Activate device 1
      const act1 = await fetch(`${baseUrl}/api/v1/licenses/activate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          licenseKey,
          deviceId: "dev_macbook_01",
          deviceName: "Demo MacBook Pro",
        }),
      });
      assert.equal(act1.status, 200);
      const act1Json = (await act1.json()) as { ok: boolean; activeDevices: number };
      assert.equal(act1Json.ok, true);
      assert.equal(act1Json.activeDevices, 1);

      // Re-activate device 1 (idempotent)
      const act1Repeat = await fetch(`${baseUrl}/api/v1/licenses/activate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          licenseKey,
          deviceId: "dev_macbook_01",
          deviceName: "Demo MacBook Pro",
        }),
      });
      assert.equal(act1Repeat.status, 200);
      const act1RepeatJson = (await act1Repeat.json()) as {
        ok: boolean;
        idempotent: boolean;
        activeDevices: number;
      };
      assert.equal(act1RepeatJson.idempotent, true);
      assert.equal(act1RepeatJson.activeDevices, 1);

      // Activate device 2
      const act2 = await fetch(`${baseUrl}/api/v1/licenses/activate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          licenseKey,
          deviceId: "dev_workstation_02",
          deviceName: "Demo Studio Workstation",
        }),
      });
      assert.equal(act2.status, 200);
      const act2Json = (await act2.json()) as { ok: boolean; activeDevices: number };
      assert.equal(act2Json.activeDevices, 2);

      // Device 3 blocked by maxDevices=2
      const act3Blocked = await fetch(`${baseUrl}/api/v1/licenses/activate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          licenseKey,
          deviceId: "dev_laptop_03",
          deviceName: "Third Device",
        }),
      });
      assert.equal(act3Blocked.status, 409);
      const act3BlockedJson = (await act3Blocked.json()) as { ok: boolean; reason: string };
      assert.equal(act3BlockedJson.ok, false);
      assert.equal(act3BlockedJson.reason, "seat_limit_exceeded");

      // Deactivate device 1 -> frees 1 seat -> Device 3 succeeds!
      const deact1 = await fetch(`${baseUrl}/api/v1/licenses/deactivate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ licenseKey, deviceId: "dev_macbook_01" }),
      });
      assert.equal(deact1.status, 200);

      const act3Allowed = await fetch(`${baseUrl}/api/v1/licenses/activate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          licenseKey,
          deviceId: "dev_laptop_03",
          deviceName: "Third Device",
        }),
      });
      assert.equal(act3Allowed.status, 200);
      const act3AllowedJson = (await act3Allowed.json()) as { ok: boolean; activeDevices: number };
      assert.equal(act3AllowedJson.ok, true);
      assert.equal(act3AllowedJson.activeDevices, 2);

      // 5. Record second order via signed Paddle webhook ($51.00 = 5100, MoR fee = 305)
      // Total gross = 4900 + 5100 = 10000 ($100.00), total mor_fee = 295 + 305 = 600
      const rawWebhookOrder = JSON.stringify({
        event_id: "evt_pdl_live_1",
        event_type: "transaction.completed",
        occurred_at: "2026-06-11T10:00:00.000Z",
        data: {
          id: "ord_http_02",
          customer_id: "cust_demo_02",
          currency_code: "USD",
          custom_data: {
            product: "opc-coder",
            plan: "pro",
            features: ["agent_loop"],
            maxDevices: 1,
          },
          details: {
            totals: {
              grand_total: "5100",
              fee: "305",
              currency_code: "USD",
            },
          },
        },
      });
      const paddleSig = computeWebhookSignature("paddle", rawWebhookOrder, paddleSecret, {
        timestampSeconds: Math.floor(Date.now() / 1000),
      });
      const opcOsBeforePaddle = opcOsCalls.length;
      const whRes = await fetch(`${baseUrl}/api/v1/webhooks/paddle`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "paddle-signature": paddleSig,
        },
        body: rawWebhookOrder,
      });
      assert.equal(whRes.status, 200);
      const whJson = (await whRes.json()) as { ok: boolean; created: boolean; duplicate?: boolean };
      assert.equal(whJson.ok, true);
      assert.equal(whJson.created, true);
      assert.notEqual(whJson.duplicate, true);
      assert.equal(opcOsCalls.length, opcOsBeforePaddle + 2);

      const whReplay = await fetch(`${baseUrl}/api/v1/webhooks/paddle`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "paddle-signature": paddleSig,
        },
        body: rawWebhookOrder,
      });
      assert.equal(whReplay.status, 200);
      const whReplayJson = (await whReplay.json()) as { ok: boolean; duplicate: boolean };
      assert.equal(whReplayJson.ok, true);
      assert.equal(whReplayJson.duplicate, true);
      assert.equal(opcOsCalls.length, opcOsBeforePaddle + 2);

      // 6. Record FinOps LLM token cost ($14.00 = 1400)
      // Total COGS = 600 (mor_fee) + 1400 (llm_tokens) = 2000
      // Net before refund = 10000 - 2000 = 8000 -> grossMarginPct = 80%
      const costRes = await fetch(`${baseUrl}/api/v1/costs`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          costId: "cost_llm_june",
          product: "opc-coder",
          category: "llm_tokens",
          currency: "USD",
          amountMinor: 1400,
          note: "June LLM inference tokens",
        }),
      });
      assert.equal(costRes.status, 201);

      const summaryBeforeRefundRes = await fetch(`${baseUrl}/api/v1/summary?product=opc-coder`);
      const summaryBefore = (await summaryBeforeRefundRes.json()) as {
        orderCount: number;
        refundCount: number;
        activeLicenses: number;
        revokedLicenses: number;
        activeDevices: number;
        currencies: Array<{
          currency: string;
          grossMinor: number;
          refundMinor: number;
          costMinor: number;
          costByCategory: Record<string, number>;
          netMinor: number;
          grossMarginPct: number | null;
        }>;
      };
      assert.equal(summaryBefore.orderCount, 2);
      assert.equal(summaryBefore.activeLicenses, 2);
      assert.equal(summaryBefore.activeDevices, 2);
      assert.equal(summaryBefore.currencies[0]?.grossMinor, 10000);
      assert.equal(summaryBefore.currencies[0]?.costMinor, 2000);
      assert.equal(summaryBefore.currencies[0]?.costByCategory.mor_fee, 600);
      assert.equal(summaryBefore.currencies[0]?.costByCategory.llm_tokens, 1400);
      assert.equal(summaryBefore.currencies[0]?.netMinor, 8000);
      assert.equal(summaryBefore.currencies[0]?.grossMarginPct, 80);

      // 7. Refund first order ($49.00 = 4900) -> revokes first license & deactivates its 2 seats!
      const refundRes = await fetch(`${baseUrl}/api/v1/refunds`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          product: "opc-coder",
          refundId: "rfnd_http_01",
          orderId: "ord_http_01",
          amountMinor: 4900,
          reason: "customer_changed_mind",
          at: "2026-06-12T10:00:00.000Z",
        }),
      });
      assert.equal(refundRes.status, 201);

      // Online verify & activate now reject the refunded license
      const verifyRevokedRes = await fetch(`${baseUrl}/api/v1/licenses/verify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: licenseKey }),
      });
      const verifyRevokedJson = (await verifyRevokedRes.json()) as {
        valid: boolean;
        reason: string;
      };
      assert.equal(verifyRevokedJson.valid, false);
      assert.equal(verifyRevokedJson.reason, "license_revoked");

      const actAfterRefund = await fetch(`${baseUrl}/api/v1/licenses/activate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ licenseKey, deviceId: "dev_new_04" }),
      });
      assert.equal(actAfterRefund.status, 403);

      // Summary after refund: netRevenue = 10000 - 4900 = 5100; netMinor = 5100 - 2000 = 3100
      const summaryAfterRes = await fetch(`${baseUrl}/api/v1/summary?product=opc-coder`);
      const summaryAfter = (await summaryAfterRes.json()) as {
        refundCount: number;
        activeLicenses: number;
        revokedLicenses: number;
        activeDevices: number;
        currencies: Array<{
          refundMinor: number;
          netMinor: number;
          grossMarginPct: number | null;
        }>;
      };
      assert.equal(summaryAfter.refundCount, 1);
      assert.equal(summaryAfter.activeLicenses, 1);
      assert.equal(summaryAfter.revokedLicenses, 1);
      assert.equal(summaryAfter.activeDevices, 0);
      assert.equal(summaryAfter.currencies[0]?.refundMinor, 4900);
      assert.equal(summaryAfter.currencies[0]?.netMinor, 3100);
      assert.equal(summaryAfter.currencies[0]?.grossMarginPct, 60.78);

      // 8. Export 17-column traces & sync to data_analysis + re-sync opc-os
      const tracesRes = await fetch(`${baseUrl}/api/v1/export/traces?product=opc-coder`);
      assert.equal(tracesRes.status, 200);
      const tracesJson = (await tracesRes.json()) as {
        columns: string[];
        count: number;
        records: Array<Record<string, unknown>>;
      };
      assert.deepEqual(tracesJson.columns, [...TRACE_COLUMNS]);
      // 2 orders + 3 distinct devices activated on order 1 + 1 refund = 6 trace events
      assert.equal(tracesJson.count, 6);
      for (const rec of tracesJson.records) {
        assert.deepEqual(Object.keys(rec), [...TRACE_COLUMNS]);
        assert.equal(typeof rec.properties, "string");
        assert.doesNotThrow(() => JSON.parse(String(rec.properties)));
      }

      const syncDaRes = await fetch(`${baseUrl}/api/v1/sync/data-analysis`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          product: "opc-coder",
          sessionId: "sess_demo_finops",
          datasetName: "opc_coder_traces",
        }),
      });
      assert.equal(syncDaRes.status, 200);
      assert.equal(dataAnalysisCalls.length, 1);
      assert.equal(dataAnalysisCalls[0]?.url, "/api/v1/import/traces");
      const daBody = dataAnalysisCalls[0]?.body as {
        session_id: string;
        dataset_name: string;
        records: unknown[];
      };
      assert.equal(daBody.session_id, "sess_demo_finops");
      assert.equal(daBody.dataset_name, "opc_coder_traces");
      assert.equal(daBody.records.length, 6);

      const resyncOpcRes = await fetch(`${baseUrl}/api/v1/sync/opc-os`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ product: "opc-coder" }),
      });
      assert.equal(resyncOpcRes.status, 200);
      const resyncOpcJson = (await resyncOpcRes.json()) as { ok: boolean; syncedCount: number };
      assert.equal(resyncOpcJson.ok, true);
      assert.equal(resyncOpcJson.syncedCount, 2);

      // 9. Manual license issue & revoke + Generic webhook unsigned rejection vs sandbox
      const manualIssueRes = await fetch(`${baseUrl}/api/v1/licenses/issue`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          product: "opc-coder",
          customerId: "cust_partner_01",
          plan: "partner",
          features: ["agent_loop"],
          maxDevices: 5,
        }),
      });
      assert.equal(manualIssueRes.status, 201);
      const manualIssueJson = (await manualIssueRes.json()) as {
        license: { licenseId: string; licenseKey: string };
      };

      const manualRevokeRes = await fetch(`${baseUrl}/api/v1/licenses/revoke`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          licenseId: manualIssueJson.license.licenseId,
          reason: "partner_expired",
        }),
      });
      assert.equal(manualRevokeRes.status, 200);

      // Unsigned generic webhook is rejected by default (401), accepted via explicit /sandbox
      const unsignedGenericRes = await fetch(`${baseUrl}/api/v1/webhooks/generic`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          product: "opc-coder",
          orderId: "ord_gen_blocked",
          customerId: "cust_demo_03",
          grossMinor: 1000,
        }),
      });
      assert.equal(unsignedGenericRes.status, 401);

      const sandboxGenericRes = await fetch(`${baseUrl}/api/v1/webhooks/generic/sandbox`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          product: "opc-coder",
          orderId: "ord_gen_sandbox_1",
          customerId: "cust_demo_03",
          grossMinor: 1000,
        }),
      });
      assert.equal(sandboxGenericRes.status, 200);
    } finally {
      await app.close();
      store.close();
      await mockOpcOs.close();
      await mockDataAnalysis.close();
    }
  });

  it("supports CLI commands (keygen, order, cost, summary, issue, verify, export-traces, sync)", async () => {
    const cliDb = join(LOCAL_TMP_ROOT, "cli-test.db");
    const keysDir = join(LOCAL_TMP_ROOT, "keys");
    const tracesOut = join(LOCAL_TMP_ROOT, "traces.json");
    rmSync(LOCAL_TMP_ROOT, { recursive: true, force: true });

    const runSilent = async (args: string[]): Promise<{ code: number; out: string }> => {
      let buf = "";
      const code = await runCli(args, {
        stdout: (chunk) => {
          buf += chunk;
        },
      });
      return { code, out: buf };
    };

    const mockSyncTarget = await startMockServer(() => ({ status: 200, body: { ok: true } }));

    try {
      const kg = await runSilent(["keygen", "--out-dir", keysDir]);
      assert.equal(kg.code, 0);
      const kgJson = JSON.parse(kg.out) as {
        keyId: string;
        publicKeyPath: string;
        privateKeyPath: string;
      };
      assert.equal(kgJson.keyId.length, 12);

      const offlineIssue = await runSilent([
        "issue",
        "--product",
        "opc-cli-app",
        "--customer",
        "cust_offline_1",
        "--features",
        "cli,offline",
        "--private-key-file",
        kgJson.privateKeyPath,
      ]);
      assert.equal(offlineIssue.code, 0);
      const offlineIssueJson = JSON.parse(offlineIssue.out) as { licenseKey: string };

      const offlineVerify = await runSilent([
        "verify",
        "--token",
        offlineIssueJson.licenseKey,
        "--public-key-file",
        kgJson.publicKeyPath,
        "--product",
        "opc-cli-app",
        "--feature",
        "offline",
      ]);
      assert.equal(offlineVerify.code, 0);

      assert.equal(
        (
          await runSilent([
            "order",
            "--db",
            cliDb,
            "--product",
            "opc-cli-app",
            "--order-id",
            "ord_cli_1",
            "--customer",
            "cust_cli_1",
            "--gross-minor",
            "3000",
            "--fee-minor",
            "200",
          ])
        ).code,
        0,
      );

      assert.equal(
        (
          await runSilent([
            "cost",
            "--db",
            cliDb,
            "--product",
            "opc-cli-app",
            "--category",
            "llm_tokens",
            "--amount-minor",
            "300",
            "--note",
            "CLI synthetic test",
          ])
        ).code,
        0,
      );

      const sumRes = await runSilent(["summary", "--db", cliDb, "--product", "opc-cli-app"]);
      assert.equal(sumRes.code, 0);
      const sumJson = JSON.parse(sumRes.out) as {
        currencies: Array<{ netMinor: number; grossMarginPct: number }>;
      };
      assert.equal(sumJson.currencies[0]?.netMinor, 2500);
      assert.equal(sumJson.currencies[0]?.grossMarginPct, 83.33);

      assert.equal(
        (
          await runSilent([
            "export-traces",
            "--db",
            cliDb,
            "--product",
            "opc-cli-app",
            "--out",
            tracesOut,
          ])
        ).code,
        0,
      );

      const syncRes = await runSilent([
        "sync",
        "--db",
        cliDb,
        "--target",
        "all",
        "--opc-os-url",
        mockSyncTarget.url,
        "--opc-os-token",
        "tok_cli_demo",
        "--data-analysis-url",
        mockSyncTarget.url,
      ]);
      assert.equal(syncRes.code, 0);

      const checkStore = new CommerceStore(cliDb);
      const licenses = checkStore.listLicenses("opc-cli-app");
      checkStore.close();
      assert.equal(licenses.length, 1);

      assert.equal(
        (
          await runSilent([
            "verify",
            "--db",
            cliDb,
            "--token",
            licenses[0]!.licenseKey,
            "--product",
            "opc-cli-app",
          ])
        ).code,
        0,
      );
      assert.equal(
        (
          await runSilent([
            "verify",
            "--db",
            cliDb,
            "--token",
            licenses[0]!.licenseKey,
            "--product",
            "wrong-app",
          ])
        ).code,
        1,
      );
    } finally {
      await mockSyncTarget.close();
      rmSync(LOCAL_TMP_ROOT, { recursive: true, force: true });
    }
  });
});

describe("Financial Ledger Export (JSON & CSV + Spreadsheet Formula-Injection Defense)", () => {
  it("escapes RFC-4180 CSV fields and neutralizes formula-injection prefixes (=, +, -, @)", () => {
    assert.equal(escapeCsvCell("=CMD(' /C calc'!A0)"), "'=CMD(' /C calc'!A0)");
    assert.equal(escapeCsvCell('=CMD("calc", 1)'), `"'=CMD(""calc"", 1)"`);
    assert.equal(escapeCsvCell("+SUM(A1:A10)"), "'+SUM(A1:A10)");
    assert.equal(escapeCsvCell("-1+2"), "'-1+2");
    assert.equal(escapeCsvCell("@SUM(1,2)"), `"'@SUM(1,2)"`);
    assert.equal(escapeCsvCell("\t=1+1"), "'\t=1+1");
    assert.equal(escapeCsvCell(-250), "-250");
    assert.equal(escapeCsvCell('note, with "quotes"\nand newline'), `"note, with ""quotes""\nand newline"`);

    const entries: LedgerEntry[] = [
      {
        timestamp: "2026-07-01T10:00:00.000Z",
        entry_type: "order",
        id: "=ord_injected",
        product: "+opc-tax",
        currency: "USD",
        amount_minor: 4900,
        fee_minor: 295,
        category_or_provider: "-manual",
        reference: '@SUM("A1",1)',
      },
    ];

    const csv = formatLedgerCsv(entries);
    const lines = csv.split("\n");
    assert.equal(lines.length, 2);
    assert.equal(
      lines[0],
      "timestamp,entry_type,id,product,currency,amount_minor,fee_minor,category_or_provider,reference",
    );
    assert.equal(
      lines[1],
      `2026-07-01T10:00:00.000Z,order,'=ord_injected,'+opc-tax,USD,4900,295,'-manual,"'@SUM(""A1"",1)"`,
    );
  });

  it("exports chronological orders & FinOps COGS via CLI in JSON and CSV with product filtering and --out", async () => {
    const ledgerDb = join(LOCAL_TMP_ROOT, "ledger-test.db");
    const csvOutPath = join(LOCAL_TMP_ROOT, "exports", "ledger.csv");
    const jsonOutPath = join(LOCAL_TMP_ROOT, "exports", "ledger.json");
    rmSync(LOCAL_TMP_ROOT, { recursive: true, force: true });

    const runSilent = async (args: string[]): Promise<{ code: number; out: string }> => {
      let buf = "";
      const code = await runCli(args, {
        stdout: (chunk) => {
          buf += chunk;
        },
      });
      return { code, out: buf };
    };

    try {
      // Help text lists export-ledger
      const helpRes = await runSilent(["--help"]);
      assert.equal(helpRes.code, 0);
      assert.match(helpRes.out, /export-ledger/);

      // Seed out-of-order orders and COGS across two products, including formula-injection payloads
      const store = new CommerceStore(ledgerDb);
      store.recordCost({
        costId: "cost_llm_01",
        product: "opc-alpha",
        category: "llm_tokens",
        currency: "USD",
        amountMinor: 450,
        at: "2026-07-03T12:00:00.000Z",
        reference: "=CMD(' /C calc'!A0)",
      });
      store.recordOrder({
        product: "opc-alpha",
        orderId: "ord_alpha_01",
        provider: "lemonsqueezy",
        customerId: "cust_01",
        currency: "USD",
        grossMinor: 4900,
        feeMinor: 295,
        at: "2026-07-01T09:00:00.000Z",
        reference: "https://example.com/receipts/ord_alpha_01",
      });
      store.recordOrder({
        product: "opc-beta",
        orderId: "ord_beta_01",
        provider: "paddle",
        customerId: "cust_02",
        currency: "USD",
        grossMinor: 9900,
        feeMinor: 0,
        at: "2026-07-02T15:30:00.000Z",
        reference: '+HYPERLINK("http://evil.example","open")',
      });
      store.recordCost({
        costId: "cost_infra_01",
        product: "opc-alpha",
        category: "infra",
        currency: "USD",
        amountMinor: 1200,
        at: "2026-07-02T10:00:00.000Z",
        reference: "fly.io, prod",
      });
      store.close();

      // 1. Default JSON export (all products, sorted chronologically)
      const jsonAllRes = await runSilent(["export-ledger", "--db", ledgerDb]);
      assert.equal(jsonAllRes.code, 0);
      const jsonAll = JSON.parse(jsonAllRes.out) as {
        columns: string[];
        count: number;
        entries: LedgerEntry[];
      };
      assert.deepEqual(jsonAll.columns, [...LEDGER_COLUMNS]);
      // 2 orders + 1 auto-recorded mor_fee + 2 explicit costs = 5 entries
      assert.equal(jsonAll.count, 5);
      assert.deepEqual(
        jsonAll.entries.map((e) => [e.timestamp, e.entry_type, e.id, e.amount_minor, e.fee_minor]),
        [
          ["2026-07-01T09:00:00.000Z", "order", "ord_alpha_01", 4900, 295],
          [
            "2026-07-01T09:00:00.000Z",
            "cost",
            jsonAll.entries[1]!.id,
            295,
            0,
          ],
          ["2026-07-02T10:00:00.000Z", "cost", "cost_infra_01", 1200, 0],
          ["2026-07-02T15:30:00.000Z", "order", "ord_beta_01", 9900, 0],
          ["2026-07-03T12:00:00.000Z", "cost", "cost_llm_01", 450, 0],
        ],
      );
      assert.match(jsonAll.entries[1]!.id, /^mor_fee_/);
      assert.equal(jsonAll.entries[1]!.category_or_provider, "mor_fee");
      for (const entry of jsonAll.entries) {
        assert.deepEqual(Object.keys(entry), [...LEDGER_COLUMNS]);
      }

      // 2. Product-filtered JSON export + --out
      const jsonAlphaOutRes = await runSilent([
        "export-ledger",
        "--db",
        ledgerDb,
        "--format",
        "json",
        "--product",
        "opc-alpha",
        "--out",
        jsonOutPath,
      ]);
      assert.equal(jsonAlphaOutRes.code, 0);
      const jsonAlphaReceipt = JSON.parse(jsonAlphaOutRes.out) as {
        ok: boolean;
        format: string;
        count: number;
      };
      assert.equal(jsonAlphaReceipt.ok, true);
      assert.equal(jsonAlphaReceipt.format, "json");
      assert.equal(jsonAlphaReceipt.count, 4);
      const savedJson = JSON.parse(readFileSync(jsonOutPath, "utf8")) as {
        entries: LedgerEntry[];
      };
      assert.equal(savedJson.entries.every((e) => e.product === "opc-alpha"), true);

      // 3. CSV export with product filter + formula-injection neutralization (=CMD(...) and +HYPERLINK(...))
      const csvAlphaRes = await runSilent([
        "export-ledger",
        "--db",
        ledgerDb,
        "--format",
        "csv",
        "--product",
        "opc-alpha",
      ]);
      assert.equal(csvAlphaRes.code, 0);
      const alphaLines = csvAlphaRes.out.trimEnd().split("\n");
      assert.equal(alphaLines.length, 5); // header + 4 rows
      assert.equal(
        alphaLines[0],
        "timestamp,entry_type,id,product,currency,amount_minor,fee_minor,category_or_provider,reference",
      );
      assert.equal(
        alphaLines[1],
        "2026-07-01T09:00:00.000Z,order,ord_alpha_01,opc-alpha,USD,4900,295,lemonsqueezy,https://example.com/receipts/ord_alpha_01",
      );
      assert.equal(
        alphaLines[3],
        `2026-07-02T10:00:00.000Z,cost,cost_infra_01,opc-alpha,USD,1200,0,infra,"fly.io, prod"`,
      );
      assert.equal(
        alphaLines[4],
        "2026-07-03T12:00:00.000Z,cost,cost_llm_01,opc-alpha,USD,450,0,llm_tokens,'=CMD(' /C calc'!A0)",
      );

      const csvBetaOutRes = await runSilent([
        "export-ledger",
        "--db",
        ledgerDb,
        "--format",
        "csv",
        "--product",
        "opc-beta",
        "--out",
        csvOutPath,
      ]);
      assert.equal(csvBetaOutRes.code, 0);
      const betaCsvLines = readFileSync(csvOutPath, "utf8").trimEnd().split("\n");
      assert.equal(betaCsvLines.length, 2);
      assert.equal(
        betaCsvLines[1],
        `2026-07-02T15:30:00.000Z,order,ord_beta_01,opc-beta,USD,9900,0,paddle,"'+HYPERLINK(""http://evil.example"",""open"")"`,
      );

      // 4. Rejects unsupported format
      await assert.rejects(
        () => runSilent(["export-ledger", "--db", ledgerDb, "--format", "xml"]),
        /export-ledger --format must be "json" or "csv"/,
      );
    } finally {
      rmSync(LOCAL_TMP_ROOT, { recursive: true, force: true });
    }
  });
});

describe("CLI doctor diagnostics", () => {
  const runSilent = async (args: string[]): Promise<{ code: number; out: string }> => {
    let buf = "";
    const code = await runCli(args, {
      stdout: (chunk) => {
        buf += chunk;
      },
    });
    return { code, out: buf };
  };

  it("lists doctor in --help and reports a healthy empty store", async () => {
    const doctorRoot = join(LOCAL_TMP_ROOT, "doctor-fresh");
    const tempDb = join(doctorRoot, "fresh.db");
    rmSync(doctorRoot, { recursive: true, force: true });
    try {
      const helpRes = await runSilent(["--help"]);
      assert.equal(helpRes.code, 0);
      assert.match(helpRes.out, /doctor/);

      const doctorRes = await runSilent(["doctor", "--db", tempDb]);
      assert.equal(doctorRes.code, 0);
      const report = JSON.parse(doctorRes.out) as DoctorReport;
      assert.equal(report.ok, true);
      assert.equal(report.command, "doctor");
      assert.equal(report.nodeVersion, process.version);
      assert.equal(report.dbPath, tempDb);
      assert.equal(report.dbIntegrity, "ok");
      assert.match(report.keyId, /^[0-9a-f]{12}$/);
      assert.equal(report.ordersCount, 0);
      assert.equal(report.activeLicensesCount, 0);
      assert.deepEqual(report.warnings, []);
    } finally {
      rmSync(doctorRoot, { recursive: true, force: true });
    }
  });

  it("counts orders and active licenses and keeps the persisted keyId", async () => {
    const doctorRoot = join(LOCAL_TMP_ROOT, "doctor-counts");
    const tempDb = join(doctorRoot, "counts.db");
    rmSync(doctorRoot, { recursive: true, force: true });
    try {
      const store = new CommerceStore(tempDb);
      const { keyId } = store.getPublicKey();
      const first = store.recordOrder({
        product: "opc-doctor",
        orderId: "ord_doc_1",
        customerId: "cust_doc_1",
        grossMinor: 1900,
      });
      store.recordOrder({
        product: "opc-doctor",
        orderId: "ord_doc_2",
        customerId: "cust_doc_2",
        grossMinor: 2900,
      });
      const revoked = store.revokeLicense({
        licenseId: first.license.licenseId,
        reason: "test_revoke",
      });
      assert.equal(revoked.ok, true);
      store.close();

      const doctorRes = await runSilent(["doctor", "--db", tempDb]);
      assert.equal(doctorRes.code, 0);
      const report = JSON.parse(doctorRes.out) as DoctorReport;
      assert.equal(report.ok, true);
      assert.equal(report.ordersCount, 2);
      assert.equal(report.activeLicensesCount, 1);
      assert.equal(report.keyId, keyId);
      assert.match(report.keyId, /^[0-9a-f]{12}$/);
    } finally {
      rmSync(doctorRoot, { recursive: true, force: true });
    }
  });

  it("returns exit code 1 and a failed report for a non-SQLite database file", async () => {
    const doctorRoot = join(LOCAL_TMP_ROOT, "doctor-corrupt");
    const corruptDb = join(doctorRoot, "corrupt.db");
    rmSync(doctorRoot, { recursive: true, force: true });
    mkdirSync(doctorRoot, { recursive: true });
    try {
      writeFileSync(corruptDb, Buffer.from("not a sqlite database\0\xffgarbage"));

      const doctorRes = await runSilent(["doctor", "--db", corruptDb]);
      assert.equal(doctorRes.code, 1);
      const report = JSON.parse(doctorRes.out) as DoctorReport;
      assert.equal(report.ok, false);
      assert.equal(report.command, "doctor");
      assert.notEqual(report.dbIntegrity, "ok");
      assert.ok(report.warnings.length > 0);
    } finally {
      rmSync(doctorRoot, { recursive: true, force: true });
    }
  });
});

describe("buildDoctorReport", () => {
  it("accepts a healthy report and adds warnings for integrity, keyId, and old Node", () => {
    const healthy = buildDoctorReport({
      nodeVersion: "v23.6.0",
      dbPath: "/tmp/commerce.db",
      dbIntegrity: "ok",
      keyId: "abcdef012345",
      ordersCount: 0,
      activeLicensesCount: 0,
    });
    assert.equal(healthy.ok, true);
    assert.deepEqual(healthy.warnings, []);
    assert.equal(healthy.command, "doctor");
    assert.equal(healthy.dbIntegrity, "ok");

    const failedIntegrity = buildDoctorReport({
      nodeVersion: "v24.1.0",
      dbPath: "/tmp/bad.db",
      dbIntegrity: "database disk image is malformed",
      keyId: "abcdef012345",
      ordersCount: 1,
      activeLicensesCount: 1,
    });
    assert.equal(failedIntegrity.ok, false);
    assert.ok(
      failedIntegrity.warnings.includes(
        "SQLite integrity_check failed: database disk image is malformed",
      ),
    );

    const invalidKeyId = buildDoctorReport({
      nodeVersion: "v23.6.0",
      dbPath: "/tmp/commerce.db",
      dbIntegrity: "ok",
      keyId: "NOTHEX",
      ordersCount: 0,
      activeLicensesCount: 0,
    });
    assert.equal(invalidKeyId.ok, false);
    assert.ok(invalidKeyId.warnings.includes("Unexpected Ed25519 keyId format: NOTHEX"));

    const oldNode = buildDoctorReport({
      nodeVersion: "v23.5.9",
      dbPath: "/tmp/commerce.db",
      dbIntegrity: "ok",
      keyId: "abcdef012345",
      ordersCount: 0,
      activeLicensesCount: 0,
    });
    assert.ok(oldNode.warnings.includes("Node.js >=23.6.0 is required (detected v23.5.9)"));

    const oldMajor = buildDoctorReport({
      nodeVersion: "v22.18.0",
      dbPath: "/tmp/commerce.db",
      dbIntegrity: "ok",
      keyId: "abcdef012345",
      ordersCount: 0,
      activeLicensesCount: 0,
    });
    assert.ok(oldMajor.warnings.includes("Node.js >=23.6.0 is required (detected v22.18.0)"));
  });
});

describe("Ed25519 offline license edge cases", () => {
  const samplePayload = (): LicensePayload => ({
    licenseId: "lic_edge_001",
    product: "opc-studio",
    plan: "pro",
    customerId: "cust_edge_01",
    orderId: "ord_edge_01",
    features: ["offline_mode"],
    maxDevices: 1,
    issuedAt: "2026-02-01T00:00:00.000Z",
    expiresAt: "2027-02-01T00:00:00.000Z",
  });

  it("rejects empty, whitespace, and padded tokens", () => {
    const kp = generateLicenseKeyPair();
    const token = signLicense(samplePayload(), kp.privateKeyPem);
    const rejected = ["", "   ", "\t\n ", ` ${token}`, `${token}\n`, " . . "];
    for (const candidate of rejected) {
      const result = verifyLicenseOffline(candidate, kp.publicKeyPem);
      assert.equal(result.valid, false, `expected rejection for ${JSON.stringify(candidate)}`);
    }
  });

  it("rejects malformed token formats", () => {
    const kp = generateLicenseKeyPair();
    const malformed = [
      "OPCL1",
      "OPCL1.abc",
      "OPCL1.a.b.c",
      "OPCL1..sig",
      "OPCL1.payload.",
      "OPCL2.abc.def",
    ];
    for (const candidate of malformed) {
      const result = verifyLicenseOffline(candidate, kp.publicKeyPem);
      assert.equal(result.valid, false, `expected rejection for ${candidate}`);
    }
  });

  it("rejects standard base64, non-base64url, short signatures, and non-canonical segments", () => {
    const kp = generateLicenseKeyPair();
    const badEncoding = [
      "OPCL1.ab+c.AAAA",
      "OPCL1.ab/c.AAAA",
      "OPCL1.abc=.AAAA",
      "OPCL1.@@@.AAAA",
      "OPCL1.e30.AAAA",
      "OPCL1.A.AAAA",
    ];
    for (const candidate of badEncoding) {
      const result = verifyLicenseOffline(candidate, kp.publicKeyPem);
      assert.equal(result.valid, false, `expected rejection for ${candidate}`);
    }
  });

  it("fails closed when the public key is rotated or the PEM is invalid", () => {
    const kpOld = generateLicenseKeyPair();
    const kpNew = generateLicenseKeyPair();
    assert.notEqual(kpOld.keyId, kpNew.keyId);

    const tokenOld = signLicense(samplePayload(), kpOld.privateKeyPem);
    const tokenNew = signLicense(
      { ...samplePayload(), licenseId: "lic_edge_002" },
      kpNew.privateKeyPem,
    );
    const now = "2026-06-01T00:00:00.000Z";

    const oldWithOld = verifyLicenseOffline(tokenOld, kpOld.publicKeyPem, { now });
    assert.equal(oldWithOld.valid, true);

    assert.deepEqual(verifyLicenseOffline(tokenOld, kpNew.publicKeyPem, { now }), {
      valid: false,
      reason: "invalid_signature",
    });

    const newWithNew = verifyLicenseOffline(tokenNew, kpNew.publicKeyPem, { now });
    assert.equal(newWithNew.valid, true);

    assert.deepEqual(verifyLicenseOffline(tokenNew, kpOld.publicKeyPem, { now }), {
      valid: false,
      reason: "invalid_signature",
    });

    assert.deepEqual(verifyLicenseOffline(tokenOld, "not-a-pem", { now }), {
      valid: false,
      reason: "invalid_public_key",
    });
  });
});

describe("P0 webhook replay window and usage envelope", () => {
  const runSilent = async (args: string[]): Promise<{ code: number; out: string }> => {
    let buf = "";
    const code = await runCli(args, {
      stdout: (chunk) => {
        buf += chunk;
      },
    });
    return { code, out: buf };
  };

  function paddleBody(input: {
    eventId: string;
    orderId: string;
    gross: string;
    product?: string;
  }): string {
    return JSON.stringify({
      event_id: input.eventId,
      event_type: "transaction.completed",
      occurred_at: "2026-12-18T00:00:00.000Z",
      data: {
        id: input.orderId,
        customer_id: "ctm_p0",
        currency_code: "USD",
        custom_data: { product: input.product ?? "opc-replay", plan: "pro" },
        details: { totals: { grand_total: input.gross, fee: "0", currency_code: "USD" } },
      },
    });
  }

  async function postPaddle(
    baseUrl: string,
    secret: string,
    raw: string,
    timestampSeconds: number,
  ): Promise<{ status: number; json: Record<string, unknown> }> {
    const sig = computeWebhookSignature("paddle", raw, secret, { timestampSeconds });
    const res = await fetch(`${baseUrl}/api/v1/webhooks/paddle`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "paddle-signature": sig,
      },
      body: raw,
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  }

  it("returns 401 for a Paddle ts older than 300s unless the window is explicitly disabled", async () => {
    const secret = "pdl_skew_secret";
    const store = new CommerceStore(":memory:");
    const app = createCommerceServer({
      store,
      host: "127.0.0.1",
      port: 0,
      webhookSecrets: { paddle: secret },
    });
    const { url } = await app.start(0, "127.0.0.1");
    const prevSkew = process.env.WEBHOOK_MAX_SKEW_SECONDS;
    try {
      const fresh = await postPaddle(
        url,
        secret,
        paddleBody({ eventId: "evt_fresh", orderId: "ord_fresh", gross: "1000" }),
        Math.floor(Date.now() / 1000),
      );
      assert.equal(fresh.status, 200);
      assert.equal(fresh.json.ok, true);

      const stale = await postPaddle(
        url,
        secret,
        paddleBody({ eventId: "evt_stale", orderId: "ord_stale", gross: "1000" }),
        Math.floor(Date.now() / 1000) - 3600,
      );
      assert.equal(stale.status, 401);
      assert.equal(
        store.listOrders("opc-replay").some((order) => order.orderId === "ord_stale"),
        false,
      );

      process.env.WEBHOOK_MAX_SKEW_SECONDS = "10";
      const envStale = await postPaddle(
        url,
        secret,
        paddleBody({ eventId: "evt_env_stale", orderId: "ord_env_stale", gross: "1000" }),
        Math.floor(Date.now() / 1000) - 30,
      );
      assert.equal(envStale.status, 401);

      process.env.WEBHOOK_MAX_SKEW_SECONDS = "10000";
      const envFresh = await postPaddle(
        url,
        secret,
        paddleBody({ eventId: "evt_env_ok", orderId: "ord_env_ok", gross: "1100" }),
        Math.floor(Date.now() / 1000) - 30,
      );
      assert.equal(envFresh.status, 200);
    } finally {
      if (prevSkew === undefined) delete process.env.WEBHOOK_MAX_SKEW_SECONDS;
      else process.env.WEBHOOK_MAX_SKEW_SECONDS = prevSkew;
      await app.close();
      store.close();
    }

    const openStore = new CommerceStore(":memory:");
    const openApp = createCommerceServer({
      store: openStore,
      host: "127.0.0.1",
      port: 0,
      maxSkewSeconds: 0,
      webhookSecrets: { paddle: secret },
    });
    const open = await openApp.start(0, "127.0.0.1");
    try {
      const disabled = await postPaddle(
        open.url,
        secret,
        paddleBody({ eventId: "evt_open", orderId: "ord_open", gross: "1200" }),
        1_600_000_000,
      );
      assert.equal(disabled.status, 200);
      assert.equal(disabled.json.ok, true);
      assert.equal(openStore.listOrders("opc-replay")[0]?.grossMinor, 1200);
    } finally {
      await openApp.close();
      openStore.close();
    }
  });

  it("acks an identical event_id replay once and rejects a conflicting gross", async () => {
    const calls: string[] = [];
    const mock = await startMockServer((req) => {
      calls.push(req.url);
      return { status: 200, body: { accepted: true } };
    });
    const secret = "pdl_replay_secret";
    const store = new CommerceStore(":memory:");
    const app = createCommerceServer({
      store,
      host: "127.0.0.1",
      port: 0,
      webhookSecrets: { paddle: secret },
      opcOsUrl: mock.url,
      opcOsToken: "tok_replay",
      opcOsTrialId: "trial_replay",
    });
    const { url } = await app.start(0, "127.0.0.1");
    try {
      const raw = paddleBody({ eventId: "evt_same", orderId: "ord_same", gross: "2500" });
      const now = Math.floor(Date.now() / 1000);
      const first = await postPaddle(url, secret, raw, now);
      assert.equal(first.status, 200);
      assert.equal(first.json.ok, true);
      assert.equal(first.json.created, true);
      assert.notEqual(first.json.duplicate, true);
      assert.equal(calls.length, 2);

      const replay = await postPaddle(url, secret, raw, now);
      assert.equal(replay.status, 200);
      assert.equal(replay.json.ok, true);
      assert.equal(replay.json.duplicate, true);
      assert.equal(calls.length, 2);

      const changed = paddleBody({ eventId: "evt_same", orderId: "ord_same", gross: "9999" });
      const conflict = await postPaddle(url, secret, changed, Math.floor(Date.now() / 1000));
      assert.equal(conflict.status, 409);
      assert.equal(conflict.json.error, "event_id_conflict");
      assert.equal(calls.length, 2);
      assert.equal(store.listOrders("opc-replay")[0]?.grossMinor, 2500);
      assert.equal(store.listOrders("opc-replay").length, 1);
    } finally {
      await app.close();
      store.close();
      await mock.close();
    }
  });

  it("rolls token usage into summary without changing the README margin", async () => {
    const store = new CommerceStore(":memory:");
    try {
      store.recordOrder({
        product: "opc-studio",
        orderId: "ord_demo_01",
        customerId: "cust_demo_01",
        grossMinor: 4900,
        feeMinor: 295,
      });
      store.recordCost({
        product: "opc-studio",
        category: "llm_tokens",
        amountMinor: 605,
      });
      const readme = store.summary("opc-studio");
      assert.equal(readme.currencies[0]?.grossMinor, 4900);
      assert.equal(readme.currencies[0]?.costByCategory.mor_fee, 295);
      assert.equal(readme.currencies[0]?.costByCategory.llm_tokens, 605);
      assert.equal(readme.currencies[0]?.costMinor, 900);
      assert.equal(readme.currencies[0]?.netMinor, 4000);
      assert.equal(readme.currencies[0]?.grossMarginPct, 81.63);
      assert.equal(readme.sunk_minor, 0);
      assert.equal(readme.cache_hit_below_70, false);
      assert.equal(readme.uncached_input_share, undefined);

      store.recordCost({
        costId: "cost_tokens",
        product: "opc-usage",
        category: "llm_tokens",
        amountMinor: 10,
        model: "gpt-test",
        cached_input_tokens: 800000,
        uncached_input_tokens: 100000,
        output_tokens: 50,
        reasoning_tokens: 5,
        cache_hit_ratio: 8 / 9,
        outcome: "merged",
        source: "gateway_export",
      });
      store.recordCost({
        costId: "cost_sunk",
        product: "opc-usage",
        category: "infra",
        amountMinor: 25,
        outcome: "sunk",
        source: "manual",
      });
      const usage = store.summary("opc-usage");
      assert.equal(usage.uncached_input_share, 1 / 9);
      assert.equal(usage.currencies[0]?.uncached_input_share, 1 / 9);
      assert.equal(usage.cache_hit_below_70, false);
      assert.equal(usage.currencies[0]?.cache_hit_below_70, false);
      assert.equal(usage.sunk_minor, 25);

      store.recordCost({
        product: "opc-cold",
        category: "llm_tokens",
        amountMinor: 40,
        cached_input_tokens: 100,
        uncached_input_tokens: 900,
        outcome: "sunk",
      });
      const cold = store.summary("opc-cold");
      assert.equal(cold.uncached_input_share, 0.9);
      assert.equal(cold.cache_hit_below_70, true);
      assert.equal(cold.sunk_minor, 40);
    } finally {
      store.close();
    }

    const cliRoot = join(LOCAL_TMP_ROOT, "usage-cli");
    const cliDb = join(cliRoot, "usage.db");
    rmSync(cliRoot, { recursive: true, force: true });
    try {
      const costRes = await runSilent([
        "cost",
        "--db",
        cliDb,
        "--product",
        "opc-cli-usage",
        "--category",
        "llm_tokens",
        "--amount-minor",
        "15",
        "--model",
        "cli-model",
        "--cached_input_tokens",
        "800000",
        "--uncached_input_tokens",
        "100000",
        "--output_tokens",
        "10",
        "--reasoning_tokens",
        "1",
        "--cache_hit_ratio",
        "0.888888",
        "--outcome",
        "merged",
        "--source",
        "manual",
      ]);
      assert.equal(costRes.code, 0);
      const cliStore = new CommerceStore(cliDb);
      try {
        const cost = cliStore.listCosts("opc-cli-usage")[0];
        assert.equal(cost?.cached_input_tokens, 800000);
        assert.equal(cost?.uncached_input_tokens, 100000);
        assert.equal(cost?.output_tokens, 10);
        assert.equal(cost?.reasoning_tokens, 1);
        assert.equal(cost?.model, "cli-model");
        assert.equal(cost?.outcome, "merged");
        assert.equal(cost?.source, "manual");
        assert.equal(cliStore.summary("opc-cli-usage").uncached_input_share, 1 / 9);
        assert.equal(cliStore.summary("opc-cli-usage").cache_hit_below_70, false);
      } finally {
        cliStore.close();
      }
    } finally {
      rmSync(cliRoot, { recursive: true, force: true });
    }

    const httpStore = new CommerceStore(":memory:");
    const app = createCommerceServer({ store: httpStore, host: "127.0.0.1", port: 0 });
    const { url } = await app.start(0, "127.0.0.1");
    try {
      const res = await fetch(`${url}/api/v1/costs`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          product: "opc-http-usage",
          category: "llm_tokens",
          amountMinor: 8,
          model: "http-model",
          cached_input_tokens: 100,
          uncached_input_tokens: 900,
          outcome: "sunk",
          source: "gateway_export",
        }),
      });
      assert.equal(res.status, 201);
      const body = (await res.json()) as { cost: { cached_input_tokens: number; outcome: string } };
      assert.equal(body.cost.cached_input_tokens, 100);
      assert.equal(body.cost.outcome, "sunk");
      const summaryRes = await fetch(`${url}/api/v1/summary?product=opc-http-usage`);
      const summary = (await summaryRes.json()) as {
        uncached_input_share: number;
        cache_hit_below_70: boolean;
        sunk_minor: number;
      };
      assert.equal(summary.uncached_input_share, 0.9);
      assert.equal(summary.cache_hit_below_70, true);
      assert.equal(summary.sunk_minor, 8);
    } finally {
      await app.close();
      httpStore.close();
    }
  });

  it("migrates legacy commerce_costs rows with nullable usage columns", () => {
    const root = join(LOCAL_TMP_ROOT, "legacy-costs");
    const dbPath = join(root, "legacy.db");
    rmSync(root, { recursive: true, force: true });
    mkdirSync(root, { recursive: true });
    try {
      const legacy = new DatabaseSync(dbPath);
      legacy.exec(`
        CREATE TABLE commerce_costs (
          cost_id TEXT PRIMARY KEY,
          product TEXT NOT NULL,
          category TEXT NOT NULL,
          currency TEXT NOT NULL,
          amount_minor INTEGER NOT NULL,
          note TEXT NOT NULL,
          at TEXT NOT NULL,
          reference TEXT NOT NULL,
          created_at TEXT NOT NULL
        )
      `);
      legacy
        .prepare(
          `INSERT INTO commerce_costs (
             cost_id, product, category, currency, amount_minor, note, at, reference, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          "cost_old",
          "opc-legacy",
          "infra",
          "USD",
          100,
          "old row",
          "2026-01-01T00:00:00.000Z",
          "ref",
          "2026-01-01T00:00:00.000Z",
        );
      legacy.close();

      const store = new CommerceStore(dbPath);
      try {
        const old = store.listCosts("opc-legacy")[0];
        assert.equal(old?.amountMinor, 100);
        assert.equal(old?.model, null);
        assert.equal(old?.cached_input_tokens, null);
        assert.equal(old?.outcome, null);
        assert.equal(old?.source, null);
        store.recordCost({
          product: "opc-legacy",
          category: "llm_tokens",
          amountMinor: 5,
          cached_input_tokens: 800000,
          uncached_input_tokens: 100000,
        });
        const summary = store.summary("opc-legacy");
        assert.equal(summary.uncached_input_share, 1 / 9);
        assert.equal(summary.currencies[0]?.costMinor, 105);
        assert.equal(summary.cache_hit_below_70, false);
      } finally {
        store.close();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails doctor when an AI product has no llm_tokens or unsigned generic is allowed in production", async () => {
    const guarded = buildDoctorReport({
      nodeVersion: "v23.6.0",
      dbPath: "/tmp/commerce.db",
      dbIntegrity: "ok",
      keyId: "abcdef012345",
      ordersCount: 1,
      activeLicensesCount: 1,
      nodeEnv: "production",
      allowUnsignedGeneric: "1",
      aiProduct: "opc-ai",
      llmTokensMinorByProduct: { "opc-ai": 0 },
    });
    assert.equal(guarded.ok, false);
    assert.match(guarded.warnings.join("\n"), /毛利未扣模型用量/);

    const root = join(LOCAL_TMP_ROOT, "doctor-ai");
    const dbPath = join(root, "doctor.db");
    rmSync(root, { recursive: true, force: true });
    const prevNode = process.env.NODE_ENV;
    const prevAllow = process.env.ALLOW_UNSIGNED_GENERIC;
    const store = new CommerceStore(dbPath);
    store.recordOrder({
      product: "opc-ai",
      orderId: "ord_ai",
      customerId: "cust_ai",
      grossMinor: 4900,
      feeMinor: 295,
    });
    store.close();

    const mem = new CommerceStore(":memory:");
    mem.recordOrder({
      product: "opc-ai",
      orderId: "ord_ai_http",
      customerId: "cust_ai",
      grossMinor: 1000,
    });
    const app = createCommerceServer({ store: mem, host: "127.0.0.1", port: 0 });
    const { url } = await app.start(0, "127.0.0.1");
    try {
      delete process.env.NODE_ENV;
      delete process.env.ALLOW_UNSIGNED_GENERIC;

      const byProduct = await fetch(`${url}/api/v1/doctor?aiProduct=opc-ai`);
      assert.equal(byProduct.status, 200);
      const byProductJson = (await byProduct.json()) as { ok: boolean; warnings: string[] };
      assert.equal(byProductJson.ok, false);
      assert.match(byProductJson.warnings.join("\n"), /毛利未扣模型用量/);

      const byProducts = await fetch(`${url}/api/v1/doctor?aiProducts=opc-ai`);
      const byProductsJson = (await byProducts.json()) as { ok: boolean; warnings: string[] };
      assert.equal(byProductsJson.ok, false);
      assert.match(byProductsJson.warnings.join("\n"), /毛利未扣模型用量/);

      const missing = await runSilent(["doctor", "--db", dbPath, "--ai-product", "opc-ai"]);
      assert.equal(missing.code, 1);
      assert.match(missing.out, /毛利未扣模型用量/);
      assert.equal((JSON.parse(missing.out) as { ok: boolean }).ok, false);

      const withCost = new CommerceStore(dbPath);
      withCost.recordCost({
        product: "opc-ai",
        category: "llm_tokens",
        amountMinor: 605,
      });
      withCost.close();

      const covered = await runSilent(["doctor", "--db", dbPath, "--ai-product", "opc-ai"]);
      assert.equal(covered.code, 0);

      process.env.NODE_ENV = "production";
      delete process.env.ALLOW_UNSIGNED_GENERIC;
      const prodOnly = await runSilent(["doctor", "--db", dbPath, "--ai-product", "opc-ai"]);
      assert.equal(prodOnly.code, 0);

      process.env.ALLOW_UNSIGNED_GENERIC = "1";
      const unsafe = await runSilent(["doctor", "--db", dbPath]);
      assert.equal(unsafe.code, 1);
      assert.equal((JSON.parse(unsafe.out) as { ok: boolean }).ok, false);
    } finally {
      if (prevNode === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNode;
      if (prevAllow === undefined) delete process.env.ALLOW_UNSIGNED_GENERIC;
      else process.env.ALLOW_UNSIGNED_GENERIC = prevAllow;
      await app.close();
      mem.close();
      rmSync(root, { recursive: true, force: true });
    }
  });
});
