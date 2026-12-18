import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  syncOrderToOpcOs,
  syncTracesToDataAnalysis,
  type SyncOrderToOpcOsResult,
} from "./bridge.ts";
import {
  isCommerceProvider,
  normalizeWebhookPayload,
  verifyWebhookSignature,
  type CommerceProvider,
} from "./providers.ts";
import {
  CommerceStore,
  TRACE_COLUMNS,
  type CostCategory,
  type OrderRecord,
} from "./store.ts";

export const SERVICE_NAME = "opc-commerce-kit" as const;
export const SERVICE_VERSION = "0.1.0" as const;
export const DEFAULT_HOST = "127.0.0.1" as const;
export const DEFAULT_PORT = 52331 as const;

const MAX_BODY_BYTES = 1_048_576; // 1 MiB
const LOCAL_CORS_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;

export interface CommerceServerOptions {
  store?: CommerceStore;
  dbPath?: string;
  host?: string;
  port?: number;
  webhookSecrets?: Partial<Record<CommerceProvider, string>>;
  allowUnsignedGeneric?: boolean;
  /** Paddle `ts` replay window. `0` disables it. Default 300, or `WEBHOOK_MAX_SKEW_SECONDS`. */
  maxSkewSeconds?: number;
  opcOsUrl?: string;
  opcOsToken?: string;
  opcOsTrialId?: string;
  dataAnalysisUrl?: string;
}

export interface CommerceServerInstance {
  server: Server;
  store: CommerceStore;
  start: (port?: number, host?: string) => Promise<{ host: string; port: number; url: string }>;
  close: () => Promise<void>;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Request body exceeds 1 MiB limit");
  }
}

async function readRawBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function parseJsonBody(raw: Buffer): Record<string, unknown> {
  if (raw.length === 0) {
    return {};
  }
  const parsed: unknown = JSON.parse(raw.toString("utf8"));
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("JSON body must be an object");
  }
  return parsed as Record<string, unknown>;
}

function applyCorsHeaders(req: IncomingMessage, res: ServerResponse): void {
  const origin = req.headers.origin;
  if (typeof origin === "string" && LOCAL_CORS_ORIGIN_RE.test(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, X-Signature, Paddle-Signature, Creem-Signature, X-Creem-Signature, X-Webhook-Signature",
    );
  }
}

function sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body, "utf8"),
  });
  res.end(body);
}

function firstHeader(
  req: IncomingMessage,
  ...names: string[]
): string | undefined {
  for (const name of names) {
    const val = req.headers[name.toLowerCase()];
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
    if (Array.isArray(val) && val.length > 0 && val[0]?.trim()) {
      return val[0].trim();
    }
  }
  return undefined;
}

function resolveWebhookSecret(
  provider: CommerceProvider,
  options?: CommerceServerOptions,
): string | undefined {
  const explicit = options?.webhookSecrets?.[provider];
  if (explicit !== undefined) {
    return explicit;
  }
  switch (provider) {
    case "lemonsqueezy":
      return process.env.LEMONSQUEEZY_WEBHOOK_SECRET;
    case "paddle":
      return process.env.PADDLE_WEBHOOK_SECRET;
    case "creem":
      return process.env.CREEM_WEBHOOK_SECRET;
    case "generic":
      return process.env.GENERIC_WEBHOOK_SECRET ?? process.env.WEBHOOK_SECRET;
  }
}

function resolveSignatureHeader(
  provider: CommerceProvider,
  req: IncomingMessage,
): string | undefined {
  switch (provider) {
    case "paddle":
      return firstHeader(req, "paddle-signature", "x-signature");
    case "creem":
      return firstHeader(req, "creem-signature", "x-creem-signature", "x-signature");
    case "lemonsqueezy":
      return firstHeader(req, "x-signature");
    case "generic":
      return firstHeader(req, "x-webhook-signature", "x-signature");
  }
}

function resolveWebhookMaxSkewSeconds(explicit: number | undefined): number | undefined {
  const normalize = (value: number): number | undefined => {
    if (!Number.isFinite(value)) return 300;
    if (value === 0) return undefined;
    return value;
  };
  if (explicit !== undefined) {
    return normalize(explicit);
  }
  const envRaw = process.env.WEBHOOK_MAX_SKEW_SECONDS;
  if (envRaw !== undefined && envRaw.trim() !== "") {
    const parsed = Number(envRaw.trim());
    if (Number.isFinite(parsed)) {
      return parsed === 0 ? undefined : parsed;
    }
  }
  return 300;
}

function pickBody(body: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(body, key)) {
      return body[key];
    }
  }
  return undefined;
}

export function createCommerceServer(options?: CommerceServerOptions): CommerceServerInstance {
  const ownsStore = !options?.store;
  const store =
    options?.store ??
    new CommerceStore({
      dbPath: options?.dbPath ?? process.env.OPC_COMMERCE_DB ?? "data/commerce.db",
    });

  const configuredHost = options?.host ?? process.env.HOST ?? DEFAULT_HOST;
  const configuredPort =
    options?.port ?? (process.env.PORT ? Number(process.env.PORT) : DEFAULT_PORT);

  const maybeAutoSyncOrder = async (
    order: OrderRecord,
    overrideTrialId?: string,
  ): Promise<SyncOrderToOpcOsResult | { ok: false; error: string } | null> => {
    const opcOsUrl = (options?.opcOsUrl ?? process.env.OPC_OS_URL ?? "").trim();
    if (!opcOsUrl) {
      return null;
    }
    const opcOsToken = options?.opcOsToken ?? process.env.OPC_OS_TOKEN ?? "";
    const trialId = (
      overrideTrialId ??
      options?.opcOsTrialId ??
      process.env.OPC_OS_TRIAL_ID ??
      ""
    ).trim();

    try {
      return await syncOrderToOpcOs(order, {
        opcOsUrl,
        opcOsToken,
        ...(trialId ? { trialId } : {}),
      });
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  };

  const server = createServer(async (req, res) => {
    applyCorsHeaders(req, res);

    const method = (req.method ?? "GET").toUpperCase();
    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
    const pathname = parsedUrl.pathname.replace(/\/+$/, "") || "/";
    const productFilter = parsedUrl.searchParams.get("product") ?? undefined;

    try {
      // GET /api/health
      if (method === "GET" && pathname === "/api/health") {
        const { keyId, publicKeyPem } = store.getPublicKey();
        sendJson(res, 200, {
          ok: true,
          service: SERVICE_NAME,
          version: SERVICE_VERSION,
          keyId,
          publicKeyPem,
          stats: store.summary(),
        });
        return;
      }

      // GET /api/v1/public-key
      if (method === "GET" && pathname === "/api/v1/public-key") {
        sendJson(res, 200, store.getPublicKey());
        return;
      }

      // GET /api/v1/summary
      if (method === "GET" && pathname === "/api/v1/summary") {
        sendJson(res, 200, store.summary(productFilter));
        return;
      }

      // GET /api/v1/orders
      if (method === "GET" && pathname === "/api/v1/orders") {
        sendJson(res, 200, { orders: store.listOrders(productFilter) });
        return;
      }

      // POST /api/v1/orders
      if (method === "POST" && pathname === "/api/v1/orders") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const { order, license, created } = store.recordOrder({
          product: String(body.product ?? ""),
          orderId: String(body.orderId ?? ""),
          provider: typeof body.provider === "string" ? body.provider : undefined,
          plan: typeof body.plan === "string" ? body.plan : undefined,
          customerId: String(body.customerId ?? ""),
          currency: typeof body.currency === "string" ? body.currency : undefined,
          grossMinor: Number(body.grossMinor),
          feeMinor: body.feeMinor !== undefined ? Number(body.feeMinor) : undefined,
          features: Array.isArray(body.features)
            ? body.features.map((f) => String(f))
            : undefined,
          maxDevices: body.maxDevices !== undefined ? Number(body.maxDevices) : undefined,
          expiresAt:
            body.expiresAt === null
              ? null
              : typeof body.expiresAt === "string"
                ? body.expiresAt
                : undefined,
          at: typeof body.at === "string" ? body.at : undefined,
          reference: typeof body.reference === "string" ? body.reference : undefined,
        });

        const trialId = typeof body.trialId === "string" ? body.trialId : undefined;
        const sync = await maybeAutoSyncOrder(order, trialId);

        sendJson(res, created ? 201 : 200, { order, license, created, sync });
        return;
      }

      // POST /api/v1/webhooks/:provider (and /api/v1/webhooks/generic/sandbox)
      if (method === "POST" && pathname.startsWith("/api/v1/webhooks/")) {
        const suffix = pathname.slice("/api/v1/webhooks/".length);
        const isGenericSandbox = suffix === "generic/sandbox";
        const providerRaw = isGenericSandbox ? "generic" : suffix;

        if (!isCommerceProvider(providerRaw)) {
          sendJson(res, 400, { error: "unsupported_provider", provider: providerRaw });
          return;
        }

        const rawBody = await readRawBody(req);
        const secret = resolveWebhookSecret(providerRaw, options);
        const sigHeader = resolveSignatureHeader(providerRaw, req);
        const allowUnsignedGeneric =
          isGenericSandbox ||
          options?.allowUnsignedGeneric === true ||
          process.env.ALLOW_UNSIGNED_GENERIC === "1";

        const maxSkewSeconds = resolveWebhookMaxSkewSeconds(options?.maxSkewSeconds);
        const verified = verifyWebhookSignature(providerRaw, rawBody, sigHeader, secret, {
          allowUnsignedGeneric,
          ...(maxSkewSeconds !== undefined ? { maxSkewSeconds } : {}),
        });
        if (!verified) {
          const missingGenericSecret =
            providerRaw === "generic" && (!secret || secret.trim().length === 0) && !allowUnsignedGeneric;
          sendJson(res, 401, {
            error: missingGenericSecret
              ? "missing_webhook_secret_set_ALLOW_UNSIGNED_GENERIC_or_use_sandbox"
              : "invalid_webhook_signature",
            provider: providerRaw,
          });
          return;
        }

        const payload = parseJsonBody(rawBody);
        const normalized = normalizeWebhookPayload(providerRaw, payload);
        const eventId = normalized.eventId.trim() || normalized.reference;
        const bodySha256 = createHash("sha256").update(rawBody).digest("hex");
        const claim = store.claimWebhookEvent({
          provider: providerRaw,
          eventId,
          bodySha256,
        });
        if (claim === "duplicate") {
          sendJson(res, 200, {
            ok: true,
            duplicate: true,
            kind: normalized.kind,
            provider: providerRaw,
            eventId,
          });
          return;
        }
        if (claim === "conflict") {
          sendJson(res, 409, {
            ok: false,
            error: "event_id_conflict",
            provider: providerRaw,
            eventId,
          });
          return;
        }

        try {
          if (normalized.kind === "order") {
            const { order, license, created } = store.recordOrder(normalized);
            const sync = await maybeAutoSyncOrder(order);
            sendJson(res, 200, {
              ok: true,
              kind: "order",
              created,
              order,
              license,
              sync,
            });
            return;
          }

          const { refund, license, created } = store.recordRefund(normalized);
          sendJson(res, 200, {
            ok: true,
            kind: "refund",
            created,
            refund,
            license,
          });
          return;
        } catch (err) {
          store.releaseWebhookEvent(providerRaw, eventId);
          throw err;
        }
      }

      // GET /api/v1/refunds
      if (method === "GET" && pathname === "/api/v1/refunds") {
        sendJson(res, 200, { refunds: store.listRefunds(productFilter) });
        return;
      }

      // POST /api/v1/refunds
      if (method === "POST" && pathname === "/api/v1/refunds") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const { refund, license, created } = store.recordRefund({
          product: typeof body.product === "string" ? body.product : undefined,
          refundId: typeof body.refundId === "string" ? body.refundId : undefined,
          orderId: String(body.orderId ?? ""),
          provider: typeof body.provider === "string" ? body.provider : undefined,
          customerId: typeof body.customerId === "string" ? body.customerId : undefined,
          currency: typeof body.currency === "string" ? body.currency : undefined,
          amountMinor: body.amountMinor !== undefined ? Number(body.amountMinor) : undefined,
          reason: typeof body.reason === "string" ? body.reason : undefined,
          at: typeof body.at === "string" ? body.at : undefined,
          reference: typeof body.reference === "string" ? body.reference : undefined,
        });
        sendJson(res, created ? 201 : 200, { refund, license, created });
        return;
      }

      // GET /api/v1/costs
      if (method === "GET" && pathname === "/api/v1/costs") {
        sendJson(res, 200, { costs: store.listCosts(productFilter) });
        return;
      }

      // POST /api/v1/costs
      if (method === "POST" && pathname === "/api/v1/costs") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const { cost, created } = store.recordCost({
          costId: typeof body.costId === "string" ? body.costId : undefined,
          product: String(body.product ?? ""),
          category: String(body.category ?? "") as CostCategory,
          currency: typeof body.currency === "string" ? body.currency : undefined,
          amountMinor: Number(body.amountMinor),
          note: typeof body.note === "string" ? body.note : undefined,
          at: typeof body.at === "string" ? body.at : undefined,
          reference: typeof body.reference === "string" ? body.reference : undefined,
          model: pickBody(body, "model") as string | null | undefined,
          cached_input_tokens: pickBody(body, "cached_input_tokens", "cachedInputTokens") as
            | number
            | null
            | undefined,
          uncached_input_tokens: pickBody(body, "uncached_input_tokens", "uncachedInputTokens") as
            | number
            | null
            | undefined,
          output_tokens: pickBody(body, "output_tokens", "outputTokens") as number | null | undefined,
          reasoning_tokens: pickBody(body, "reasoning_tokens", "reasoningTokens") as
            | number
            | null
            | undefined,
          cache_hit_ratio: pickBody(body, "cache_hit_ratio", "cacheHitRatio") as
            | number
            | null
            | undefined,
          outcome: pickBody(body, "outcome") as string | null | undefined,
          source: pickBody(body, "source") as string | null | undefined,
        });
        sendJson(res, created ? 201 : 200, { cost, created });
        return;
      }

      // GET /api/v1/licenses
      if (method === "GET" && pathname === "/api/v1/licenses") {
        sendJson(res, 200, { licenses: store.listLicenses(productFilter) });
        return;
      }

      // POST /api/v1/licenses/issue
      if (method === "POST" && pathname === "/api/v1/licenses/issue") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const license = store.issueManualLicense({
          licenseId: typeof body.licenseId === "string" ? body.licenseId : undefined,
          product: String(body.product ?? ""),
          plan: typeof body.plan === "string" ? body.plan : undefined,
          customerId: String(body.customerId ?? ""),
          orderId: typeof body.orderId === "string" ? body.orderId : undefined,
          features: Array.isArray(body.features)
            ? body.features.map((f) => String(f))
            : undefined,
          maxDevices: body.maxDevices !== undefined ? Number(body.maxDevices) : undefined,
          issuedAt: typeof body.issuedAt === "string" ? body.issuedAt : undefined,
          expiresAt:
            body.expiresAt === null
              ? null
              : typeof body.expiresAt === "string"
                ? body.expiresAt
                : undefined,
        });
        sendJson(res, 201, { license });
        return;
      }

      // POST /api/v1/licenses/verify
      if (method === "POST" && pathname === "/api/v1/licenses/verify") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const token = String(body.token ?? body.licenseKey ?? "");
        const verification = store.verifyLicense(token, {
          ...(typeof body.product === "string" ? { product: body.product } : {}),
          ...(typeof body.requiredFeature === "string"
            ? { requiredFeature: body.requiredFeature }
            : {}),
          ...(typeof body.now === "string" ? { now: body.now } : {}),
        });
        sendJson(res, 200, verification);
        return;
      }

      // POST /api/v1/licenses/activate
      if (method === "POST" && pathname === "/api/v1/licenses/activate") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const result = store.activateDevice({
          licenseKey: String(body.licenseKey ?? body.token ?? ""),
          deviceId: String(body.deviceId ?? ""),
          deviceName: typeof body.deviceName === "string" ? body.deviceName : undefined,
          now: typeof body.now === "string" ? body.now : undefined,
        });

        let status = 200;
        if (!result.ok) {
          if (result.reason === "seat_limit_exceeded") status = 409;
          else if (result.reason === "license_revoked" || result.reason === "license_expired")
            status = 403;
          else if (result.reason === "license_not_found") status = 404;
          else status = 400;
        }
        sendJson(res, status, result);
        return;
      }

      // POST /api/v1/licenses/deactivate
      if (method === "POST" && pathname === "/api/v1/licenses/deactivate") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const result = store.deactivateDevice({
          licenseKey: String(body.licenseKey ?? body.token ?? ""),
          deviceId: String(body.deviceId ?? ""),
        });

        let status = 200;
        if (!result.ok) {
          status = result.reason === "license_not_found" ? 404 : 400;
        }
        sendJson(res, status, result);
        return;
      }

      // POST /api/v1/licenses/revoke
      if (method === "POST" && pathname === "/api/v1/licenses/revoke") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const result = store.revokeLicense({
          licenseId: String(body.licenseId ?? ""),
          reason: typeof body.reason === "string" ? body.reason : undefined,
        });

        let status = 200;
        if (!result.ok) {
          status = result.reason === "license_not_found" ? 404 : 400;
        }
        sendJson(res, status, result);
        return;
      }

      // GET /api/v1/export/traces
      if (method === "GET" && pathname === "/api/v1/export/traces") {
        const records = store.exportTraces(productFilter);
        sendJson(res, 200, {
          columns: TRACE_COLUMNS,
          count: records.length,
          records,
        });
        return;
      }

      // POST /api/v1/sync/opc-os
      if (method === "POST" && pathname === "/api/v1/sync/opc-os") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const opcOsUrl = String(
          body.opcOsUrl ?? options?.opcOsUrl ?? process.env.OPC_OS_URL ?? "",
        ).trim();
        if (!opcOsUrl) {
          sendJson(res, 400, { error: "missing_opc_os_url" });
          return;
        }
        const opcOsToken = String(
          body.opcOsToken ?? options?.opcOsToken ?? process.env.OPC_OS_TOKEN ?? "",
        );
        const trialId = String(
          body.trialId ?? options?.opcOsTrialId ?? process.env.OPC_OS_TRIAL_ID ?? "",
        ).trim();
        const filterProduct =
          typeof body.product === "string" && body.product.trim()
            ? body.product.trim()
            : productFilter;

        const orders = store.listOrders(filterProduct);
        const results: SyncOrderToOpcOsResult[] = [];
        for (const order of orders) {
          const outcome = await syncOrderToOpcOs(order, {
            opcOsUrl,
            opcOsToken,
            ...(trialId ? { trialId } : {}),
          });
          results.push(outcome);
        }

        const allOk = results.every((r) => r.ok);
        sendJson(res, allOk ? 200 : 502, {
          ok: allOk,
          syncedCount: results.length,
          results,
        });
        return;
      }

      // POST /api/v1/sync/data-analysis
      if (method === "POST" && pathname === "/api/v1/sync/data-analysis") {
        const raw = await readRawBody(req);
        const body = parseJsonBody(raw);
        const dataAnalysisUrl = String(
          body.dataAnalysisUrl ?? options?.dataAnalysisUrl ?? process.env.DATA_ANALYSIS_URL ?? "",
        ).trim();
        if (!dataAnalysisUrl) {
          sendJson(res, 400, { error: "missing_data_analysis_url" });
          return;
        }
        const sessionId = typeof body.sessionId === "string" ? body.sessionId : undefined;
        const datasetName = typeof body.datasetName === "string" ? body.datasetName : undefined;
        const filterProduct =
          typeof body.product === "string" && body.product.trim()
            ? body.product.trim()
            : productFilter;

        const records = store.exportTraces(filterProduct);
        const syncResult = await syncTracesToDataAnalysis(records, {
          dataAnalysisUrl,
          ...(sessionId ? { sessionId } : {}),
          ...(datasetName ? { datasetName } : {}),
        });

        sendJson(res, syncResult.ok ? 200 : 502, syncResult);
        return;
      }

      if (method === "GET" && pathname === "/api/v1/doctor") {
        const report = store.buildDoctor({
          ...(options?.dbPath ? { dbPath: options.dbPath } : {}),
          nodeEnv: process.env.NODE_ENV,
          allowUnsignedGeneric: process.env.ALLOW_UNSIGNED_GENERIC,
          aiProduct: parsedUrl.searchParams.getAll("aiProduct"),
          aiProducts: parsedUrl.searchParams.getAll("aiProducts"),
        });
        sendJson(res, 200, report);
        return;
      }

      sendJson(res, 404, { error: "not_found", path: pathname });
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        sendJson(res, 413, { error: "payload_too_large", message: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: "bad_request", message });
    }
  });

  const start = (
    portOverride?: number,
    hostOverride?: string,
  ): Promise<{ host: string; port: number; url: string }> => {
    const listenHost = hostOverride ?? configuredHost;
    const listenPort = portOverride ?? configuredPort;
    return new Promise((resolvePromise, rejectPromise) => {
      const onError = (err: Error) => {
        server.off("listening", onListening);
        rejectPromise(err);
      };
      const onListening = () => {
        server.off("error", onError);
        const addr = server.address() as AddressInfo | null;
        const actualPort = addr ? addr.port : listenPort;
        const actualHost = addr?.address || listenHost;
        resolvePromise({
          host: actualHost,
          port: actualPort,
          url: `http://${listenHost}:${actualPort}`,
        });
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(listenPort, listenHost);
    });
  };

  const close = (): Promise<void> => {
    return new Promise((resolvePromise, rejectPromise) => {
      if (!server.listening) {
        if (ownsStore) {
          store.close();
        }
        resolvePromise();
        return;
      }
      server.close((err) => {
        if (ownsStore) {
          store.close();
        }
        if (err) {
          rejectPromise(err);
          return;
        }
        resolvePromise();
      });
    });
  };

  return {
    server,
    store,
    start,
    close,
  };
}
