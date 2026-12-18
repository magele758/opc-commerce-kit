import { createHmac, timingSafeEqual } from "node:crypto";

export const COMMERCE_PROVIDERS = ["lemonsqueezy", "paddle", "creem", "generic"] as const;
export type CommerceProvider = (typeof COMMERCE_PROVIDERS)[number];

export interface NormalizedOrderWebhook {
  kind: "order";
  provider: string;
  orderId: string;
  product: string;
  plan: string;
  customerId: string;
  currency: string;
  grossMinor: number;
  feeMinor: number;
  features: string[];
  maxDevices: number;
  expiresAt: string | null;
  at: string;
  reference: string;
  /** Provider event id, Paddle `event_id`, or the normalized reference. */
  eventId: string;
}

export interface NormalizedRefundWebhook {
  kind: "refund";
  provider: string;
  refundId: string;
  orderId: string;
  product: string;
  customerId: string;
  currency: string;
  amountMinor: number;
  reason: string;
  at: string;
  reference: string;
  /** Provider event id, Paddle `event_id`, or the normalized reference. */
  eventId: string;
}

export type NormalizedWebhookEvent = NormalizedOrderWebhook | NormalizedRefundWebhook;

type WebhookDraft =
  | Omit<NormalizedOrderWebhook, "eventId">
  | Omit<NormalizedRefundWebhook, "eventId">;

export interface VerifyWebhookOptions {
  allowUnsignedGeneric?: boolean;
  maxSkewSeconds?: number;
  nowMs?: number;
}

const HEX_SHA256_RE = /^[0-9a-fA-F]{64}$/;

export function isCommerceProvider(value: string): value is CommerceProvider {
  return (COMMERCE_PROVIDERS as readonly string[]).includes(value);
}

function constantTimeHexEqual(candidateHex: string, expectedHex: string): boolean {
  const cleanCandidate = candidateHex.trim().replace(/^sha256=/i, "");
  if (!HEX_SHA256_RE.test(cleanCandidate) || !HEX_SHA256_RE.test(expectedHex)) {
    return false;
  }
  const a = Buffer.from(cleanCandidate.toLowerCase(), "hex");
  const b = Buffer.from(expectedHex.toLowerCase(), "hex");
  if (a.length !== b.length || a.length !== 32) {
    return false;
  }
  return timingSafeEqual(a, b);
}

/**
 * Verifies MoR webhook HMAC-SHA256 signatures in constant time.
 * - `lemonsqueezy`: hex HMAC-SHA256 of rawBody (`X-Signature`)
 * - `paddle`: `ts=<unix>;h1=<hex>` HMAC-SHA256 of `${ts}:${rawBody}` (`Paddle-Signature`)
 * - `creem`: hex HMAC-SHA256 of rawBody (`creem-signature` / `X-Signature`)
 * - `generic`: hex HMAC-SHA256 of rawBody, or explicit local dev unsigned mode when
 *   `secret` is empty AND (`options.allowUnsignedGeneric === true` or `ALLOW_UNSIGNED_GENERIC=1`).
 */
export function verifyWebhookSignature(
  provider: CommerceProvider | string,
  rawBody: string | Buffer,
  signatureHeader: string | undefined | null,
  secret: string | undefined | null,
  options?: VerifyWebhookOptions,
): boolean {
  const normalizedProvider = provider.trim().toLowerCase();
  if (!isCommerceProvider(normalizedProvider)) {
    return false;
  }

  const cleanSecret = typeof secret === "string" ? secret.trim() : "";
  if (!cleanSecret) {
    if (normalizedProvider === "generic") {
      const allowUnsigned =
        options?.allowUnsignedGeneric === true || process.env.ALLOW_UNSIGNED_GENERIC === "1";
      return allowUnsigned;
    }
    return false;
  }

  if (typeof signatureHeader !== "string" || signatureHeader.trim().length === 0) {
    return false;
  }

  const bodyBuffer = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, "utf8");

  if (normalizedProvider === "paddle") {
    const parts = signatureHeader.split(";");
    let ts: string | null = null;
    const h1Candidates: string[] = [];

    for (const part of parts) {
      const eqIdx = part.indexOf("=");
      if (eqIdx <= 0) continue;
      const key = part.slice(0, eqIdx).trim();
      const val = part.slice(eqIdx + 1).trim();
      if (key === "ts" && val) {
        ts = val;
      } else if (key === "h1" && val) {
        h1Candidates.push(val);
      }
    }

    if (!ts || !/^\d+$/.test(ts) || h1Candidates.length === 0) {
      return false;
    }

    if (options?.maxSkewSeconds !== undefined) {
      const tsSeconds = Number(ts);
      const nowSeconds = Math.floor((options.nowMs ?? Date.now()) / 1000);
      if (Math.abs(nowSeconds - tsSeconds) > options.maxSkewSeconds) {
        return false;
      }
    }

    const signedPayload = Buffer.concat([Buffer.from(`${ts}:`, "utf8"), bodyBuffer]);
    const expectedHex = createHmac("sha256", cleanSecret).update(signedPayload).digest("hex");

    let matched = false;
    for (const candidate of h1Candidates) {
      if (constantTimeHexEqual(candidate, expectedHex)) {
        matched = true;
      }
    }
    return matched;
  }

  // lemonsqueezy, creem, generic: hex HMAC-SHA256 over rawBody
  const expectedHex = createHmac("sha256", cleanSecret).update(bodyBuffer).digest("hex");
  return constantTimeHexEqual(signatureHeader, expectedHex);
}

/**
 * Helper to generate valid provider webhook signature headers (for tests & local simulation).
 */
export function computeWebhookSignature(
  provider: CommerceProvider,
  rawBody: string | Buffer,
  secret: string,
  options?: { timestampSeconds?: number | string },
): string {
  const bodyBuffer = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, "utf8");
  if (provider === "paddle") {
    const ts = String(options?.timestampSeconds ?? Math.floor(Date.now() / 1000));
    const h1 = createHmac("sha256", secret)
      .update(Buffer.concat([Buffer.from(`${ts}:`, "utf8"), bodyBuffer]))
      .digest("hex");
    return `ts=${ts};h1=${h1}`;
  }
  return createHmac("sha256", secret).update(bodyBuffer).digest("hex");
}

type JsonRecord = Record<string, unknown>;

function asObject(val: unknown): JsonRecord {
  if (val !== null && typeof val === "object" && !Array.isArray(val)) {
    return val as JsonRecord;
  }
  return {};
}

function firstString(...candidates: unknown[]): string | undefined {
  for (const c of candidates) {
    if (typeof c === "string" && c.trim().length > 0) {
      return c.trim();
    }
    if (typeof c === "number" && Number.isFinite(c)) {
      return String(c);
    }
  }
  return undefined;
}

function firstInteger(...candidates: unknown[]): number | undefined {
  for (const c of candidates) {
    if (typeof c === "number" && Number.isFinite(c)) {
      return Math.round(c);
    }
    if (typeof c === "string" && c.trim().length > 0) {
      const parsed = Number(c.trim());
      if (Number.isFinite(parsed)) {
        return Math.round(parsed);
      }
    }
  }
  return undefined;
}

function parseFeatures(...candidates: unknown[]): string[] {
  for (const c of candidates) {
    if (Array.isArray(c)) {
      return c
        .filter((x) => typeof x === "string" || typeof x === "number")
        .map((x) => String(x).trim())
        .filter(Boolean);
    }
    if (typeof c === "string" && c.trim().length > 0) {
      const trimmed = c.trim();
      if (trimmed.startsWith("[")) {
        try {
          const arr = JSON.parse(trimmed);
          if (Array.isArray(arr)) {
            return arr.map((x) => String(x).trim()).filter(Boolean);
          }
        } catch {
          // treat as CSV below
        }
      }
      return trimmed
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
    }
  }
  return [];
}

function parseTimestamp(...candidates: unknown[]): string {
  for (const c of candidates) {
    if (typeof c === "number" && Number.isFinite(c)) {
      const ms = c < 1e12 ? c * 1000 : c;
      const d = new Date(ms);
      if (!Number.isNaN(d.getTime())) {
        return d.toISOString();
      }
    }
    if (typeof c === "string" && c.trim().length > 0) {
      const trimmed = c.trim();
      if (/^\d+$/.test(trimmed)) {
        const num = Number(trimmed);
        const ms = num < 1e12 ? num * 1000 : num;
        const d = new Date(ms);
        if (!Number.isNaN(d.getTime())) {
          return d.toISOString();
        }
      }
      const parsed = Date.parse(trimmed);
      if (!Number.isNaN(parsed)) {
        return new Date(parsed).toISOString();
      }
    }
  }
  return new Date().toISOString();
}

function parseOptionalExpiresAt(...candidates: unknown[]): string | null {
  for (const c of candidates) {
    if (c === null) return null;
    if (typeof c === "string" && c.trim().length > 0) {
      const parsed = Date.parse(c.trim());
      if (!Number.isNaN(parsed)) {
        return new Date(parsed).toISOString();
      }
    }
    if (typeof c === "number" && Number.isFinite(c) && c > 0) {
      const ms = c < 1e12 ? c * 1000 : c;
      return new Date(ms).toISOString();
    }
  }
  return null;
}

function slugifyProduct(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function normalizeLemonSqueezy(root: JsonRecord): WebhookDraft {
  const meta = asObject(root.meta);
  const custom = asObject(meta.custom_data ?? root.custom_data);
  const data = asObject(root.data);
  const attrs = asObject(data.attributes);
  const firstItem = asObject(attrs.first_order_item);
  const urls = asObject(attrs.urls);

  const eventName = (firstString(meta.event_name, root.event_name, root.type) ?? "order_created").toLowerCase();
  const isRefund =
    eventName.includes("refund") ||
    firstString(attrs.status)?.toLowerCase() === "refunded" ||
    root.kind === "refund";

  const orderId = firstString(
    custom.order_id,
    custom.orderId,
    attrs.order_id,
    data.id,
    attrs.order_number,
    root.orderId,
    root.order_id,
  );
  if (!orderId) {
    throw new Error("Lemon Squeezy webhook missing orderId");
  }

  const rawProduct = firstString(
    custom.product,
    firstItem.product_name,
    attrs.product_name,
    root.product,
  );
  if (!rawProduct) {
    throw new Error("Lemon Squeezy webhook missing product");
  }
  const product = custom.product ? String(custom.product).trim() : slugifyProduct(rawProduct);

  const customerId = firstString(
    custom.customer_id,
    custom.customerId,
    attrs.customer_id,
    attrs.user_email,
    root.customerId,
    root.customer_id,
  );
  if (!customerId) {
    throw new Error("Lemon Squeezy webhook missing customerId");
  }

  const currency = (firstString(attrs.currency, root.currency) ?? "USD").toUpperCase();
  const at = parseTimestamp(attrs.updated_at, attrs.created_at, root.at);
  const reference =
    firstString(urls.receipt, root.reference) ?? `lemonsqueezy:${eventName}:${orderId}`;

  if (isRefund) {
    const refundId =
      firstString(root.refundId, root.refund_id, custom.refund_id) ?? `ls_rfnd_${orderId}`;
    const amountMinor = firstInteger(
      attrs.refunded_amount,
      attrs.total,
      root.amountMinor,
      root.amount_minor,
    );
    if (amountMinor === undefined || amountMinor < 0) {
      throw new Error("Lemon Squeezy refund webhook missing amountMinor");
    }
    return {
      kind: "refund",
      provider: "lemonsqueezy",
      refundId,
      orderId,
      product,
      customerId,
      currency,
      amountMinor,
      reason: firstString(attrs.refund_reason, custom.reason, root.reason) ?? "refunded",
      at,
      reference,
    };
  }

  const grossMinor = firstInteger(attrs.total, attrs.subtotal, root.grossMinor, root.gross_minor);
  if (grossMinor === undefined || grossMinor < 0) {
    throw new Error("Lemon Squeezy order webhook missing grossMinor");
  }
  const feeMinor = Math.max(
    0,
    firstInteger(attrs.fee, attrs.platform_fee, custom.fee_minor, root.feeMinor) ?? 0,
  );
  const plan =
    firstString(custom.plan, firstItem.variant_name, attrs.variant_name, root.plan) ?? "standard";
  const features = parseFeatures(custom.features, root.features);
  const maxDevices = Math.max(
    1,
    firstInteger(custom.max_devices, custom.maxDevices, root.maxDevices) ?? 1,
  );
  const expiresAt = parseOptionalExpiresAt(
    custom.expires_at,
    custom.expiresAt,
    attrs.renews_at,
    attrs.ends_at,
    root.expiresAt,
  );

  return {
    kind: "order",
    provider: "lemonsqueezy",
    orderId,
    product,
    plan,
    customerId,
    currency,
    grossMinor,
    feeMinor,
    features,
    maxDevices,
    expiresAt,
    at,
    reference,
  };
}

function normalizePaddle(root: JsonRecord): WebhookDraft {
  const data = asObject(root.data);
  const custom = asObject(data.custom_data ?? root.custom_data);
  const details = asObject(data.details);
  const detailsTotals = asObject(details.totals);
  const totals = asObject(data.totals);
  const lineItems = Array.isArray(details.line_items) ? details.line_items : [];
  const firstLine = lineItems.length > 0 ? asObject(lineItems[0]) : {};
  const lineProduct = asObject(firstLine.product);
  const linePrice = asObject(firstLine.price);

  const eventType = (
    firstString(root.event_type, root.eventType, root.type) ?? "transaction.completed"
  ).toLowerCase();
  const action = firstString(data.action)?.toLowerCase();
  const isRefund =
    eventType.includes("refund") ||
    (eventType.startsWith("adjustment.") && (action === "refund" || action === "chargeback")) ||
    root.kind === "refund";

  const rawProduct = firstString(
    custom.product,
    lineProduct.name,
    data.product,
    root.product,
  );
  if (!rawProduct) {
    throw new Error("Paddle webhook missing product");
  }
  const product = custom.product ? String(custom.product).trim() : slugifyProduct(rawProduct);

  const customerId = firstString(
    custom.customer_id,
    custom.customerId,
    data.customer_id,
    root.customerId,
    root.customer_id,
  );
  if (!customerId) {
    throw new Error("Paddle webhook missing customerId");
  }

  const currency = (
    firstString(
      data.currency_code,
      detailsTotals.currency_code,
      totals.currency_code,
      root.currency,
    ) ?? "USD"
  ).toUpperCase();
  const at = parseTimestamp(root.occurred_at, data.updated_at, data.created_at, root.at);

  if (isRefund) {
    const orderId = firstString(
      data.transaction_id,
      custom.order_id,
      custom.orderId,
      root.orderId,
      root.order_id,
      data.id,
    );
    if (!orderId) {
      throw new Error("Paddle refund webhook missing orderId");
    }
    const refundId =
      firstString(root.refundId, root.refund_id, data.id !== orderId ? data.id : undefined) ??
      `pdl_rfnd_${orderId}`;
    const amountMinor = firstInteger(
      totals.total,
      detailsTotals.total,
      data.amount,
      root.amountMinor,
      root.amount_minor,
    );
    if (amountMinor === undefined || amountMinor < 0) {
      throw new Error("Paddle refund webhook missing amountMinor");
    }
    const reference =
      firstString(root.reference, root.event_id) ?? `paddle:${eventType}:${refundId}`;
    return {
      kind: "refund",
      provider: "paddle",
      refundId,
      orderId,
      product,
      customerId,
      currency,
      amountMinor,
      reason: firstString(data.reason, custom.reason, root.reason) ?? "refunded",
      at,
      reference,
    };
  }

  const orderId = firstString(data.id, custom.order_id, custom.orderId, root.orderId, root.order_id);
  if (!orderId) {
    throw new Error("Paddle order webhook missing orderId");
  }
  const grossMinor = firstInteger(
    detailsTotals.grand_total,
    detailsTotals.total,
    totals.grand_total,
    totals.total,
    data.amount,
    root.grossMinor,
    root.gross_minor,
  );
  if (grossMinor === undefined || grossMinor < 0) {
    throw new Error("Paddle order webhook missing grossMinor");
  }
  const feeMinor = Math.max(
    0,
    firstInteger(detailsTotals.fee, totals.fee, custom.fee_minor, root.feeMinor) ?? 0,
  );
  const plan =
    firstString(custom.plan, linePrice.name, linePrice.description, root.plan) ?? "standard";
  const features = parseFeatures(custom.features, root.features);
  const maxDevices = Math.max(
    1,
    firstInteger(custom.max_devices, custom.maxDevices, root.maxDevices) ?? 1,
  );
  const billingPeriod = asObject(data.billing_period);
  const expiresAt = parseOptionalExpiresAt(
    custom.expires_at,
    custom.expiresAt,
    billingPeriod.ends_at,
    root.expiresAt,
  );
  const reference = firstString(root.reference, root.event_id) ?? `paddle:${eventType}:${orderId}`;

  return {
    kind: "order",
    provider: "paddle",
    orderId,
    product,
    plan,
    customerId,
    currency,
    grossMinor,
    feeMinor,
    features,
    maxDevices,
    expiresAt,
    at,
    reference,
  };
}

function normalizeCreem(root: JsonRecord): WebhookDraft {
  const obj = asObject(root.object ?? root.data);
  const orderObj = asObject(obj.order);
  const productObj = asObject(obj.product);
  const customerObj = asObject(obj.customer);
  const metadata = asObject(obj.metadata ?? root.metadata ?? root.custom_data);

  const eventType = (
    firstString(root.eventType, root.event_type, root.type) ?? "checkout.completed"
  ).toLowerCase();
  const isRefund =
    eventType.includes("refund") ||
    firstString(orderObj.status, obj.status)?.toLowerCase() === "refunded" ||
    root.kind === "refund";

  const rawProduct = firstString(
    metadata.product,
    productObj.slug,
    productObj.name,
    orderObj.product,
    obj.product,
    root.product,
  );
  if (!rawProduct) {
    throw new Error("Creem webhook missing product");
  }
  const product = metadata.product ? String(metadata.product).trim() : slugifyProduct(rawProduct);

  const customerId = firstString(
    metadata.customer_id,
    metadata.customerId,
    customerObj.id,
    customerObj.email,
    obj.customer_id,
    root.customerId,
    root.customer_id,
  );
  if (!customerId) {
    throw new Error("Creem webhook missing customerId");
  }

  const currency = (
    firstString(orderObj.currency, obj.currency, metadata.currency, root.currency) ?? "USD"
  ).toUpperCase();
  const at = parseTimestamp(root.created_at, obj.created_at, orderObj.created_at, root.at);

  if (isRefund) {
    const orderId = firstString(
      orderObj.id,
      obj.order_id,
      obj.orderId,
      metadata.order_id,
      root.orderId,
      root.order_id,
      obj.id,
    );
    if (!orderId) {
      throw new Error("Creem refund webhook missing orderId");
    }
    const refundId =
      firstString(root.refundId, root.refund_id, obj.refund_id, obj.id !== orderId ? obj.id : undefined) ??
      `creem_rfnd_${orderId}`;
    const amountMinor = firstInteger(
      obj.refund_amount,
      obj.amount,
      orderObj.amount,
      root.amountMinor,
      root.amount_minor,
    );
    if (amountMinor === undefined || amountMinor < 0) {
      throw new Error("Creem refund webhook missing amountMinor");
    }
    const reference = firstString(root.reference, root.id) ?? `creem:${eventType}:${refundId}`;
    return {
      kind: "refund",
      provider: "creem",
      refundId,
      orderId,
      product,
      customerId,
      currency,
      amountMinor,
      reason: firstString(obj.reason, metadata.reason, root.reason) ?? "refunded",
      at,
      reference,
    };
  }

  const orderId = firstString(
    orderObj.id,
    obj.order_id,
    obj.orderId,
    obj.id,
    root.orderId,
    root.order_id,
  );
  if (!orderId) {
    throw new Error("Creem order webhook missing orderId");
  }
  const grossMinor = firstInteger(
    orderObj.amount,
    orderObj.total,
    obj.amount,
    obj.total,
    root.grossMinor,
    root.gross_minor,
  );
  if (grossMinor === undefined || grossMinor < 0) {
    throw new Error("Creem order webhook missing grossMinor");
  }
  const feeMinor = Math.max(
    0,
    firstInteger(orderObj.fee, obj.fee, metadata.fee_minor, root.feeMinor, root.fee_minor) ?? 0,
  );
  const plan =
    firstString(metadata.plan, productObj.plan, orderObj.plan, obj.plan, root.plan) ?? "standard";
  const features = parseFeatures(metadata.features, obj.features, root.features);
  const maxDevices = Math.max(
    1,
    firstInteger(metadata.max_devices, metadata.maxDevices, obj.maxDevices, root.maxDevices) ?? 1,
  );
  const expiresAt = parseOptionalExpiresAt(
    metadata.expires_at,
    metadata.expiresAt,
    obj.expires_at,
    obj.current_period_end_date,
    root.expiresAt,
  );
  const reference = firstString(root.reference, root.id) ?? `creem:${eventType}:${orderId}`;

  return {
    kind: "order",
    provider: "creem",
    orderId,
    product,
    plan,
    customerId,
    currency,
    grossMinor,
    feeMinor,
    features,
    maxDevices,
    expiresAt,
    at,
    reference,
  };
}

function normalizeGeneric(root: JsonRecord): WebhookDraft {
  const data = asObject(root.data);
  const eventKind = firstString(root.kind, root.type, root.event, data.kind)?.toLowerCase() ?? "order";
  const isRefund = eventKind.includes("refund");

  const product = firstString(root.product, data.product);
  if (!product) {
    throw new Error("Generic webhook missing product");
  }
  const customerId = firstString(
    root.customerId,
    root.customer_id,
    data.customerId,
    data.customer_id,
  );
  if (!customerId) {
    throw new Error("Generic webhook missing customerId");
  }
  const currency = (firstString(root.currency, data.currency) ?? "USD").toUpperCase();
  const at = parseTimestamp(root.at, root.createdAt, root.created_at, data.at, data.created_at);

  if (isRefund) {
    const orderId = firstString(root.orderId, root.order_id, data.orderId, data.order_id);
    if (!orderId) {
      throw new Error("Generic refund webhook missing orderId");
    }
    const refundId =
      firstString(root.refundId, root.refund_id, root.id, data.refundId, data.refund_id, data.id) ??
      `rfnd_${orderId}`;
    const amountMinor = firstInteger(
      root.amountMinor,
      root.amount_minor,
      root.amount,
      data.amountMinor,
      data.amount_minor,
      data.amount,
    );
    if (amountMinor === undefined || amountMinor < 0) {
      throw new Error("Generic refund webhook missing amountMinor");
    }
    const reference = firstString(root.reference, data.reference) ?? `generic:refund:${refundId}`;
    return {
      kind: "refund",
      provider: "generic",
      refundId,
      orderId,
      product,
      customerId,
      currency,
      amountMinor,
      reason: firstString(root.reason, data.reason) ?? "refunded",
      at,
      reference,
    };
  }

  const orderId = firstString(
    root.orderId,
    root.order_id,
    root.id,
    data.orderId,
    data.order_id,
    data.id,
  );
  if (!orderId) {
    throw new Error("Generic order webhook missing orderId");
  }
  const grossMinor = firstInteger(
    root.grossMinor,
    root.gross_minor,
    root.amountMinor,
    root.amount_minor,
    root.total,
    data.grossMinor,
    data.gross_minor,
    data.total,
  );
  if (grossMinor === undefined || grossMinor < 0) {
    throw new Error("Generic order webhook missing grossMinor");
  }
  const feeMinor = Math.max(
    0,
    firstInteger(root.feeMinor, root.fee_minor, root.fee, data.feeMinor, data.fee_minor, data.fee) ??
      0,
  );
  const plan = firstString(root.plan, data.plan) ?? "standard";
  const features = parseFeatures(root.features, data.features);
  const maxDevices = Math.max(
    1,
    firstInteger(root.maxDevices, root.max_devices, data.maxDevices, data.max_devices) ?? 1,
  );
  const expiresAt = parseOptionalExpiresAt(
    root.expiresAt,
    root.expires_at,
    data.expiresAt,
    data.expires_at,
  );
  const reference = firstString(root.reference, data.reference) ?? `generic:order:${orderId}`;

  return {
    kind: "order",
    provider: "generic",
    orderId,
    product,
    plan,
    customerId,
    currency,
    grossMinor,
    feeMinor,
    features,
    maxDevices,
    expiresAt,
    at,
    reference,
  };
}

function providerEventId(provider: string, root: JsonRecord, reference: string): string {
  const meta = asObject(root.meta);
  let explicit: string | undefined;
  switch (provider) {
    case "paddle":
      explicit = firstString(root.event_id, root.eventId);
      break;
    case "lemonsqueezy":
      explicit = firstString(meta.event_id, root.event_id, root.eventId);
      break;
    case "creem":
      explicit = firstString(root.id, root.event_id, root.eventId);
      break;
    default:
      explicit = firstString(root.event_id, root.eventId, root.id);
      break;
  }
  return explicit ?? reference;
}

/**
 * Normalizes incoming webhook JSON payloads from `lemonsqueezy`, `paddle`, `creem`, or `generic`
 * into a canonical discriminated union (`kind: "order" | "refund"`).
 * `eventId` is the provider event id, Paddle `event_id`, or the normalized reference.
 */
export function normalizeWebhookPayload(
  provider: CommerceProvider | string,
  payload: unknown,
): NormalizedWebhookEvent {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("Webhook payload must be a JSON object");
  }
  const normalizedProvider = provider.trim().toLowerCase();
  const root = payload as JsonRecord;

  let draft: WebhookDraft;
  switch (normalizedProvider) {
    case "lemonsqueezy":
      draft = normalizeLemonSqueezy(root);
      break;
    case "paddle":
      draft = normalizePaddle(root);
      break;
    case "creem":
      draft = normalizeCreem(root);
      break;
    case "generic":
      draft = normalizeGeneric(root);
      break;
    default:
      throw new Error(`Unsupported webhook provider: ${provider}`);
  }
  return {
    ...draft,
    eventId: providerEventId(normalizedProvider, root, draft.reference),
  };
}

export { normalizeWebhookPayload as normalizeWebhook };
