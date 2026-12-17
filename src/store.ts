import { createHash, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  deriveKeyId,
  generateLicenseKeyPair,
  signLicense,
  verifyLicenseOffline,
  type LicenseKeyPair,
  type LicensePayload,
  type VerifyLicenseOptions,
  type VerifyLicenseResult,
} from "./license.ts";

export const COST_CATEGORIES = [
  "llm_tokens",
  "infra",
  "channel_fee",
  "mor_fee",
  "other",
] as const;

export type CostCategory = (typeof COST_CATEGORIES)[number];

export const COST_OUTCOMES = ["merged", "sunk", "unattributed"] as const;
export type CostOutcome = (typeof COST_OUTCOMES)[number];

export const COST_SOURCES = ["manual", "gateway_export"] as const;
export type CostSource = (typeof COST_SOURCES)[number];

export const TRACE_COLUMNS = [
  "event_id",
  "trace_id",
  "span_id",
  "parent_span_id",
  "session_id",
  "user_id",
  "event_type",
  "event_name",
  "service_name",
  "page_path",
  "page_url",
  "page_title",
  "status_code",
  "duration_ms",
  "created_at",
  "timestamp_ms",
  "properties",
] as const;

export type TraceColumn = (typeof TRACE_COLUMNS)[number];

export const LEDGER_COLUMNS = [
  "timestamp",
  "entry_type",
  "id",
  "product",
  "currency",
  "amount_minor",
  "fee_minor",
  "category_or_provider",
  "reference",
] as const;

export type LedgerColumn = (typeof LEDGER_COLUMNS)[number];

export type LedgerEntryType = "order" | "cost";

export interface LedgerEntry {
  timestamp: string;
  entry_type: LedgerEntryType;
  id: string;
  product: string;
  currency: string;
  amount_minor: number;
  fee_minor: number;
  category_or_provider: string;
  reference: string;
}

const FORMULA_INJECTION_TRIGGER_RE = /^[=+\-@\t\r]/;
const CSV_SPECIAL_CHARS_RE = /[",\r\n]/;

/**
 * Formats a single CSV cell according to RFC-4180 while neutralizing spreadsheet
 * formula injection (prefixing leading `=`, `+`, `-`, `@`, `\t`, `\r` in string cells with `'`).
 */
export function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) {
    return "";
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  const safe = FORMULA_INJECTION_TRIGGER_RE.test(value) ? `'${value}` : value;
  if (CSV_SPECIAL_CHARS_RE.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

/**
 * Pure helper that formats financial ledger entries as RFC-4180 CSV with
 * spreadsheet formula-injection neutralization on string cells.
 */
export function formatLedgerCsv(entries: readonly LedgerEntry[]): string {
  const lines: string[] = [LEDGER_COLUMNS.join(",")];
  for (const entry of entries) {
    lines.push(
      [
        escapeCsvCell(entry.timestamp),
        escapeCsvCell(entry.entry_type),
        escapeCsvCell(entry.id),
        escapeCsvCell(entry.product),
        escapeCsvCell(entry.currency),
        escapeCsvCell(entry.amount_minor),
        escapeCsvCell(entry.fee_minor),
        escapeCsvCell(entry.category_or_provider),
        escapeCsvCell(entry.reference),
      ].join(","),
    );
  }
  return lines.join("\n");
}

export interface TraceRecord {
  event_id: string;
  trace_id: string;
  span_id: string;
  parent_span_id: string;
  session_id: string;
  user_id: string;
  event_type: string;
  event_name: string;
  service_name: string;
  page_path: string;
  page_url: string;
  page_title: string;
  status_code: number;
  duration_ms: number;
  created_at: string;
  timestamp_ms: number;
  properties: string;
}

export interface OrderRecord {
  product: string;
  orderId: string;
  provider: string;
  plan: string;
  customerId: string;
  currency: string;
  grossMinor: number;
  feeMinor: number;
  features: string[];
  maxDevices: number;
  expiresAt: string | null;
  status: "paid" | "refunded";
  licenseId: string;
  at: string;
  reference: string;
  createdAt: string;
}

export interface RefundRecord {
  product: string;
  refundId: string;
  orderId: string;
  provider: string;
  customerId: string;
  currency: string;
  amountMinor: number;
  reason: string;
  at: string;
  reference: string;
  createdAt: string;
}

export interface LicenseRecord {
  licenseId: string;
  licenseKey: string;
  keyId: string;
  product: string;
  plan: string;
  customerId: string;
  orderId?: string;
  features: string[];
  maxDevices: number;
  issuedAt: string;
  expiresAt: string | null;
  revoked: number;
  revokedReason: string | null;
  revokedAt: string | null;
}

export interface ActivationRecord {
  activationId: string;
  licenseId: string;
  deviceId: string;
  deviceName: string;
  activatedAt: string;
  lastSeenAt: string;
  deactivatedAt: string | null;
  active: number;
}

export interface CostRecord {
  costId: string;
  product: string;
  category: CostCategory;
  currency: string;
  amountMinor: number;
  note: string;
  at: string;
  reference: string;
  createdAt: string;
  model: string | null;
  cached_input_tokens: number | null;
  uncached_input_tokens: number | null;
  output_tokens: number | null;
  reasoning_tokens: number | null;
  cache_hit_ratio: number | null;
  outcome: CostOutcome | null;
  source: CostSource | null;
}

export interface RecordOrderInput {
  product: string;
  orderId: string;
  provider?: string;
  plan?: string;
  customerId: string;
  currency?: string;
  grossMinor: number;
  feeMinor?: number;
  features?: string[];
  maxDevices?: number;
  expiresAt?: string | null;
  at?: string;
  reference?: string;
}

export interface RecordRefundInput {
  product?: string;
  refundId?: string;
  orderId: string;
  provider?: string;
  customerId?: string;
  currency?: string;
  amountMinor?: number;
  reason?: string;
  at?: string;
  reference?: string;
}

export interface IssueManualLicenseInput {
  licenseId?: string;
  product: string;
  plan?: string;
  customerId: string;
  orderId?: string;
  features?: string[];
  maxDevices?: number;
  issuedAt?: string;
  expiresAt?: string | null;
}

export interface ActivateDeviceInput {
  licenseKey: string;
  deviceId: string;
  deviceName?: string;
  now?: string;
}

export interface ActivateDeviceResult {
  ok: boolean;
  reason?: string;
  idempotent?: boolean;
  activationId?: string;
  licenseId?: string;
  deviceId?: string;
  deviceName?: string;
  activeDevices?: number;
  maxDevices?: number;
  activatedAt?: string;
}

export interface DeactivateDeviceInput {
  licenseKey: string;
  deviceId: string;
}

export interface DeactivateDeviceResult {
  ok: boolean;
  reason?: string;
  deactivated?: boolean;
  licenseId?: string;
  deviceId?: string;
  activeDevices?: number;
  maxDevices?: number;
}

export interface RevokeLicenseInput {
  licenseId: string;
  reason?: string;
}

export interface RevokeLicenseResult {
  ok: boolean;
  reason?: string;
  license?: LicenseRecord;
}

export interface RecordCostInput {
  costId?: string;
  product: string;
  category: CostCategory;
  currency?: string;
  amountMinor: number;
  note?: string;
  at?: string;
  reference?: string;
  model?: string | null;
  cached_input_tokens?: number | null;
  uncached_input_tokens?: number | null;
  output_tokens?: number | null;
  reasoning_tokens?: number | null;
  cache_hit_ratio?: number | null;
  outcome?: CostOutcome | string | null;
  source?: CostSource | string | null;
}

export interface CurrencySummary {
  currency: string;
  grossMinor: number;
  refundMinor: number;
  costMinor: number;
  costByCategory: Record<string, number>;
  netMinor: number;
  grossMarginPct: number | null;
  uncached_input_share?: number;
  cache_hit_below_70?: boolean;
  sunk_minor?: number;
}

export interface CommerceSummary {
  products: string[];
  product: string | null;
  currencies: CurrencySummary[];
  orderCount: number;
  refundCount: number;
  activeLicenses: number;
  revokedLicenses: number;
  activeDevices: number;
  uncached_input_share?: number;
  cache_hit_below_70?: boolean;
  sunk_minor?: number;
}

export interface DoctorReportInput {
  nodeVersion: string;
  dbPath: string;
  dbIntegrity: string;
  keyId: string;
  ordersCount: number;
  activeLicensesCount: number;
  warnings?: readonly string[];
  nodeEnv?: string;
  allowUnsignedGeneric?: string | boolean;
  aiProduct?: string | readonly string[] | null;
  aiProducts?: readonly string[] | string | null;
  llmTokensMinorByProduct?: Readonly<Record<string, number>>;
}

export interface DoctorReport {
  ok: boolean;
  command: "doctor";
  nodeVersion: string;
  dbPath: string;
  dbIntegrity: string;
  keyId: string;
  ordersCount: number;
  activeLicensesCount: number;
  warnings: string[];
}

export function listDoctorAiProducts(
  aiProduct?: string | readonly string[] | null,
  aiProducts?: readonly string[] | string | null,
): string[] {
  const found: string[] = [];
  const push = (value: string | readonly string[] | null | undefined): void => {
    if (value == null) return;
    const list = typeof value === "string" ? [value] : value;
    for (const item of list) {
      for (const part of String(item).split(",")) {
        const trimmed = part.trim();
        if (trimmed.length > 0 && !found.includes(trimmed)) {
          found.push(trimmed);
        }
      }
    }
  };
  push(aiProduct);
  push(aiProducts);
  return found;
}

/**
 * Pure helper that assembles a deterministic CLI doctor diagnostics report.
 * Normalizes SQLite integrity, validates the Ed25519 key id, and collects
 * ordered, de-duplicated warnings.
 */
export function buildDoctorReport(input: DoctorReportInput): DoctorReport {
  const trimmedIntegrity = input.dbIntegrity.trim();
  const dbIntegrity =
    trimmedIntegrity.length === 0
      ? "unknown"
      : trimmedIntegrity.toLowerCase() === "ok"
        ? "ok"
        : trimmedIntegrity;
  const integrityOk = dbIntegrity === "ok";
  const keyIdValid = /^[0-9a-f]{12}$/.test(input.keyId);

  const warnings: string[] = [];
  const seen = new Set<string>();
  const addWarning = (warning: string): void => {
    const trimmed = warning.trim();
    if (trimmed.length === 0 || seen.has(trimmed)) return;
    seen.add(trimmed);
    warnings.push(trimmed);
  };

  if (input.warnings) {
    for (const warning of input.warnings) {
      addWarning(warning);
    }
  }
  if (!integrityOk) {
    addWarning(`SQLite integrity_check failed: ${dbIntegrity}`);
  }
  if (integrityOk && !keyIdValid) {
    addWarning(`Unexpected Ed25519 keyId format: ${input.keyId || "(empty)"}`);
  }
  const nodeMatch = /^v?(\d+)\.(\d+)/.exec(input.nodeVersion);
  if (nodeMatch) {
    const major = Number(nodeMatch[1]);
    const minor = Number(nodeMatch[2]);
    if (major < 23 || (major === 23 && minor < 6)) {
      addWarning(`Node.js >=23.6.0 is required (detected ${input.nodeVersion})`);
    }
  }

  const productionUnsigned =
    input.nodeEnv === "production" &&
    (input.allowUnsignedGeneric === true || input.allowUnsignedGeneric === "1");
  if (productionUnsigned) {
    addWarning("ALLOW_UNSIGNED_GENERIC=1 is not allowed when NODE_ENV=production");
  }

  const aiProducts = listDoctorAiProducts(input.aiProduct, input.aiProducts);
  let missingModelUsage = false;
  if (aiProducts.length > 0) {
    const totals = input.llmTokensMinorByProduct ?? {};
    for (const product of aiProducts) {
      if ((totals[product] ?? 0) <= 0) {
        missingModelUsage = true;
        addWarning(`毛利未扣模型用量: ${product}`);
      }
    }
  }

  return {
    ok: integrityOk && keyIdValid && !productionUnsigned && !missingModelUsage,
    command: "doctor",
    nodeVersion: input.nodeVersion,
    dbPath: input.dbPath,
    dbIntegrity,
    keyId: input.keyId,
    ordersCount: input.ordersCount,
    activeLicensesCount: input.activeLicensesCount,
    warnings,
  };
}

export interface CommerceStoreOptions {
  dbPath?: string;
  keyPair?: LicenseKeyPair;
}

function isCostCategory(value: string): value is CostCategory {
  return (COST_CATEGORIES as readonly string[]).includes(value);
}

function shortHash(input: string, len: number): string {
  return createHash("sha256").update(input, "utf8").digest("hex").slice(0, len);
}

function ensureNonEmpty(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function ensureNonNegativeInt(value: unknown, fieldName: string): number {
  const num = typeof value === "string" ? Number(value) : value;
  if (typeof num !== "number" || !Number.isInteger(num) || num < 0) {
    throw new Error(`${fieldName} must be a non-negative integer in minor units`);
  }
  return num;
}

function ensureOptionalNonNegativeInt(value: unknown, fieldName: string): number | null {
  if (value === undefined || value === null || value === "") return null;
  return ensureNonNegativeInt(value, fieldName);
}

function ensureOptionalText(value: unknown, fieldName: string): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") {
    throw new Error(`${fieldName} must be a string`);
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function ensureOptionalRatio(value: unknown, fieldName: string): number | null {
  if (value === undefined || value === null || value === "") return null;
  const num = typeof value === "string" ? Number(value) : value;
  if (typeof num !== "number" || !Number.isFinite(num) || num < 0 || num > 1) {
    throw new Error(`${fieldName} must be a number between 0 and 1`);
  }
  return num;
}

function ensureOptionalEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  fieldName: string,
): T | null {
  if (value === undefined || value === null || value === "") return null;
  const text = typeof value === "string" ? value.trim() : "";
  if (!(allowed as readonly string[]).includes(text)) {
    throw new Error(`${fieldName} must be one of: ${allowed.join(" | ")}`);
  }
  return text as T;
}

function nullableNumber(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function nullableString(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const text = String(value).trim();
  return text.length > 0 ? text : null;
}

function asCostOutcome(value: unknown): CostOutcome | null {
  if (value === "merged" || value === "sunk" || value === "unattributed") return value;
  return null;
}

function asCostSource(value: unknown): CostSource | null {
  if (value === "manual" || value === "gateway_export") return value;
  return null;
}

function usageEnvelope(
  llmRows: number,
  cachedTokens: number,
  uncachedTokens: number,
  sawTokenCounts: boolean,
  ratioBelow: boolean,
  sunkMinor: number,
): {
  uncached_input_share?: number;
  cache_hit_below_70?: boolean;
  sunk_minor?: number;
} {
  if (llmRows <= 0) return {};
  const total = cachedTokens + uncachedTokens;
  if (sawTokenCounts && total > 0) {
    return {
      uncached_input_share: uncachedTokens / total,
      cache_hit_below_70: cachedTokens / total < 0.7,
      sunk_minor: sunkMinor,
    };
  }
  return {
    cache_hit_below_70: ratioBelow,
    sunk_minor: sunkMinor,
  };
}

export class CommerceStore {
  private readonly db: DatabaseSync;
  private readonly keyPair: LicenseKeyPair;
  private readonly dbFilePath: string;

  constructor(optionsOrPath?: string | CommerceStoreOptions) {
    const opts: CommerceStoreOptions =
      typeof optionsOrPath === "string" ? { dbPath: optionsOrPath } : (optionsOrPath ?? {});
    const rawPath = opts.dbPath ?? ":memory:";
    this.dbFilePath = rawPath;

    if (rawPath !== ":memory:") {
      const resolved = resolve(rawPath);
      mkdirSync(dirname(resolved), { recursive: true });
      this.db = new DatabaseSync(resolved);
      this.db.exec("PRAGMA journal_mode = WAL;");
    } else {
      this.db = new DatabaseSync(":memory:");
    }

    this.db.exec("PRAGMA foreign_keys = ON;");
    this.initSchema();
    this.keyPair = this.initOrLoadKeyPair(opts.keyPair);
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS commerce_keys (
        key_id TEXT PRIMARY KEY,
        public_key_pem TEXT NOT NULL,
        private_key_pem TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS commerce_licenses (
        license_id TEXT PRIMARY KEY,
        license_key TEXT NOT NULL UNIQUE,
        key_id TEXT NOT NULL,
        product TEXT NOT NULL,
        plan TEXT NOT NULL,
        customer_id TEXT NOT NULL,
        order_id TEXT,
        features_json TEXT NOT NULL,
        max_devices INTEGER NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT,
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_reason TEXT,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS commerce_orders (
        product TEXT NOT NULL,
        order_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        plan TEXT NOT NULL,
        customer_id TEXT NOT NULL,
        currency TEXT NOT NULL,
        gross_minor INTEGER NOT NULL,
        fee_minor INTEGER NOT NULL DEFAULT 0,
        features_json TEXT NOT NULL,
        max_devices INTEGER NOT NULL DEFAULT 1,
        expires_at TEXT,
        status TEXT NOT NULL DEFAULT 'paid',
        license_id TEXT NOT NULL,
        at TEXT NOT NULL,
        reference TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (product, order_id)
      );

      CREATE TABLE IF NOT EXISTS commerce_refunds (
        product TEXT NOT NULL,
        refund_id TEXT NOT NULL,
        order_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        customer_id TEXT NOT NULL,
        currency TEXT NOT NULL,
        amount_minor INTEGER NOT NULL,
        reason TEXT NOT NULL,
        at TEXT NOT NULL,
        reference TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (product, refund_id)
      );

      CREATE TABLE IF NOT EXISTS commerce_activations (
        activation_id TEXT PRIMARY KEY,
        license_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL,
        activated_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        deactivated_at TEXT,
        active INTEGER NOT NULL DEFAULT 1,
        UNIQUE (license_id, device_id)
      );

      CREATE TABLE IF NOT EXISTS commerce_costs (
        cost_id TEXT PRIMARY KEY,
        product TEXT NOT NULL,
        category TEXT NOT NULL,
        currency TEXT NOT NULL,
        amount_minor INTEGER NOT NULL,
        note TEXT NOT NULL,
        at TEXT NOT NULL,
        reference TEXT NOT NULL,
        created_at TEXT NOT NULL,
        model TEXT,
        cached_input_tokens INTEGER,
        uncached_input_tokens INTEGER,
        output_tokens INTEGER,
        reasoning_tokens INTEGER,
        cache_hit_ratio REAL,
        outcome TEXT,
        source TEXT
      );

      CREATE TABLE IF NOT EXISTS commerce_webhook_events (
        provider TEXT NOT NULL,
        event_id TEXT NOT NULL,
        body_sha256 TEXT NOT NULL,
        received_at TEXT NOT NULL,
        PRIMARY KEY (provider, event_id)
      );

      CREATE INDEX IF NOT EXISTS idx_orders_product ON commerce_orders (product, at);
      CREATE INDEX IF NOT EXISTS idx_refunds_product ON commerce_refunds (product, at);
      CREATE INDEX IF NOT EXISTS idx_licenses_product ON commerce_licenses (product, order_id);
      CREATE INDEX IF NOT EXISTS idx_activations_license ON commerce_activations (license_id, active);
      CREATE INDEX IF NOT EXISTS idx_costs_product ON commerce_costs (product, category);
    `);
    this.ensureUsageColumns();
  }

  private ensureUsageColumns(): void {
    const rows = this.db.prepare(`PRAGMA table_info(commerce_costs)`).all() as Array<{ name: string }>;
    const names = new Set(rows.map((row) => row.name));
    const columns: Array<[string, string]> = [
      ["model", "TEXT"],
      ["cached_input_tokens", "INTEGER"],
      ["uncached_input_tokens", "INTEGER"],
      ["output_tokens", "INTEGER"],
      ["reasoning_tokens", "INTEGER"],
      ["cache_hit_ratio", "REAL"],
      ["outcome", "TEXT"],
      ["source", "TEXT"],
    ];
    for (const [name, ddl] of columns) {
      if (!names.has(name)) {
        this.db.exec(`ALTER TABLE commerce_costs ADD COLUMN ${name} ${ddl}`);
      }
    }
  }

  private initOrLoadKeyPair(provided?: LicenseKeyPair): LicenseKeyPair {
    const existing = this.db
      .prepare(
        `SELECT key_id, public_key_pem, private_key_pem
         FROM commerce_keys
         WHERE is_active = 1
         ORDER BY created_at DESC
         LIMIT 1`,
      )
      .get() as
      | { key_id: string; public_key_pem: string; private_key_pem: string }
      | undefined;

    if (existing) {
      return {
        keyId: existing.key_id,
        publicKeyPem: existing.public_key_pem,
        privateKeyPem: existing.private_key_pem,
      };
    }

    const kp = provided
      ? {
          keyId: provided.keyId || deriveKeyId(provided.publicKeyPem),
          publicKeyPem: provided.publicKeyPem,
          privateKeyPem: provided.privateKeyPem,
        }
      : generateLicenseKeyPair();

    this.db
      .prepare(
        `INSERT INTO commerce_keys (key_id, public_key_pem, private_key_pem, is_active, created_at)
         VALUES (?, ?, ?, 1, ?)`,
      )
      .run(kp.keyId, kp.publicKeyPem, kp.privateKeyPem, new Date().toISOString());

    return kp;
  }

  public get keyId(): string {
    return this.keyPair.keyId;
  }

  public get publicKeyPem(): string {
    return this.keyPair.publicKeyPem;
  }

  public getPublicKey(): { keyId: string; publicKeyPem: string } {
    return {
      keyId: this.keyPair.keyId,
      publicKeyPem: this.keyPair.publicKeyPem,
    };
  }

  /**
   * Runs SQLite `PRAGMA integrity_check` and returns `"ok"` when healthy
   * or a diagnostic string when integrity fails.
   */
  public checkIntegrity(): string {
    const rows = this.db.prepare("PRAGMA integrity_check").all() as Array<Record<string, unknown>>;
    if (rows.length === 0) {
      return "empty_integrity_check_result";
    }
    const messages = rows
      .map((row) => {
        const raw = "integrity_check" in row ? row.integrity_check : Object.values(row)[0];
        if (typeof raw === "string") return raw.trim();
        if (raw === undefined || raw === null) return "";
        return String(raw).trim();
      })
      .filter((message) => message.length > 0);
    if (messages.length === 1 && messages[0].toLowerCase() === "ok") {
      return "ok";
    }
    return messages.join("; ") || "unknown_integrity_error";
  }

  public close(): void {
    this.db.close();
  }

  private withTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const res = fn();
      this.db.exec("COMMIT");
      return res;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore rollback error if transaction already closed
      }
      throw err;
    }
  }

  private mapOrderRow(row: Record<string, unknown>): OrderRecord {
    return {
      product: String(row.product),
      orderId: String(row.order_id),
      provider: String(row.provider),
      plan: String(row.plan),
      customerId: String(row.customer_id),
      currency: String(row.currency),
      grossMinor: Number(row.gross_minor),
      feeMinor: Number(row.fee_minor),
      features: JSON.parse(String(row.features_json)) as string[],
      maxDevices: Number(row.max_devices),
      expiresAt: row.expires_at === null ? null : String(row.expires_at),
      status: String(row.status) === "refunded" ? "refunded" : "paid",
      licenseId: String(row.license_id),
      at: String(row.at),
      reference: String(row.reference),
      createdAt: String(row.created_at),
    };
  }

  private mapRefundRow(row: Record<string, unknown>): RefundRecord {
    return {
      product: String(row.product),
      refundId: String(row.refund_id),
      orderId: String(row.order_id),
      provider: String(row.provider),
      customerId: String(row.customer_id),
      currency: String(row.currency),
      amountMinor: Number(row.amount_minor),
      reason: String(row.reason),
      at: String(row.at),
      reference: String(row.reference),
      createdAt: String(row.created_at),
    };
  }

  private mapLicenseRow(row: Record<string, unknown>): LicenseRecord {
    return {
      licenseId: String(row.license_id),
      licenseKey: String(row.license_key),
      keyId: String(row.key_id),
      product: String(row.product),
      plan: String(row.plan),
      customerId: String(row.customer_id),
      ...(row.order_id !== null && row.order_id !== undefined
        ? { orderId: String(row.order_id) }
        : {}),
      features: JSON.parse(String(row.features_json)) as string[],
      maxDevices: Number(row.max_devices),
      issuedAt: String(row.issued_at),
      expiresAt: row.expires_at === null ? null : String(row.expires_at),
      revoked: Number(row.revoked),
      revokedReason: row.revoked_reason === null ? null : String(row.revoked_reason),
      revokedAt: row.revoked_at === null ? null : String(row.revoked_at),
    };
  }

  private mapCostRow(row: Record<string, unknown>): CostRecord {
    return {
      costId: String(row.cost_id),
      product: String(row.product),
      category: String(row.category) as CostCategory,
      currency: String(row.currency),
      amountMinor: Number(row.amount_minor),
      note: String(row.note),
      at: String(row.at),
      reference: String(row.reference),
      createdAt: String(row.created_at),
      model: nullableString(row.model),
      cached_input_tokens: nullableNumber(row.cached_input_tokens),
      uncached_input_tokens: nullableNumber(row.uncached_input_tokens),
      output_tokens: nullableNumber(row.output_tokens),
      reasoning_tokens: nullableNumber(row.reasoning_tokens),
      cache_hit_ratio: nullableNumber(row.cache_hit_ratio),
      outcome: asCostOutcome(row.outcome),
      source: asCostSource(row.source),
    };
  }

  /**
   * Idempotent order recorder:
   * - Returns existing `{ order, license, created: false }` if `(product, orderId)` already exists.
   * - Issues & stores a signed `OPCL1` Ed25519 license key for the order.
   * - Automatically records `mor_fee` into `commerce_costs` when `feeMinor > 0`.
   */
  public recordOrder(input: RecordOrderInput): {
    order: OrderRecord;
    license: LicenseRecord;
    created: boolean;
  } {
    const product = ensureNonEmpty(input.product, "product");
    const orderId = ensureNonEmpty(input.orderId, "orderId");
    const customerId = ensureNonEmpty(input.customerId, "customerId");
    const provider = (input.provider?.trim() || "direct").toLowerCase();
    const plan = input.plan?.trim() || "pro";
    const currency = (input.currency?.trim() || "USD").toUpperCase();
    const grossMinor = ensureNonNegativeInt(input.grossMinor, "grossMinor");
    const feeMinor = ensureNonNegativeInt(input.feeMinor ?? 0, "feeMinor");
    const features = Array.isArray(input.features)
      ? input.features.map((f) => String(f).trim()).filter(Boolean)
      : [];
    const maxDevices = Math.max(1, ensureNonNegativeInt(input.maxDevices ?? 1, "maxDevices"));
    const expiresAt = input.expiresAt ?? null;
    const at = input.at?.trim() || new Date().toISOString();
    const reference = input.reference?.trim() || `${provider}:order:${orderId}`;

    return this.withTransaction(() => {
      const existingOrderRow = this.db
        .prepare(`SELECT * FROM commerce_orders WHERE product = ? AND order_id = ?`)
        .get(product, orderId) as Record<string, unknown> | undefined;

      if (existingOrderRow) {
        const order = this.mapOrderRow(existingOrderRow);
        const existingLicRow = this.db
          .prepare(`SELECT * FROM commerce_licenses WHERE license_id = ?`)
          .get(order.licenseId) as Record<string, unknown> | undefined;
        if (!existingLicRow) {
          throw new Error(`Invariant violation: missing license ${order.licenseId} for order ${orderId}`);
        }
        return {
          order,
          license: this.mapLicenseRow(existingLicRow),
          created: false,
        };
      }

      const nowIso = new Date().toISOString();
      const licenseId = `lic_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const payload: LicensePayload = {
        licenseId,
        product,
        plan,
        customerId,
        orderId,
        features,
        maxDevices,
        issuedAt: at,
        expiresAt,
      };
      const licenseKey = signLicense(payload, this.keyPair.privateKeyPem);
      const featuresJson = JSON.stringify(features);

      this.db
        .prepare(
          `INSERT INTO commerce_licenses (
             license_id, license_key, key_id, product, plan, customer_id, order_id,
             features_json, max_devices, issued_at, expires_at, revoked, revoked_reason, revoked_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL)`,
        )
        .run(
          licenseId,
          licenseKey,
          this.keyPair.keyId,
          product,
          plan,
          customerId,
          orderId,
          featuresJson,
          maxDevices,
          at,
          expiresAt,
        );

      this.db
        .prepare(
          `INSERT INTO commerce_orders (
             product, order_id, provider, plan, customer_id, currency, gross_minor, fee_minor,
             features_json, max_devices, expires_at, status, license_id, at, reference, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid', ?, ?, ?, ?)`,
        )
        .run(
          product,
          orderId,
          provider,
          plan,
          customerId,
          currency,
          grossMinor,
          feeMinor,
          featuresJson,
          maxDevices,
          expiresAt,
          licenseId,
          at,
          reference,
          nowIso,
        );

      if (feeMinor > 0) {
        const costId = `mor_fee_${shortHash(`${product}:${orderId}`, 16)}`;
        this.db
          .prepare(
            `INSERT OR IGNORE INTO commerce_costs (
               cost_id, product, category, currency, amount_minor, note, at, reference, created_at
             ) VALUES (?, ?, 'mor_fee', ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            costId,
            product,
            currency,
            feeMinor,
            `MoR fee for order ${orderId} (${provider})`,
            at,
            reference,
            nowIso,
          );
      }

      const orderRow = this.db
        .prepare(`SELECT * FROM commerce_orders WHERE product = ? AND order_id = ?`)
        .get(product, orderId) as Record<string, unknown>;
      const licRow = this.db
        .prepare(`SELECT * FROM commerce_licenses WHERE license_id = ?`)
        .get(licenseId) as Record<string, unknown>;

      return {
        order: this.mapOrderRow(orderRow),
        license: this.mapLicenseRow(licRow),
        created: true,
      };
    });
  }

  /**
   * Idempotent refund recorder:
   * - Inserts refund record into `commerce_refunds`.
   * - Marks associated order status as `'refunded'` and associated license `revoked = 1` (`revoked_reason = 'refunded'`).
   * - Deactivates active seats on the revoked license.
   */
  public recordRefund(input: RecordRefundInput): {
    refund: RefundRecord;
    license: LicenseRecord | null;
    created: boolean;
  } {
    const orderId = ensureNonEmpty(input.orderId, "orderId");

    return this.withTransaction(() => {
      const matchedOrderRow = input.product?.trim()
        ? (this.db
            .prepare(`SELECT * FROM commerce_orders WHERE product = ? AND order_id = ?`)
            .get(input.product.trim(), orderId) as Record<string, unknown> | undefined)
        : (this.db
            .prepare(`SELECT * FROM commerce_orders WHERE order_id = ? ORDER BY created_at DESC LIMIT 1`)
            .get(orderId) as Record<string, unknown> | undefined);

      const matchedOrder = matchedOrderRow ? this.mapOrderRow(matchedOrderRow) : null;
      const product = ensureNonEmpty(input.product ?? matchedOrder?.product, "product");
      const refundId = input.refundId?.trim() || `rfnd_${orderId}`;
      const provider = (input.provider?.trim() || matchedOrder?.provider || "manual").toLowerCase();
      const customerId = ensureNonEmpty(
        input.customerId ?? matchedOrder?.customerId,
        "customerId",
      );
      const currency = (input.currency?.trim() || matchedOrder?.currency || "USD").toUpperCase();
      const amountMinor = ensureNonNegativeInt(
        input.amountMinor ?? matchedOrder?.grossMinor,
        "amountMinor",
      );
      const reason = input.reason?.trim() || "refunded";
      const at = input.at?.trim() || new Date().toISOString();
      const reference = input.reference?.trim() || `${provider}:refund:${refundId}`;

      const existingRefundRow = this.db
        .prepare(`SELECT * FROM commerce_refunds WHERE product = ? AND refund_id = ?`)
        .get(product, refundId) as Record<string, unknown> | undefined;

      if (existingRefundRow) {
        const licRow = this.db
          .prepare(`SELECT * FROM commerce_licenses WHERE product = ? AND order_id = ? LIMIT 1`)
          .get(product, orderId) as Record<string, unknown> | undefined;
        return {
          refund: this.mapRefundRow(existingRefundRow),
          license: licRow ? this.mapLicenseRow(licRow) : null,
          created: false,
        };
      }

      const nowIso = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO commerce_refunds (
             product, refund_id, order_id, provider, customer_id, currency,
             amount_minor, reason, at, reference, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          product,
          refundId,
          orderId,
          provider,
          customerId,
          currency,
          amountMinor,
          reason,
          at,
          reference,
          nowIso,
        );

      this.db
        .prepare(`UPDATE commerce_orders SET status = 'refunded' WHERE product = ? AND order_id = ?`)
        .run(product, orderId);

      this.db
        .prepare(
          `UPDATE commerce_licenses
           SET revoked = 1, revoked_reason = 'refunded', revoked_at = ?
           WHERE product = ? AND order_id = ?`,
        )
        .run(at, product, orderId);

      const licRow = this.db
        .prepare(`SELECT * FROM commerce_licenses WHERE product = ? AND order_id = ? LIMIT 1`)
        .get(product, orderId) as Record<string, unknown> | undefined;

      if (licRow) {
        this.db
          .prepare(
            `UPDATE commerce_activations
             SET active = 0, deactivated_at = ?
             WHERE license_id = ? AND active = 1`,
          )
          .run(at, String(licRow.license_id));
      }

      const refundRow = this.db
        .prepare(`SELECT * FROM commerce_refunds WHERE product = ? AND refund_id = ?`)
        .get(product, refundId) as Record<string, unknown>;

      return {
        refund: this.mapRefundRow(refundRow),
        license: licRow ? this.mapLicenseRow(licRow) : null,
        created: true,
      };
    });
  }

  /**
   * Manually issues and persists a signed `OPCL1` Ed25519 license without requiring an order.
   */
  public issueManualLicense(input: IssueManualLicenseInput): LicenseRecord {
    const product = ensureNonEmpty(input.product, "product");
    const customerId = ensureNonEmpty(input.customerId, "customerId");
    const plan = input.plan?.trim() || "pro";
    const licenseId =
      input.licenseId?.trim() || `lic_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const features = Array.isArray(input.features)
      ? input.features.map((f) => String(f).trim()).filter(Boolean)
      : [];
    const maxDevices = Math.max(1, ensureNonNegativeInt(input.maxDevices ?? 1, "maxDevices"));
    const issuedAt = input.issuedAt?.trim() || new Date().toISOString();
    const expiresAt = input.expiresAt ?? null;

    const payload: LicensePayload = {
      licenseId,
      product,
      plan,
      customerId,
      ...(input.orderId ? { orderId: input.orderId.trim() } : {}),
      features,
      maxDevices,
      issuedAt,
      expiresAt,
    };

    const licenseKey = signLicense(payload, this.keyPair.privateKeyPem);

    this.db
      .prepare(
        `INSERT INTO commerce_licenses (
           license_id, license_key, key_id, product, plan, customer_id, order_id,
           features_json, max_devices, issued_at, expires_at, revoked, revoked_reason, revoked_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL)`,
      )
      .run(
        licenseId,
        licenseKey,
        this.keyPair.keyId,
        product,
        plan,
        customerId,
        input.orderId?.trim() ?? null,
        JSON.stringify(features),
        maxDevices,
        issuedAt,
        expiresAt,
      );

    const row = this.db
      .prepare(`SELECT * FROM commerce_licenses WHERE license_id = ?`)
      .get(licenseId) as Record<string, unknown>;
    return this.mapLicenseRow(row);
  }

  /**
   * Online verification combining cryptographic `verifyLicenseOffline` with database revocation state.
   */
  public verifyLicense(token: string, options?: VerifyLicenseOptions): VerifyLicenseResult {
    const offline = verifyLicenseOffline(token, this.keyPair.publicKeyPem, options);
    if (!offline.valid || !offline.payload) {
      return offline;
    }

    const row = this.db
      .prepare(`SELECT revoked, revoked_reason FROM commerce_licenses WHERE license_id = ?`)
      .get(offline.payload.licenseId) as
      | { revoked: number; revoked_reason: string | null }
      | undefined;

    if (row && Number(row.revoked) !== 0) {
      return {
        valid: false,
        reason: "license_revoked",
      };
    }

    return offline;
  }

  /**
   * Activates a device seat against a signed `OPCL1` license key.
   * Enforces:
   * - Valid Ed25519 signature and not expired
   * - `revoked === 0` in store
   * - Distinct active `deviceId` count <= `maxDevices`
   * - Idempotent when called repeatedly with the same `deviceId`
   */
  public activateDevice(input: ActivateDeviceInput): ActivateDeviceResult {
    const licenseKey = typeof input.licenseKey === "string" ? input.licenseKey.trim() : "";
    const deviceId = typeof input.deviceId === "string" ? input.deviceId.trim() : "";
    const deviceName = input.deviceName?.trim() || deviceId;

    if (!licenseKey) {
      return { ok: false, reason: "missing_license_key" };
    }
    if (!deviceId) {
      return { ok: false, reason: "missing_device_id" };
    }

    const offline = verifyLicenseOffline(licenseKey, this.keyPair.publicKeyPem, {
      ...(input.now !== undefined ? { now: input.now } : {}),
    });
    if (!offline.valid || !offline.payload) {
      return { ok: false, reason: offline.reason ?? "invalid_license" };
    }

    return this.withTransaction(() => {
      const licRow = this.db
        .prepare(`SELECT * FROM commerce_licenses WHERE license_key = ?`)
        .get(licenseKey) as Record<string, unknown> | undefined;

      if (!licRow) {
        return { ok: false, reason: "license_not_found" };
      }

      const license = this.mapLicenseRow(licRow);
      if (license.revoked !== 0) {
        return {
          ok: false,
          reason: "license_revoked",
          licenseId: license.licenseId,
        };
      }

      const nowIso = input.now?.trim() || new Date().toISOString();

      const existingAct = this.db
        .prepare(
          `SELECT * FROM commerce_activations WHERE license_id = ? AND device_id = ?`,
        )
        .get(license.licenseId, deviceId) as Record<string, unknown> | undefined;

      if (existingAct && Number(existingAct.active) === 1) {
        const updatedName = input.deviceName?.trim() || String(existingAct.device_name);
        this.db
          .prepare(
            `UPDATE commerce_activations
             SET last_seen_at = ?, device_name = ?
             WHERE license_id = ? AND device_id = ?`,
          )
          .run(nowIso, updatedName, license.licenseId, deviceId);

        const countRow = this.db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM commerce_activations WHERE license_id = ? AND active = 1`,
          )
          .get(license.licenseId) as { cnt: number };

        return {
          ok: true,
          idempotent: true,
          activationId: String(existingAct.activation_id),
          licenseId: license.licenseId,
          deviceId,
          deviceName: updatedName,
          activeDevices: Number(countRow.cnt),
          maxDevices: license.maxDevices,
          activatedAt: String(existingAct.activated_at),
        };
      }

      const countRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM commerce_activations WHERE license_id = ? AND active = 1`,
        )
        .get(license.licenseId) as { cnt: number };
      const currentActive = Number(countRow.cnt);

      if (currentActive >= license.maxDevices) {
        return {
          ok: false,
          reason: "seat_limit_exceeded",
          licenseId: license.licenseId,
          activeDevices: currentActive,
          maxDevices: license.maxDevices,
        };
      }

      const activationId = existingAct
        ? String(existingAct.activation_id)
        : `act_${randomUUID().replace(/-/g, "").slice(0, 16)}`;

      this.db
        .prepare(
          `INSERT INTO commerce_activations (
             activation_id, license_id, device_id, device_name, activated_at, last_seen_at, deactivated_at, active
           ) VALUES (?, ?, ?, ?, ?, ?, NULL, 1)
           ON CONFLICT (license_id, device_id) DO UPDATE SET
             device_name = excluded.device_name,
             activated_at = excluded.activated_at,
             last_seen_at = excluded.last_seen_at,
             deactivated_at = NULL,
             active = 1`,
        )
        .run(activationId, license.licenseId, deviceId, deviceName, nowIso, nowIso);

      return {
        ok: true,
        idempotent: false,
        activationId,
        licenseId: license.licenseId,
        deviceId,
        deviceName,
        activeDevices: currentActive + 1,
        maxDevices: license.maxDevices,
        activatedAt: nowIso,
      };
    });
  }

  /**
   * Releases an active device seat on a license.
   */
  public deactivateDevice(input: DeactivateDeviceInput): DeactivateDeviceResult {
    const licenseKey = typeof input.licenseKey === "string" ? input.licenseKey.trim() : "";
    const deviceId = typeof input.deviceId === "string" ? input.deviceId.trim() : "";

    if (!licenseKey) {
      return { ok: false, reason: "missing_license_key" };
    }
    if (!deviceId) {
      return { ok: false, reason: "missing_device_id" };
    }

    return this.withTransaction(() => {
      const licRow = this.db
        .prepare(`SELECT * FROM commerce_licenses WHERE license_key = ?`)
        .get(licenseKey) as Record<string, unknown> | undefined;

      if (!licRow) {
        return { ok: false, reason: "license_not_found" };
      }

      const license = this.mapLicenseRow(licRow);
      const nowIso = new Date().toISOString();

      const updateResult = this.db
        .prepare(
          `UPDATE commerce_activations
           SET active = 0, deactivated_at = ?
           WHERE license_id = ? AND device_id = ? AND active = 1`,
        )
        .run(nowIso, license.licenseId, deviceId);

      const countRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM commerce_activations WHERE license_id = ? AND active = 1`,
        )
        .get(license.licenseId) as { cnt: number };

      return {
        ok: true,
        deactivated: Number(updateResult.changes) > 0,
        licenseId: license.licenseId,
        deviceId,
        activeDevices: Number(countRow.cnt),
        maxDevices: license.maxDevices,
      };
    });
  }

  /**
   * Revokes a license by `licenseId` and deactivates all active seats on it.
   */
  public revokeLicense(input: RevokeLicenseInput): RevokeLicenseResult {
    const licenseId = typeof input.licenseId === "string" ? input.licenseId.trim() : "";
    if (!licenseId) {
      return { ok: false, reason: "missing_license_id" };
    }
    const reason = input.reason?.trim() || "manual_revocation";

    return this.withTransaction(() => {
      const existing = this.db
        .prepare(`SELECT * FROM commerce_licenses WHERE license_id = ?`)
        .get(licenseId) as Record<string, unknown> | undefined;

      if (!existing) {
        return { ok: false, reason: "license_not_found" };
      }

      const nowIso = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE commerce_licenses
           SET revoked = 1, revoked_reason = ?, revoked_at = ?
           WHERE license_id = ?`,
        )
        .run(reason, nowIso, licenseId);

      this.db
        .prepare(
          `UPDATE commerce_activations
           SET active = 0, deactivated_at = ?
           WHERE license_id = ? AND active = 1`,
        )
        .run(nowIso, licenseId);

      const updated = this.db
        .prepare(`SELECT * FROM commerce_licenses WHERE license_id = ?`)
        .get(licenseId) as Record<string, unknown>;

      return {
        ok: true,
        license: this.mapLicenseRow(updated),
      };
    });
  }

  /**
   * Records a FinOps cost entry (`llm_tokens`, `infra`, `channel_fee`, `mor_fee`, `other`).
   * Idempotent when `costId` already exists.
   */
  public recordCost(input: RecordCostInput): { cost: CostRecord; created: boolean } {
    const product = ensureNonEmpty(input.product, "product");
    const category = ensureNonEmpty(input.category, "category");
    if (!isCostCategory(category)) {
      throw new Error(
        `Invalid cost category "${category}". Expected one of: ${COST_CATEGORIES.join(", ")}`,
      );
    }
    const currency = (input.currency?.trim() || "USD").toUpperCase();
    const amountMinor = ensureNonNegativeInt(input.amountMinor, "amountMinor");
    const costId = input.costId?.trim() || `cost_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const note = input.note?.trim() || "";
    const at = input.at?.trim() || new Date().toISOString();
    const reference = input.reference?.trim() || `cost:${category}:${costId}`;
    const model = ensureOptionalText(input.model, "model");
    const cachedInputTokens = ensureOptionalNonNegativeInt(
      input.cached_input_tokens,
      "cached_input_tokens",
    );
    const uncachedInputTokens = ensureOptionalNonNegativeInt(
      input.uncached_input_tokens,
      "uncached_input_tokens",
    );
    const outputTokens = ensureOptionalNonNegativeInt(input.output_tokens, "output_tokens");
    const reasoningTokens = ensureOptionalNonNegativeInt(
      input.reasoning_tokens,
      "reasoning_tokens",
    );
    const cacheHitRatio = ensureOptionalRatio(input.cache_hit_ratio, "cache_hit_ratio");
    const outcome = ensureOptionalEnum(input.outcome, COST_OUTCOMES, "outcome");
    const source = ensureOptionalEnum(input.source, COST_SOURCES, "source");

    return this.withTransaction(() => {
      const existing = this.db
        .prepare(`SELECT * FROM commerce_costs WHERE cost_id = ?`)
        .get(costId) as Record<string, unknown> | undefined;

      if (existing) {
        return { cost: this.mapCostRow(existing), created: false };
      }

      const nowIso = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO commerce_costs (
             cost_id, product, category, currency, amount_minor, note, at, reference, created_at,
             model, cached_input_tokens, uncached_input_tokens, output_tokens, reasoning_tokens,
             cache_hit_ratio, outcome, source
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          costId,
          product,
          category,
          currency,
          amountMinor,
          note,
          at,
          reference,
          nowIso,
          model,
          cachedInputTokens,
          uncachedInputTokens,
          outputTokens,
          reasoningTokens,
          cacheHitRatio,
          outcome,
          source,
        );

      const row = this.db
        .prepare(`SELECT * FROM commerce_costs WHERE cost_id = ?`)
        .get(costId) as Record<string, unknown>;

      return { cost: this.mapCostRow(row), created: true };
    });
  }

  public llmTokensMinor(product: string): number {
    const clean = product.trim();
    if (!clean) return 0;
    const row = this.db
      .prepare(
        `SELECT COALESCE(SUM(amount_minor), 0) AS total
         FROM commerce_costs
         WHERE product = ? AND category = 'llm_tokens'`,
      )
      .get(clean) as { total: number } | undefined;
    return row ? Number(row.total) : 0;
  }

  public claimWebhookEvent(input: {
    provider: string;
    eventId: string;
    bodySha256: string;
  }): "new" | "duplicate" | "conflict" {
    const provider = input.provider.trim().toLowerCase();
    const eventId = input.eventId.trim();
    const bodySha256 = input.bodySha256.trim().toLowerCase();
    if (!provider || !eventId) {
      throw new Error("provider and eventId are required");
    }
    if (!/^[0-9a-f]{64}$/.test(bodySha256)) {
      throw new Error("bodySha256 must be a hex sha256 digest");
    }
    return this.withTransaction(() => {
      const existing = this.db
        .prepare(
          `SELECT body_sha256 FROM commerce_webhook_events WHERE provider = ? AND event_id = ?`,
        )
        .get(provider, eventId) as { body_sha256: string } | undefined;
      if (existing) {
        return existing.body_sha256 === bodySha256 ? "duplicate" : "conflict";
      }
      this.db
        .prepare(
          `INSERT INTO commerce_webhook_events (provider, event_id, body_sha256, received_at)
           VALUES (?, ?, ?, ?)`,
        )
        .run(provider, eventId, bodySha256, new Date().toISOString());
      return "new";
    });
  }

  public releaseWebhookEvent(provider: string, eventId: string): void {
    this.db
      .prepare(`DELETE FROM commerce_webhook_events WHERE provider = ? AND event_id = ?`)
      .run(provider.trim().toLowerCase(), eventId.trim());
  }

  public buildDoctor(input?: {
    nodeVersion?: string;
    dbPath?: string;
    nodeEnv?: string;
    allowUnsignedGeneric?: string | boolean;
    aiProduct?: string | readonly string[] | null;
    aiProducts?: readonly string[] | string | null;
  }): DoctorReport {
    const opts = input ?? {};
    const products = listDoctorAiProducts(opts.aiProduct, opts.aiProducts);
    const llmTokensMinorByProduct: Record<string, number> = {};
    for (const product of products) {
      llmTokensMinorByProduct[product] = this.llmTokensMinor(product);
    }
    const summary = this.summary();
    return buildDoctorReport({
      nodeVersion: opts.nodeVersion ?? process.version,
      dbPath: opts.dbPath ?? this.dbFilePath,
      dbIntegrity: this.checkIntegrity(),
      keyId: this.keyId,
      ordersCount: summary.orderCount,
      activeLicensesCount: summary.activeLicenses,
      nodeEnv: opts.nodeEnv,
      allowUnsignedGeneric: opts.allowUnsignedGeneric,
      aiProducts: products,
      llmTokensMinorByProduct,
    });
  }

  public listOrders(product?: string): OrderRecord[] {
    const cleanProduct = product?.trim();
    const rows = cleanProduct
      ? (this.db
          .prepare(`SELECT * FROM commerce_orders WHERE product = ? ORDER BY at ASC, created_at ASC`)
          .all(cleanProduct) as Record<string, unknown>[])
      : (this.db
          .prepare(`SELECT * FROM commerce_orders ORDER BY at ASC, created_at ASC`)
          .all() as Record<string, unknown>[]);
    return rows.map((r) => this.mapOrderRow(r));
  }

  public listRefunds(product?: string): RefundRecord[] {
    const cleanProduct = product?.trim();
    const rows = cleanProduct
      ? (this.db
          .prepare(`SELECT * FROM commerce_refunds WHERE product = ? ORDER BY at ASC, created_at ASC`)
          .all(cleanProduct) as Record<string, unknown>[])
      : (this.db
          .prepare(`SELECT * FROM commerce_refunds ORDER BY at ASC, created_at ASC`)
          .all() as Record<string, unknown>[]);
    return rows.map((r) => this.mapRefundRow(r));
  }

  public listLicenses(product?: string): LicenseRecord[] {
    const cleanProduct = product?.trim();
    const rows = cleanProduct
      ? (this.db
          .prepare(`SELECT * FROM commerce_licenses WHERE product = ? ORDER BY issued_at ASC`)
          .all(cleanProduct) as Record<string, unknown>[])
      : (this.db
          .prepare(`SELECT * FROM commerce_licenses ORDER BY issued_at ASC`)
          .all() as Record<string, unknown>[]);
    return rows.map((r) => this.mapLicenseRow(r));
  }

  public listCosts(product?: string): CostRecord[] {
    const cleanProduct = product?.trim();
    const rows = cleanProduct
      ? (this.db
          .prepare(`SELECT * FROM commerce_costs WHERE product = ? ORDER BY at ASC, created_at ASC`)
          .all(cleanProduct) as Record<string, unknown>[])
      : (this.db
          .prepare(`SELECT * FROM commerce_costs ORDER BY at ASC, created_at ASC`)
          .all() as Record<string, unknown>[]);
    return rows.map((r) => this.mapCostRow(r));
  }

  /**
   * Computes multi-currency FinOps unit economics (gross, refunds, COGS by category, net, gross margin %)
   * alongside license and active device counts.
   */
  public summary(product?: string): CommerceSummary {
    const cleanProduct = product?.trim() ? product.trim() : null;

    const allProductRows = this.db
      .prepare(
        `SELECT DISTINCT product FROM (
           SELECT product FROM commerce_orders
           UNION SELECT product FROM commerce_refunds
           UNION SELECT product FROM commerce_licenses
           UNION SELECT product FROM commerce_costs
         ) ORDER BY product ASC`,
      )
      .all() as Array<{ product: string }>;
    const products = allProductRows.map((r) => String(r.product));

    const orders = this.listOrders(cleanProduct ?? undefined);
    const refunds = this.listRefunds(cleanProduct ?? undefined);
    const costs = this.listCosts(cleanProduct ?? undefined);
    const licenses = this.listLicenses(cleanProduct ?? undefined);

    const currencyMap = new Map<
      string,
      {
        grossMinor: number;
        refundMinor: number;
        costMinor: number;
        costByCategory: Record<string, number>;
        llmRows: number;
        cachedTokens: number;
        uncachedTokens: number;
        sawTokenCounts: boolean;
        ratioBelow: boolean;
        sunkMinor: number;
      }
    >();

    const ensureCurrency = (curr: string) => {
      let bucket = currencyMap.get(curr);
      if (!bucket) {
        bucket = {
          grossMinor: 0,
          refundMinor: 0,
          costMinor: 0,
          costByCategory: {
            llm_tokens: 0,
            infra: 0,
            channel_fee: 0,
            mor_fee: 0,
            other: 0,
          },
          llmRows: 0,
          cachedTokens: 0,
          uncachedTokens: 0,
          sawTokenCounts: false,
          ratioBelow: false,
          sunkMinor: 0,
        };
        currencyMap.set(curr, bucket);
      }
      return bucket;
    };

    let llmRows = 0;
    let cachedTokens = 0;
    let uncachedTokens = 0;
    let sawTokenCounts = false;
    let ratioBelow = false;
    let sunkMinor = 0;

    for (const o of orders) {
      const b = ensureCurrency(o.currency);
      b.grossMinor += o.grossMinor;
    }

    for (const r of refunds) {
      const b = ensureCurrency(r.currency);
      b.refundMinor += r.amountMinor;
    }

    for (const c of costs) {
      const b = ensureCurrency(c.currency);
      b.costMinor += c.amountMinor;
      b.costByCategory[c.category] = (b.costByCategory[c.category] ?? 0) + c.amountMinor;
      if (c.outcome === "sunk") {
        b.sunkMinor += c.amountMinor;
        sunkMinor += c.amountMinor;
      }
      if (c.category === "llm_tokens") {
        b.llmRows += 1;
        llmRows += 1;
        const hasTokenFields = c.cached_input_tokens !== null || c.uncached_input_tokens !== null;
        if (hasTokenFields) {
          const cached = c.cached_input_tokens ?? 0;
          const uncached = c.uncached_input_tokens ?? 0;
          b.cachedTokens += cached;
          b.uncachedTokens += uncached;
          b.sawTokenCounts = true;
          cachedTokens += cached;
          uncachedTokens += uncached;
          sawTokenCounts = true;
        } else if (c.cache_hit_ratio !== null && c.cache_hit_ratio < 0.7) {
          b.ratioBelow = true;
          ratioBelow = true;
        }
      }
    }

    const currencies: CurrencySummary[] = [...currencyMap.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([currency, b]) => {
        const netRevenueMinor = b.grossMinor - b.refundMinor;
        const netMinor = netRevenueMinor - b.costMinor;
        const grossMarginPct =
          netRevenueMinor > 0
            ? Math.round((netMinor / netRevenueMinor) * 10000) / 100
            : null;
        return {
          currency,
          grossMinor: b.grossMinor,
          refundMinor: b.refundMinor,
          costMinor: b.costMinor,
          costByCategory: b.costByCategory,
          netMinor,
          grossMarginPct,
          ...usageEnvelope(
            b.llmRows,
            b.cachedTokens,
            b.uncachedTokens,
            b.sawTokenCounts,
            b.ratioBelow,
            b.sunkMinor,
          ),
        };
      });

    const nowMs = Date.now();
    let activeLicenses = 0;
    let revokedLicenses = 0;
    for (const lic of licenses) {
      if (lic.revoked !== 0) {
        revokedLicenses += 1;
      } else if (lic.expiresAt === null || Date.parse(lic.expiresAt) > nowMs) {
        activeLicenses += 1;
      }
    }

    const activeDevicesRow = cleanProduct
      ? (this.db
          .prepare(
            `SELECT COUNT(*) AS cnt
             FROM commerce_activations a
             JOIN commerce_licenses l ON l.license_id = a.license_id
             WHERE a.active = 1 AND l.revoked = 0 AND l.product = ?`,
          )
          .get(cleanProduct) as { cnt: number })
      : (this.db
          .prepare(
            `SELECT COUNT(*) AS cnt
             FROM commerce_activations a
             JOIN commerce_licenses l ON l.license_id = a.license_id
             WHERE a.active = 1 AND l.revoked = 0`,
          )
          .get() as { cnt: number });

    return {
      products,
      product: cleanProduct,
      currencies,
      orderCount: orders.length,
      refundCount: refunds.length,
      activeLicenses,
      revokedLicenses,
      activeDevices: Number(activeDevicesRow.cnt),
      ...usageEnvelope(llmRows, cachedTokens, uncachedTokens, sawTokenCounts, ratioBelow, sunkMinor),
    };
  }

  /**
   * Exports canonical 17-column trace records matching `data_analysis` `TRACE_COLUMNS`
   * for every order, refund, and device activation.
   */
  public exportTraces(product?: string): TraceRecord[] {
    const cleanProduct = product?.trim();
    const orders = this.listOrders(cleanProduct);
    const refunds = this.listRefunds(cleanProduct);

    const activationRows = cleanProduct
      ? (this.db
          .prepare(
            `SELECT a.*, l.product, l.plan, l.customer_id, l.order_id
             FROM commerce_activations a
             JOIN commerce_licenses l ON l.license_id = a.license_id
             WHERE l.product = ?
             ORDER BY a.activated_at ASC`,
          )
          .all(cleanProduct) as Record<string, unknown>[])
      : (this.db
          .prepare(
            `SELECT a.*, l.product, l.plan, l.customer_id, l.order_id
             FROM commerce_activations a
             JOIN commerce_licenses l ON l.license_id = a.license_id
             ORDER BY a.activated_at ASC`,
          )
          .all() as Record<string, unknown>[]);

    const traces: TraceRecord[] = [];

    for (const order of orders) {
      const traceId = shortHash(`trace:${order.product}:${order.orderId}`, 32);
      const orderSpanId = shortHash(`span:order:${order.product}:${order.orderId}`, 16);
      const createdAt = new Date(Date.parse(order.at)).toISOString();
      const tsMs = Date.parse(createdAt);
      const pageUrl = order.reference.startsWith("http")
        ? order.reference
        : `https://commerce.example.com/orders/${encodeURIComponent(order.orderId)}`;

      traces.push({
        event_id: `evt_order_${shortHash(`${order.product}:${order.orderId}`, 20)}`,
        trace_id: traceId,
        span_id: orderSpanId,
        parent_span_id: "",
        session_id: `sess_${shortHash(`${order.product}:${order.customerId}`, 16)}`,
        user_id: order.customerId,
        event_type: "commerce",
        event_name: "commerce.order.paid",
        service_name: "opc-commerce-kit",
        page_path: `/commerce/${order.product}/orders`,
        page_url: pageUrl,
        page_title: `Order ${order.orderId} (${order.plan})`,
        status_code: 200,
        duration_ms: 0,
        created_at: createdAt,
        timestamp_ms: tsMs,
        properties: JSON.stringify({
          product: order.product,
          orderId: order.orderId,
          provider: order.provider,
          plan: order.plan,
          currency: order.currency,
          grossMinor: order.grossMinor,
          feeMinor: order.feeMinor,
          licenseId: order.licenseId,
          maxDevices: order.maxDevices,
          features: order.features,
          reference: order.reference,
        }),
      });
    }

    for (const actRow of activationRows) {
      const actProduct = String(actRow.product);
      const actOrderId =
        actRow.order_id !== null && actRow.order_id !== undefined ? String(actRow.order_id) : null;
      const licenseId = String(actRow.license_id);
      const activationId = String(actRow.activation_id);
      const deviceId = String(actRow.device_id);
      const deviceName = String(actRow.device_name);
      const customerId = String(actRow.customer_id);
      const plan = String(actRow.plan);
      const createdAt = new Date(Date.parse(String(actRow.activated_at))).toISOString();
      const tsMs = Date.parse(createdAt);

      const traceId = actOrderId
        ? shortHash(`trace:${actProduct}:${actOrderId}`, 32)
        : shortHash(`trace:${actProduct}:${licenseId}`, 32);
      const parentSpanId = actOrderId
        ? shortHash(`span:order:${actProduct}:${actOrderId}`, 16)
        : "";
      const spanId = shortHash(`span:activation:${activationId}`, 16);

      traces.push({
        event_id: `evt_act_${shortHash(activationId, 20)}`,
        trace_id: traceId,
        span_id: spanId,
        parent_span_id: parentSpanId,
        session_id: `sess_${shortHash(`${actProduct}:${customerId}`, 16)}`,
        user_id: customerId,
        event_type: "entitlement",
        event_name: "commerce.license.activated",
        service_name: "opc-commerce-kit",
        page_path: `/commerce/${actProduct}/activations`,
        page_url: `https://commerce.example.com/licenses/${encodeURIComponent(licenseId)}/activations`,
        page_title: `Device Activation ${deviceName}`,
        status_code: 200,
        duration_ms: 0,
        created_at: createdAt,
        timestamp_ms: tsMs,
        properties: JSON.stringify({
          product: actProduct,
          licenseId,
          orderId: actOrderId,
          plan,
          activationId,
          deviceId,
          deviceName,
          active: Number(actRow.active) === 1,
        }),
      });
    }

    for (const refund of refunds) {
      const traceId = shortHash(`trace:${refund.product}:${refund.orderId}`, 32);
      const parentSpanId = shortHash(`span:order:${refund.product}:${refund.orderId}`, 16);
      const spanId = shortHash(`span:refund:${refund.product}:${refund.refundId}`, 16);
      const createdAt = new Date(Date.parse(refund.at)).toISOString();
      const tsMs = Date.parse(createdAt);
      const pageUrl = refund.reference.startsWith("http")
        ? refund.reference
        : `https://commerce.example.com/refunds/${encodeURIComponent(refund.refundId)}`;

      traces.push({
        event_id: `evt_rfnd_${shortHash(`${refund.product}:${refund.refundId}`, 20)}`,
        trace_id: traceId,
        span_id: spanId,
        parent_span_id: parentSpanId,
        session_id: `sess_${shortHash(`${refund.product}:${refund.customerId}`, 16)}`,
        user_id: refund.customerId,
        event_type: "commerce",
        event_name: "commerce.order.refunded",
        service_name: "opc-commerce-kit",
        page_path: `/commerce/${refund.product}/refunds`,
        page_url: pageUrl,
        page_title: `Refund ${refund.refundId}`,
        status_code: 200,
        duration_ms: 0,
        created_at: createdAt,
        timestamp_ms: tsMs,
        properties: JSON.stringify({
          product: refund.product,
          refundId: refund.refundId,
          orderId: refund.orderId,
          provider: refund.provider,
          currency: refund.currency,
          amountMinor: refund.amountMinor,
          reason: refund.reason,
          reference: refund.reference,
        }),
      });
    }

    traces.sort((a, b) => a.timestamp_ms - b.timestamp_ms);
    return traces;
  }

  /**
   * Combines recorded orders (credit/revenue) and FinOps cost entries (debit/COGS)
   * sorted chronologically with `LEDGER_COLUMNS`.
   */
  public exportLedger(product?: string): LedgerEntry[] {
    const cleanProduct = product?.trim();
    const orders = this.listOrders(cleanProduct);
    const costs = this.listCosts(cleanProduct);

    const normalizeTimestamp = (raw: string): { timestamp: string; epochMs: number } => {
      const parsed = Date.parse(raw);
      if (!Number.isNaN(parsed)) {
        return { timestamp: new Date(parsed).toISOString(), epochMs: parsed };
      }
      return { timestamp: raw, epochMs: Number.POSITIVE_INFINITY };
    };

    const decorated: Array<{ entry: LedgerEntry; epochMs: number; seq: number }> = [];
    let seq = 0;

    for (const order of orders) {
      const { timestamp, epochMs } = normalizeTimestamp(order.at);
      decorated.push({
        epochMs,
        seq: seq++,
        entry: {
          timestamp,
          entry_type: "order",
          id: order.orderId,
          product: order.product,
          currency: order.currency,
          amount_minor: order.grossMinor,
          fee_minor: order.feeMinor,
          category_or_provider: order.provider,
          reference: order.reference,
        },
      });
    }

    for (const cost of costs) {
      const { timestamp, epochMs } = normalizeTimestamp(cost.at);
      decorated.push({
        epochMs,
        seq: seq++,
        entry: {
          timestamp,
          entry_type: "cost",
          id: cost.costId,
          product: cost.product,
          currency: cost.currency,
          amount_minor: cost.amountMinor,
          fee_minor: 0,
          category_or_provider: cost.category,
          reference: cost.reference,
        },
      });
    }

    decorated.sort((a, b) => {
      if (a.epochMs !== b.epochMs) {
        return a.epochMs - b.epochMs;
      }
      if (a.entry.timestamp !== b.entry.timestamp) {
        return a.entry.timestamp.localeCompare(b.entry.timestamp);
      }
      if (a.entry.entry_type !== b.entry.entry_type) {
        return a.entry.entry_type === "order" ? -1 : 1;
      }
      return a.seq - b.seq;
    });

    return decorated.map((d) => d.entry);
  }
}
