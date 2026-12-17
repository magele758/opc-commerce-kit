#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { syncOrderToOpcOs, syncTracesToDataAnalysis } from "./bridge.ts";
import { generateLicenseKeyPair, signLicense, verifyLicenseOffline } from "./license.ts";
import { createCommerceServer, DEFAULT_HOST, DEFAULT_PORT } from "./server.ts";
import {
  CommerceStore,
  LEDGER_COLUMNS,
  TRACE_COLUMNS,
  buildDoctorReport,
  formatLedgerCsv,
  listDoctorAiProducts,
  type CostCategory,
} from "./store.ts";

const CLI_FLAG_ALIASES: Record<string, string> = {
  "--cached_input_tokens": "--cached-input-tokens",
  "--uncached_input_tokens": "--uncached-input-tokens",
  "--output_tokens": "--output-tokens",
  "--reasoning_tokens": "--reasoning-tokens",
  "--cache_hit_ratio": "--cache-hit-ratio",
  "--ai_product": "--ai-product",
  "--aiProduct": "--ai-product",
  "--ai-products": "--ai-product",
  "--ai_products": "--ai-product",
  "--aiProducts": "--ai-product",
};

function normalizeCliArgv(argv: string[]): string[] {
  return argv.map((arg) => {
    const eq = arg.indexOf("=");
    const key = eq === -1 ? arg : arg.slice(0, eq);
    const mapped = CLI_FLAG_ALIASES[key];
    if (!mapped) return arg;
    return eq === -1 ? mapped : `${mapped}${arg.slice(eq)}`;
  });
}

function optionalCliNumber(value: unknown): number | undefined {
  if (typeof value !== "string" || value.trim() === "") return undefined;
  return Number(value);
}

function cliAiProducts(value: unknown): string[] {
  if (Array.isArray(value)) {
    return listDoctorAiProducts(undefined, value.map((item) => String(item)));
  }
  if (typeof value === "string") return listDoctorAiProducts(value);
  return [];
}

const HELP_TEXT = `opc-commerce-kit v0.1.0 — Commercial Monetization, Ed25519 Licensing & FinOps Engine

Usage:
  opc-commerce <command> [options]

Commands:
  serve           Start the HTTP API & Webhook server (default 127.0.0.1:52331)
  keygen          Generate a fresh Ed25519 license keypair
  issue           Issue a signed OPCL1 license token
  verify          Verify an OPCL1 license token (offline PEM or SQLite store)
  order           Record an order, issue license, and optionally sync to opc-os
  cost            Record a FinOps cost. Optional: --model --cached-input-tokens --uncached-input-tokens --output-tokens --reasoning-tokens --cache-hit-ratio --outcome --source
  summary         Print revenue, COGS, net margin, license & active seat summary
  doctor          Inspect SQLite integrity, active Ed25519 key, and store counts (--ai-product)
  export-ledger   Export chronological orders & FinOps COGS ledger (--format csv|json)
  export-traces   Export 17-column trace records for data_analysis
  sync            Sync orders to opc-os and/or traces to data_analysis

Global Options:
  --db <path>     SQLite database path (default: $OPC_COMMERCE_DB or data/commerce.db)
  -h, --help      Show this help message
`;

function parseCsv(val: string | undefined): string[] {
  if (!val) return [];
  return val
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export interface CliIo {
  stdout?: (chunk: string) => void;
}

export async function runCli(
  argv: string[] = process.argv.slice(2),
  io?: CliIo,
): Promise<number> {
  const writeOut = io?.stdout ?? ((chunk: string) => { process.stdout.write(chunk); });
  const { values, positionals } = parseArgs({
    args: normalizeCliArgv(argv),
    allowPositionals: true,
    strict: false,
    options: {
      help: { type: "boolean", short: "h" },
      db: { type: "string" },
      host: { type: "string" },
      port: { type: "string" },
      "allow-unsigned-generic": { type: "boolean" },
      "out-dir": { type: "string" },
      out: { type: "string" },
      format: { type: "string" },
      product: { type: "string" },
      plan: { type: "string" },
      customer: { type: "string" },
      "order-id": { type: "string" },
      "cost-id": { type: "string" },
      "license-id": { type: "string" },
      features: { type: "string" },
      feature: { type: "string" },
      "max-devices": { type: "string" },
      "expires-at": { type: "string" },
      "private-key-file": { type: "string" },
      "public-key-file": { type: "string" },
      token: { type: "string" },
      now: { type: "string" },
      currency: { type: "string" },
      "gross-minor": { type: "string" },
      "fee-minor": { type: "string" },
      "amount-minor": { type: "string" },
      category: { type: "string" },
      provider: { type: "string" },
      note: { type: "string" },
      reference: { type: "string" },
      target: { type: "string" },
      "opc-os-url": { type: "string" },
      "opc-os-token": { type: "string" },
      "trial-id": { type: "string" },
      "data-analysis-url": { type: "string" },
      "session-id": { type: "string" },
      "dataset-name": { type: "string" },
      model: { type: "string" },
      "cached-input-tokens": { type: "string" },
      "uncached-input-tokens": { type: "string" },
      "output-tokens": { type: "string" },
      "reasoning-tokens": { type: "string" },
      "cache-hit-ratio": { type: "string" },
      outcome: { type: "string" },
      source: { type: "string" },
      "ai-product": { type: "string", multiple: true },
    },
  });

  const command = positionals[0];
  if (!command || command === "help" || values.help === true) {
    writeOut(`${HELP_TEXT}\n`);
    return 0;
  }

  const dbPath =
    typeof values.db === "string"
      ? values.db
      : (process.env.OPC_COMMERCE_DB ?? "data/commerce.db");

  switch (command) {
    case "serve": {
      const host = typeof values.host === "string" ? values.host : DEFAULT_HOST;
      const port =
        typeof values.port === "string"
          ? Number(values.port)
          : process.env.PORT
            ? Number(process.env.PORT)
            : DEFAULT_PORT;

      const app = createCommerceServer({
        dbPath,
        host,
        port,
        allowUnsignedGeneric: values["allow-unsigned-generic"] === true,
      });

      const info = await app.start(port, host);
      const { keyId } = app.store.getPublicKey();
      writeOut(
        `${JSON.stringify({
          ok: true,
          event: "server_started",
          url: info.url,
          dbPath,
          keyId,
        })}\n`,
      );

      await new Promise<void>((resolveStop) => {
        const shutdown = () => {
          void app.close().finally(() => resolveStop());
        };
        process.once("SIGINT", shutdown);
        process.once("SIGTERM", shutdown);
      });
      return 0;
    }

    case "keygen": {
      const kp = generateLicenseKeyPair();
      if (typeof values["out-dir"] === "string" && values["out-dir"].trim()) {
        const outDir = resolve(values["out-dir"].trim());
        mkdirSync(outDir, { recursive: true });
        const pubPath = join(outDir, `${kp.keyId}.pub.pem`);
        const privPath = join(outDir, `${kp.keyId}.priv.pem`);
        writeFileSync(pubPath, kp.publicKeyPem, { mode: 0o644 });
        writeFileSync(privPath, kp.privateKeyPem, { mode: 0o600 });
        writeOut(
          `${JSON.stringify({ keyId: kp.keyId, publicKeyPath: pubPath, privateKeyPath: privPath }, null, 2)}\n`,
        );
        return 0;
      }
      writeOut(`${JSON.stringify(kp, null, 2)}\n`);
      return 0;
    }

    case "issue": {
      const product = typeof values.product === "string" ? values.product.trim() : "";
      const customerId = typeof values.customer === "string" ? values.customer.trim() : "";
      if (!product || !customerId) {
        throw new Error("issue requires --product <slug> and --customer <id>");
      }
      const plan = typeof values.plan === "string" ? values.plan.trim() : "pro";
      const orderId = typeof values["order-id"] === "string" ? values["order-id"].trim() : undefined;
      const licenseId =
        typeof values["license-id"] === "string"
          ? values["license-id"].trim()
          : `lic_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const features = parseCsv(typeof values.features === "string" ? values.features : undefined);
      const maxDevices =
        typeof values["max-devices"] === "string" ? Number(values["max-devices"]) : 1;
      const expiresAt =
        typeof values["expires-at"] === "string" ? values["expires-at"].trim() : null;

      if (typeof values["private-key-file"] === "string") {
        const privPem = readFileSync(resolve(values["private-key-file"]), "utf8");
        const issuedAt = new Date().toISOString();
        const payload = {
          licenseId,
          product,
          plan,
          customerId,
          ...(orderId ? { orderId } : {}),
          features,
          maxDevices,
          issuedAt,
          expiresAt,
        };
        const licenseKey = signLicense(payload, privPem);
        writeOut(`${JSON.stringify({ licenseKey, payload }, null, 2)}\n`);
        return 0;
      }

      const store = new CommerceStore({ dbPath });
      try {
        const license = store.issueManualLicense({
          licenseId,
          product,
          plan,
          customerId,
          orderId,
          features,
          maxDevices,
          expiresAt,
        });
        writeOut(`${JSON.stringify({ license }, null, 2)}\n`);
      } finally {
        store.close();
      }
      return 0;
    }

    case "verify": {
      const token =
        typeof values.token === "string"
          ? values.token.trim()
          : (positionals[1]?.trim() ?? "");
      if (!token) {
        throw new Error("verify requires --token <OPCL1...> (or positional token argument)");
      }
      const verifyOptions = {
        ...(typeof values.product === "string" ? { product: values.product.trim() } : {}),
        ...(typeof values.feature === "string" ? { requiredFeature: values.feature.trim() } : {}),
        ...(typeof values.now === "string" ? { now: values.now.trim() } : {}),
      };

      if (typeof values["public-key-file"] === "string") {
        const pubPem = readFileSync(resolve(values["public-key-file"]), "utf8");
        const result = verifyLicenseOffline(token, pubPem, verifyOptions);
        writeOut(`${JSON.stringify(result, null, 2)}\n`);
        return result.valid ? 0 : 1;
      }

      const store = new CommerceStore({ dbPath });
      try {
        const result = store.verifyLicense(token, verifyOptions);
        writeOut(`${JSON.stringify(result, null, 2)}\n`);
        return result.valid ? 0 : 1;
      } finally {
        store.close();
      }
    }

    case "order": {
      const product = typeof values.product === "string" ? values.product.trim() : "";
      const orderId = typeof values["order-id"] === "string" ? values["order-id"].trim() : "";
      const customerId = typeof values.customer === "string" ? values.customer.trim() : "";
      const grossRaw = typeof values["gross-minor"] === "string" ? values["gross-minor"] : "";
      if (!product || !orderId || !customerId || !grossRaw) {
        throw new Error(
          "order requires --product <slug> --order-id <id> --customer <id> --gross-minor <int>",
        );
      }

      const store = new CommerceStore({ dbPath });
      try {
        const { order, license, created } = store.recordOrder({
          product,
          orderId,
          customerId,
          grossMinor: Number(grossRaw),
          feeMinor: typeof values["fee-minor"] === "string" ? Number(values["fee-minor"]) : 0,
          currency: typeof values.currency === "string" ? values.currency : "USD",
          plan: typeof values.plan === "string" ? values.plan : "pro",
          provider: typeof values.provider === "string" ? values.provider : "manual",
          features: parseCsv(typeof values.features === "string" ? values.features : undefined),
          maxDevices:
            typeof values["max-devices"] === "string" ? Number(values["max-devices"]) : 1,
          expiresAt:
            typeof values["expires-at"] === "string" ? values["expires-at"].trim() : null,
          reference: typeof values.reference === "string" ? values.reference : undefined,
        });

        const opcOsUrl = (
          typeof values["opc-os-url"] === "string"
            ? values["opc-os-url"]
            : (process.env.OPC_OS_URL ?? "")
        ).trim();
        let sync: unknown = null;
        if (opcOsUrl) {
          const opcOsToken =
            typeof values["opc-os-token"] === "string"
              ? values["opc-os-token"]
              : (process.env.OPC_OS_TOKEN ?? "");
          const trialId =
            typeof values["trial-id"] === "string"
              ? values["trial-id"]
              : process.env.OPC_OS_TRIAL_ID;
          sync = await syncOrderToOpcOs(order, {
            opcOsUrl,
            opcOsToken,
            ...(trialId ? { trialId } : {}),
          });
        }

        writeOut(`${JSON.stringify({ order, license, created, sync }, null, 2)}\n`);
      } finally {
        store.close();
      }
      return 0;
    }

    case "cost": {
      const product = typeof values.product === "string" ? values.product.trim() : "";
      const category = typeof values.category === "string" ? values.category.trim() : "";
      const amountRaw = typeof values["amount-minor"] === "string" ? values["amount-minor"] : "";
      if (!product || !category || !amountRaw) {
        throw new Error(
          "cost requires --product <slug> --category <llm_tokens|infra|channel_fee|mor_fee|other> --amount-minor <int>",
        );
      }

      const store = new CommerceStore({ dbPath });
      try {
        const result = store.recordCost({
          costId: typeof values["cost-id"] === "string" ? values["cost-id"] : undefined,
          product,
          category: category as CostCategory,
          amountMinor: Number(amountRaw),
          currency: typeof values.currency === "string" ? values.currency : "USD",
          note: typeof values.note === "string" ? values.note : undefined,
          reference: typeof values.reference === "string" ? values.reference : undefined,
          model: typeof values.model === "string" ? values.model : undefined,
          cached_input_tokens: optionalCliNumber(values["cached-input-tokens"]),
          uncached_input_tokens: optionalCliNumber(values["uncached-input-tokens"]),
          output_tokens: optionalCliNumber(values["output-tokens"]),
          reasoning_tokens: optionalCliNumber(values["reasoning-tokens"]),
          cache_hit_ratio: optionalCliNumber(values["cache-hit-ratio"]),
          outcome: typeof values.outcome === "string" ? values.outcome : undefined,
          source: typeof values.source === "string" ? values.source : undefined,
        });
        writeOut(`${JSON.stringify(result, null, 2)}\n`);
      } finally {
        store.close();
      }
      return 0;
    }

    case "summary": {
      const product = typeof values.product === "string" ? values.product.trim() : undefined;
      const store = new CommerceStore({ dbPath });
      try {
        const result = store.summary(product);
        writeOut(`${JSON.stringify(result, null, 2)}\n`);
      } finally {
        store.close();
      }
      return 0;
    }

    case "doctor": {
      const aiProducts = cliAiProducts(values["ai-product"]);
      let store: CommerceStore | undefined;
      try {
        store = new CommerceStore({ dbPath });
        const report = store.buildDoctor({
          nodeVersion: process.version,
          dbPath,
          nodeEnv: process.env.NODE_ENV,
          allowUnsignedGeneric: process.env.ALLOW_UNSIGNED_GENERIC,
          aiProducts,
        });
        writeOut(JSON.stringify(report, null, 2) + "\n");
        return report.ok ? 0 : 1;
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        const report = buildDoctorReport({
          nodeVersion: process.version,
          dbPath,
          dbIntegrity: "error: " + message,
          keyId: "",
          ordersCount: 0,
          activeLicensesCount: 0,
          warnings: ["Failed to inspect SQLite store: " + message],
          nodeEnv: process.env.NODE_ENV,
          allowUnsignedGeneric: process.env.ALLOW_UNSIGNED_GENERIC,
          aiProducts,
          llmTokensMinorByProduct: Object.fromEntries(aiProducts.map((product) => [product, 0])),
        });
        writeOut(JSON.stringify(report, null, 2) + "\n");
        return 1;
      } finally {
        store?.close();
      }
    }

    case "export-ledger": {
      const product =
        typeof values.product === "string" && values.product.trim()
          ? values.product.trim()
          : undefined;
      const format =
        typeof values.format === "string" && values.format.trim()
          ? values.format.trim().toLowerCase()
          : "json";
      if (format !== "json" && format !== "csv") {
        throw new Error(`export-ledger --format must be "json" or "csv" (received "${format}")`);
      }

      const store = new CommerceStore({ dbPath });
      try {
        const entries = store.exportLedger(product);
        const output =
          format === "csv"
            ? formatLedgerCsv(entries)
            : JSON.stringify(
                { columns: LEDGER_COLUMNS, count: entries.length, entries },
                null,
                2,
              );

        if (typeof values.out === "string" && values.out.trim()) {
          const outPath = resolve(values.out.trim());
          mkdirSync(resolve(outPath, ".."), { recursive: true });
          writeFileSync(outPath, `${output}\n`, "utf8");
          writeOut(
            `${JSON.stringify({ ok: true, format, out: outPath, count: entries.length })}\n`,
          );
        } else {
          writeOut(`${output}\n`);
        }
      } finally {
        store.close();
      }
      return 0;
    }

    case "export-traces": {
      const product = typeof values.product === "string" ? values.product.trim() : undefined;
      const store = new CommerceStore({ dbPath });
      try {
        const records = store.exportTraces(product);
        const output = JSON.stringify(
          { columns: TRACE_COLUMNS, count: records.length, records },
          null,
          2,
        );
        if (typeof values.out === "string" && values.out.trim()) {
          const outPath = resolve(values.out.trim());
          mkdirSync(resolve(outPath, ".."), { recursive: true });
          writeFileSync(outPath, `${output}\n`, "utf8");
          writeOut(
            `${JSON.stringify({ ok: true, out: outPath, count: records.length })}\n`,
          );
        } else {
          writeOut(`${output}\n`);
        }
      } finally {
        store.close();
      }
      return 0;
    }

    case "sync": {
      const target = (typeof values.target === "string" ? values.target : "all").toLowerCase();
      const product = typeof values.product === "string" ? values.product.trim() : undefined;
      const opcOsUrl = (
        typeof values["opc-os-url"] === "string"
          ? values["opc-os-url"]
          : (process.env.OPC_OS_URL ?? "")
      ).trim();
      const opcOsToken =
        typeof values["opc-os-token"] === "string"
          ? values["opc-os-token"]
          : (process.env.OPC_OS_TOKEN ?? "");
      const trialId =
        typeof values["trial-id"] === "string"
          ? values["trial-id"]
          : process.env.OPC_OS_TRIAL_ID;
      const dataAnalysisUrl = (
        typeof values["data-analysis-url"] === "string"
          ? values["data-analysis-url"]
          : (process.env.DATA_ANALYSIS_URL ?? "")
      ).trim();

      const store = new CommerceStore({ dbPath });
      try {
        const report: Record<string, unknown> = {};

        if (target === "opc-os" || (target === "all" && opcOsUrl)) {
          if (!opcOsUrl) {
            throw new Error("opc-os sync requires --opc-os-url or OPC_OS_URL");
          }
          const orders = store.listOrders(product);
          const outcomes = [];
          for (const order of orders) {
            outcomes.push(
              await syncOrderToOpcOs(order, {
                opcOsUrl,
                opcOsToken,
                ...(trialId ? { trialId } : {}),
              }),
            );
          }
          report.opcOs = {
            ok: outcomes.every((o) => o.ok),
            syncedCount: outcomes.length,
            results: outcomes,
          };
        }

        if (target === "data-analysis" || (target === "all" && dataAnalysisUrl)) {
          if (!dataAnalysisUrl) {
            throw new Error(
              "data-analysis sync requires --data-analysis-url or DATA_ANALYSIS_URL",
            );
          }
          const records = store.exportTraces(product);
          report.dataAnalysis = await syncTracesToDataAnalysis(records, {
            dataAnalysisUrl,
            sessionId:
              typeof values["session-id"] === "string" ? values["session-id"] : undefined,
            datasetName:
              typeof values["dataset-name"] === "string" ? values["dataset-name"] : undefined,
          });
        }

        if (Object.keys(report).length === 0) {
          throw new Error(
            "Nothing synced: specify --opc-os-url / OPC_OS_URL and/or --data-analysis-url / DATA_ANALYSIS_URL",
          );
        }

        writeOut(`${JSON.stringify(report, null, 2)}\n`);
      } finally {
        store.close();
      }
      return 0;
    }

    default:
      throw new Error(`Unknown command "${command}". Run "opc-commerce --help" for usage.`);
  }
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isMain) {
  runCli().then(
    (code) => {
      process.exitCode = code;
    },
    (err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Error: ${message}\n`);
      process.exitCode = 1;
    },
  );
}
