import type { OrderRecord, TraceRecord } from "./store.ts";

export interface OpcOsSyncConfig {
  opcOsUrl: string;
  opcOsToken: string;
  trialId?: string;
}

export interface BridgeHttpOutcome {
  ok: boolean;
  status: number;
  url: string;
  body: unknown;
}

export interface SyncOrderToOpcOsResult {
  ok: boolean;
  orderId: string;
  growthEvent: BridgeHttpOutcome;
  trialEvidence?: BridgeHttpOutcome;
}

export interface DataAnalysisSyncConfig {
  dataAnalysisUrl: string;
  sessionId?: string;
  datasetName?: string;
}

export interface SyncTracesToDataAnalysisResult {
  ok: boolean;
  status: number;
  url: string;
  sessionId: string;
  datasetName: string;
  recordCount: number;
  body: unknown;
}

async function postJson(
  url: string,
  payload: unknown,
  headers?: Record<string, string>,
): Promise<BridgeHttpOutcome> {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(headers ?? {}),
    },
    body: JSON.stringify(payload),
  });

  const text = await response.text();
  let parsedBody: unknown = text;
  if (text.length > 0) {
    try {
      parsedBody = JSON.parse(text);
    } catch {
      parsedBody = text;
    }
  } else {
    parsedBody = null;
  }

  return {
    ok: response.ok,
    status: response.status,
    url,
    body: parsedBody,
  };
}

/**
 * Pushes a commercial order into `opc-os` growth funnel events and (optionally) business trial revenue evidence.
 */
export async function syncOrderToOpcOs(
  order: Pick<
    OrderRecord,
    "product" | "customerId" | "orderId" | "plan" | "currency" | "grossMinor" | "at" | "reference"
  >,
  config: OpcOsSyncConfig,
): Promise<SyncOrderToOpcOsResult> {
  const baseUrl = config.opcOsUrl.trim().replace(/\/+$/, "");
  if (!baseUrl) {
    throw new Error("opcOsUrl is required");
  }

  const authHeaders: Record<string, string> = {
    Authorization: `Bearer ${config.opcOsToken}`,
  };

  const growthUrl = `${baseUrl}/api/zoom/growth/events`;
  const growthEvent = await postJson(
    growthUrl,
    {
      product: order.product,
      customerId: order.customerId,
      eventId: `commerce-order-${order.orderId}`,
      kind: "order",
      orderId: order.orderId,
      at: order.at,
      reference: order.reference,
    },
    authHeaders,
  );

  let trialEvidence: BridgeHttpOutcome | undefined;
  const trialId = config.trialId?.trim();
  if (trialId) {
    const evidenceUrl = `${baseUrl}/api/opc/business/trials/${encodeURIComponent(trialId)}/evidence`;
    trialEvidence = await postJson(
      evidenceUrl,
      {
        eventId: `receipt-${order.orderId}`,
        kind: "receipt",
        currency: order.currency,
        minor: order.grossMinor,
        note: `订单收款 ${order.orderId} (${order.plan})`,
        reference: order.reference,
      },
      authHeaders,
    );
  }

  const allOk = growthEvent.ok && (trialEvidence ? trialEvidence.ok : true);
  return {
    ok: allOk,
    orderId: order.orderId,
    growthEvent,
    ...(trialEvidence ? { trialEvidence } : {}),
  };
}

/**
 * Pushes canonical 17-column trace records into `data_analysis` (`/api/v1/import/traces`).
 */
export async function syncTracesToDataAnalysis(
  records: TraceRecord[],
  config: DataAnalysisSyncConfig,
): Promise<SyncTracesToDataAnalysisResult> {
  const baseUrl = config.dataAnalysisUrl.trim().replace(/\/+$/, "");
  if (!baseUrl) {
    throw new Error("dataAnalysisUrl is required");
  }

  const sessionId = config.sessionId?.trim() || "opc_commercial";
  const datasetName = config.datasetName?.trim() || "opc_commerce_traces";
  const url = `${baseUrl}/api/v1/import/traces`;

  const outcome = await postJson(url, {
    session_id: sessionId,
    dataset_name: datasetName,
    records: records.map((r) => ({ ...r, status_code: String(r.status_code) })),
  });

  return {
    ok: outcome.ok,
    status: outcome.status,
    url,
    sessionId,
    datasetName,
    recordCount: records.length,
    body: outcome.body,
  };
}
