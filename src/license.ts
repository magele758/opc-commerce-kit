import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";

export const LICENSE_TOKEN_PREFIX = "OPCL1" as const;

export interface LicensePayload {
  licenseId: string;
  product: string;
  plan: string;
  customerId: string;
  orderId?: string;
  features: string[];
  maxDevices: number;
  issuedAt: string;
  expiresAt: string | null;
}

export interface LicenseKeyPair {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

export interface VerifyLicenseOptions {
  product?: string;
  requiredFeature?: string;
  now?: string;
}

export interface VerifyLicenseResult {
  valid: boolean;
  reason?: string;
  payload?: LicensePayload;
}

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const ED25519_SIG_BYTE_LENGTH = 64;

function isValidIsoTimestamp(value: string): boolean {
  return typeof value === "string" && value.trim().length > 0 && !Number.isNaN(Date.parse(value));
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

export function validateLicensePayload(candidate: unknown): candidate is LicensePayload {
  if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
    return false;
  }
  const obj = candidate as Record<string, unknown>;
  if (!isNonEmptyString(obj.licenseId)) return false;
  if (!isNonEmptyString(obj.product)) return false;
  if (!isNonEmptyString(obj.plan)) return false;
  if (!isNonEmptyString(obj.customerId)) return false;
  if (obj.orderId !== undefined && typeof obj.orderId !== "string") return false;
  if (!Array.isArray(obj.features) || !obj.features.every((f) => typeof f === "string")) {
    return false;
  }
  if (
    typeof obj.maxDevices !== "number" ||
    !Number.isInteger(obj.maxDevices) ||
    obj.maxDevices < 1
  ) {
    return false;
  }
  if (typeof obj.issuedAt !== "string" || !isValidIsoTimestamp(obj.issuedAt)) {
    return false;
  }
  if (
    obj.expiresAt !== null &&
    (typeof obj.expiresAt !== "string" || !isValidIsoTimestamp(obj.expiresAt))
  ) {
    return false;
  }
  return true;
}

/**
 * Computes deterministic 12-hex-char keyId from Ed25519 SPKI DER SHA-256.
 */
export function deriveKeyId(publicKeyPem: string): string {
  const pubKey = createPublicKey(publicKeyPem);
  if (pubKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected ed25519 public key, received ${String(pubKey.asymmetricKeyType)}`);
  }
  const spkiDer = pubKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(spkiDer).digest("hex").slice(0, 12);
}

/**
 * Generates an Ed25519 PEM keypair and deterministic 12-char hex keyId.
 */
export function generateLicenseKeyPair(): LicenseKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const keyId = deriveKeyId(publicKey);
  return {
    keyId,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
  };
}

/**
 * Signs a LicensePayload into a compact offline token:
 * `OPCL1.<payload_base64url>.<sig_base64url>`
 */
export function signLicense(payload: LicensePayload, privateKeyPem: string): string {
  if (!validateLicensePayload(payload)) {
    throw new Error("Invalid LicensePayload schema");
  }
  const privKey = createPrivateKey(privateKeyPem);
  if (privKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected ed25519 private key, received ${String(privKey.asymmetricKeyType)}`);
  }

  const canonicalPayload: LicensePayload = {
    licenseId: payload.licenseId,
    product: payload.product,
    plan: payload.plan,
    customerId: payload.customerId,
    ...(payload.orderId !== undefined ? { orderId: payload.orderId } : {}),
    features: [...payload.features],
    maxDevices: payload.maxDevices,
    issuedAt: payload.issuedAt,
    expiresAt: payload.expiresAt,
  };

  const payloadB64 = Buffer.from(JSON.stringify(canonicalPayload), "utf8").toString("base64url");
  const signingInput = Buffer.from(`${LICENSE_TOKEN_PREFIX}.${payloadB64}`, "utf8");
  const signature = cryptoSign(null, signingInput, privKey);
  const sigB64 = signature.toString("base64url");

  return `${LICENSE_TOKEN_PREFIX}.${payloadB64}.${sigB64}`;
}

/**
 * Zero-dependency offline license verifier.
 * Validates prefix, canonical base64url segments, Ed25519 signature, JSON schema,
 * optional product match, expiration (`expiresAt`), and optional `requiredFeature`.
 */
export function verifyLicenseOffline(
  token: string,
  publicKeyPem: string,
  options?: VerifyLicenseOptions,
): VerifyLicenseResult {
  if (typeof token !== "string" || token.length === 0) {
    return { valid: false, reason: "malformed_token" };
  }

  const parts = token.split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "malformed_token" };
  }

  const [prefix, payloadB64, sigB64] = parts;
  if (prefix !== LICENSE_TOKEN_PREFIX) {
    return { valid: false, reason: "invalid_prefix" };
  }

  if (!payloadB64 || !sigB64 || !BASE64URL_RE.test(payloadB64) || !BASE64URL_RE.test(sigB64)) {
    return { valid: false, reason: "invalid_encoding" };
  }

  const payloadBuf = Buffer.from(payloadB64, "base64url");
  const sigBuf = Buffer.from(sigB64, "base64url");
  if (
    payloadBuf.toString("base64url") !== payloadB64 ||
    sigBuf.toString("base64url") !== sigB64 ||
    sigBuf.length !== ED25519_SIG_BYTE_LENGTH
  ) {
    return { valid: false, reason: "invalid_signature" };
  }

  let pubKey: ReturnType<typeof createPublicKey>;
  try {
    pubKey = createPublicKey(publicKeyPem);
  } catch {
    return { valid: false, reason: "invalid_public_key" };
  }
  if (pubKey.asymmetricKeyType !== "ed25519") {
    return { valid: false, reason: "invalid_public_key" };
  }

  const signingInput = Buffer.from(`${LICENSE_TOKEN_PREFIX}.${payloadB64}`, "utf8");
  let sigOk = false;
  try {
    sigOk = cryptoVerify(null, signingInput, pubKey, sigBuf);
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { valid: false, reason: "invalid_signature" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(payloadBuf.toString("utf8"));
  } catch {
    return { valid: false, reason: "invalid_payload_json" };
  }

  if (!validateLicensePayload(parsed)) {
    return { valid: false, reason: "invalid_payload_schema" };
  }

  if (options?.product !== undefined && parsed.product !== options.product) {
    return { valid: false, reason: "product_mismatch" };
  }

  let nowMs = Date.now();
  if (options?.now !== undefined) {
    nowMs = Date.parse(options.now);
    if (Number.isNaN(nowMs)) {
      return { valid: false, reason: "invalid_now_timestamp" };
    }
  }

  if (parsed.expiresAt !== null) {
    const expiresMs = Date.parse(parsed.expiresAt);
    if (nowMs >= expiresMs) {
      return { valid: false, reason: "license_expired" };
    }
  }

  if (
    options?.requiredFeature !== undefined &&
    !parsed.features.includes(options.requiredFeature)
  ) {
    return { valid: false, reason: "missing_required_feature" };
  }

  return {
    valid: true,
    payload: parsed,
  };
}
