export const HEADER_WARN_BYTES = 8192;
export const HEADER_BLOCK_BYTES = 16384;
export const DEFAULT_SELF_HOURLY_LIMIT = 60;

export const FLAGS = {
  MISSING_OUTPUT_SCHEMA: 1 << 0,
  HEADER_OVERFLOW_16KB: 1 << 1, // > 16,384 B -> BLOCK (Node.js / undici default maxHeaderSize)
  EMPTY_OR_NON_JSON_200: 1 << 2,
  MISSING_REG_BACKREF: 1 << 3,
  PAYTO_MISMATCH: 1 << 4,
  LONG_REPLAY_TIMEOUT: 1 << 5,
  UNREACHABLE_ENDPOINT: 1 << 6,
  ZERO_SERVICES: 1 << 7,
  LARGE_HEADER_8KB: 1 << 8, // 8,193..16,384 B -> WARN only (does not crash default Node.js)
  NOT_PAYABLE: 1 << 9, // Non-402 response or 402 without valid non-empty accepts[] -> BLOCK
  NETWORK_MISMATCH: 1 << 10, // Requested network not offered in live accepts[] -> BLOCK
  BAD_USDT_DOMAIN: 1 << 11, // Celo USDT EIP-712 domain mismatch (causes EIP-3009 rejection) -> BLOCK
} as const;

export function decodeFlagNames(mask: number): string[] {
  const names: string[] = [];
  if (mask & FLAGS.MISSING_OUTPUT_SCHEMA) names.push("MISSING_OUTPUT_SCHEMA");
  if (mask & FLAGS.HEADER_OVERFLOW_16KB) names.push("HEADER_OVERFLOW_16KB");
  if (mask & FLAGS.EMPTY_OR_NON_JSON_200) names.push("EMPTY_OR_NON_JSON_200");
  if (mask & FLAGS.MISSING_REG_BACKREF) names.push("MISSING_REG_BACKREF");
  if (mask & FLAGS.PAYTO_MISMATCH) names.push("PAYTO_MISMATCH");
  if (mask & FLAGS.LONG_REPLAY_TIMEOUT) names.push("LONG_REPLAY_TIMEOUT");
  if (mask & FLAGS.UNREACHABLE_ENDPOINT) names.push("UNREACHABLE_ENDPOINT");
  if (mask & FLAGS.ZERO_SERVICES) names.push("ZERO_SERVICES");
  if (mask & FLAGS.LARGE_HEADER_8KB) names.push("LARGE_HEADER_8KB");
  if (mask & FLAGS.NOT_PAYABLE) names.push("NOT_PAYABLE");
  if (mask & FLAGS.NETWORK_MISMATCH) names.push("NETWORK_MISMATCH");
  if (mask & FLAGS.BAD_USDT_DOMAIN) names.push("BAD_USDT_DOMAIN");
  return names;
}

export function normalizeNetworkId(raw: string): string {
  const v = raw.trim().toLowerCase();
  if (v === "base" || v === "base-mainnet") return "eip155:8453";
  if (v === "celo" || v === "celo-mainnet") return "eip155:42220";
  return v;
}

export function networkMatches(declaredNetworks: string[], requestedNetwork: string): boolean {
  const want = normalizeNetworkId(requestedNetwork);
  if (!want) return true;
  return declaredNetworks.some((n) => normalizeNetworkId(n) === want);
}

export function safeBase64Decode(b64: string): string {
  const norm = b64.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

export function safeBase64Encode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export interface OutputDeclarationCheck {
  hasBazaarOutputExample: boolean;
  hasLegacyOutputSchema: boolean;
  hasOutputSchema: boolean;
}

/**
 * Checks both x402 v2 extensions.bazaar.info.output.example and legacy outputSchema fields.
 * Structured as a standalone helper for clean integration with external PRs (e.g. @vet402).
 */
export function extractOutputDeclaration(parsed: unknown): OutputDeclarationCheck {
  let hasBazaarOutputExample = false;
  let hasLegacyOutputSchema = false;

  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, any>;

    // x402 v2 bazaar extension
    const example = obj?.extensions?.bazaar?.info?.output?.example;
    if (example !== undefined && example !== null) {
      if (typeof example === "string") {
        if (example.trim().length > 0) hasBazaarOutputExample = true;
      } else if (Array.isArray(example)) {
        if (example.length > 0) hasBazaarOutputExample = true;
      } else if (typeof example === "object") {
        if (Object.keys(example).length > 0) hasBazaarOutputExample = true;
      } else {
        hasBazaarOutputExample = true;
      }
    }

    // Legacy v1 top-level or accepts[].outputSchema / extra.outputSchema
    if (obj.outputSchema && typeof obj.outputSchema === "object" && Object.keys(obj.outputSchema).length > 0) {
      hasLegacyOutputSchema = true;
    }
    if (Array.isArray(obj.accepts)) {
      for (const a of obj.accepts) {
        if (!a || typeof a !== "object") continue;
        const os = a.outputSchema || a.extra?.outputSchema;
        if (os && typeof os === "object" && Object.keys(os).length > 0) {
          hasLegacyOutputSchema = true;
        }
      }
    }
  }

  return {
    hasBazaarOutputExample,
    hasLegacyOutputSchema,
    hasOutputSchema: hasBazaarOutputExample || hasLegacyOutputSchema,
  };
}

export function classifyHeaderBytes(headerBytes: number): {
  flag: number;
  overflow16KB: boolean;
  largeWarn8KB: boolean;
} {
  if (headerBytes > HEADER_BLOCK_BYTES) {
    return { flag: FLAGS.HEADER_OVERFLOW_16KB, overflow16KB: true, largeWarn8KB: false };
  }
  if (headerBytes > HEADER_WARN_BYTES) {
    return { flag: FLAGS.LARGE_HEADER_8KB, overflow16KB: false, largeWarn8KB: true };
  }
  return { flag: 0, overflow16KB: false, largeWarn8KB: false };
}

export function computeX402Verdict(flags: number): "ALLOW" | "WARN" | "BLOCK" {
  if (
    flags &
    (FLAGS.HEADER_OVERFLOW_16KB |
      FLAGS.EMPTY_OR_NON_JSON_200 |
      FLAGS.PAYTO_MISMATCH |
      FLAGS.UNREACHABLE_ENDPOINT |
      FLAGS.NOT_PAYABLE |
      FLAGS.NETWORK_MISMATCH |
      FLAGS.BAD_USDT_DOMAIN)
  ) {
    return "BLOCK";
  }
  return flags !== 0 ? "WARN" : "ALLOW";
}

export function buildX402PaymentRequiredPayload(
  baseUrl: string,
  celoUsdc: string,
  ownerPayout: string
) {
  return {
    x402Version: 2,
    error: "Self Agent ID verification (up to 60/hr per human nullifier) or x402 USDC payment required for batch deep-audit",
    resource: {
      url: `${baseUrl}/api/v1/deep-audit`,
      description:
        "Batch preflight audit (up to 5 x402 URLs / ERC-8004 agents). Free for Self Agent ID verified humans (60/hr per humanNullifier).",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:42220",
        amount: "1000", // $0.001 USDC
        asset: celoUsdc,
        payTo: ownerPayout,
        maxTimeoutSeconds: 300,
        extra: {
          name: "USDC",
          version: "2",
        },
      },
    ],
    extensions: {
      bazaar: {
        info: {
          input: {
            type: "http",
            method: "POST",
            bodyType: "json",
            body: {
              urls: ["https://agentguard-brief.onrender.com/market-brief"],
              agentIds: [10364],
            },
          },
          output: {
            type: "json",
            example: {
              authTier: "x402-paid",
              selfAgentId: null,
              auditedAtUtc: "2026-12-24T00:00:00.000Z",
              results: [
                {
                  url: "https://agentguard-brief.onrender.com/market-brief",
                  verdict: "ALLOW",
                  riskFlags: 0,
                  flags: [],
                },
              ],
            },
          },
        },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          properties: {
            input: {
              type: "object",
              properties: {
                type: { type: "string", const: "http" },
                method: { type: "string", const: "POST" },
              },
              required: ["type", "method"],
            },
            output: {
              type: "object",
              properties: {
                type: { type: "string", const: "json" },
                example: { type: "object" },
              },
              required: ["type", "example"],
            },
          },
          required: ["input", "output"],
        },
      },
    },
  };
}

// -----------------------------------------------------------------------------
// Human-Nullifier Rate Limiter (C2-12)
// -----------------------------------------------------------------------------
export interface RateLimitStore {
  increment(key: string, ttlSeconds: number): Promise<number>;
}

export class MemoryRateLimitStore implements RateLimitStore {
  private readonly entries = new Map<string, { count: number; expiresAtMs: number }>();
  private readonly nowFn: () => number;

  constructor(nowFn: () => number = () => Date.now()) {
    this.nowFn = nowFn;
  }

  async increment(key: string, ttlSeconds: number): Promise<number> {
    const now = this.nowFn();
    // Opportunistic prune to avoid unbounded memory growth inside a long-lived isolate
    if (this.entries.size > 2000) {
      for (const [k, v] of this.entries) {
        if (v.expiresAtMs <= now) this.entries.delete(k);
      }
    }
    const existing = this.entries.get(key);
    if (!existing || existing.expiresAtMs <= now) {
      this.entries.set(key, { count: 1, expiresAtMs: now + ttlSeconds * 1000 });
      return 1;
    }
    existing.count += 1;
    return existing.count;
  }
}

export interface QuotaCheckResult {
  allowed: boolean;
  limit: number;
  used: number;
  remaining: number;
  resetAtUnix: number;
  retryAfterSeconds: number;
}

export async function consumeHumanNullifierQuota(
  store: RateLimitStore,
  humanNullifierKey: string,
  limitPerHour = DEFAULT_SELF_HOURLY_LIMIT,
  nowMs = Date.now()
): Promise<QuotaCheckResult> {
  const windowSec = 3600;
  const hourBucket = Math.floor(nowMs / (windowSec * 1000));
  const resetAtUnix = (hourBucket + 1) * windowSec;
  const retryAfterSeconds = Math.max(1, resetAtUnix - Math.floor(nowMs / 1000));
  const key = `rl:deep-audit:${humanNullifierKey}:${hourBucket}`;

  const used = await store.increment(key, windowSec + 60);
  const allowed = used <= limitPerHour;
  return {
    allowed,
    limit: limitPerHour,
    used,
    remaining: Math.max(0, limitPerHour - used),
    resetAtUnix,
    retryAfterSeconds,
  };
}

// -----------------------------------------------------------------------------
// x402 Paid Deep-Audit Flow: verify -> execute -> settle -> 200 (C2-11)
// -----------------------------------------------------------------------------
export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface PaidFlowOptions<TResult> {
  paymentSignatureHeader: string;
  paymentRequirements: Record<string, unknown>;
  facilitatorUrl: string;
  facilitatorApiKey?: string;
  fetchFn?: FetchLike;
  verifyTimeoutMs?: number;
  settleTimeoutMs?: number;
  runAudit: () => Promise<TResult>;
}

export type PaidFlowOutcome<TResult> =
  | {
      status: 200;
      settlementStatus: "settled";
      paymentResponseHeader: string;
      settlement: Record<string, unknown>;
      results: TResult;
    }
  | {
      status: 402;
      settlementStatus: "verify_failed" | "settle_rejected" | "invalid_header";
      error: string;
    }
  | {
      status: 500;
      settlementStatus: "not_settled_audit_failed";
      error: string;
    }
  | {
      status: 503;
      settlementStatus: "unknown_timeout";
      error: string;
    };

async function fetchWithTimeout(
  fetchFn: FetchLike,
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<Response> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: ac.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function executePaidDeepAudit<TResult>(
  opts: PaidFlowOptions<TResult>
): Promise<PaidFlowOutcome<TResult>> {
  const fetchFn = opts.fetchFn || fetch;
  const base = opts.facilitatorUrl.replace(/\/+$/, "");
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (opts.facilitatorApiKey) {
    headers["X-API-Key"] = opts.facilitatorApiKey;
  }

  let paymentPayload: unknown;
  try {
    paymentPayload = JSON.parse(safeBase64Decode(opts.paymentSignatureHeader));
  } catch {
    return {
      status: 402,
      settlementStatus: "invalid_header",
      error: "Invalid base64 JSON in PAYMENT-SIGNATURE header",
    };
  }

  const x402Version =
    paymentPayload && typeof paymentPayload === "object" && typeof (paymentPayload as Record<string, unknown>).x402Version === "number"
      ? Number((paymentPayload as Record<string, unknown>).x402Version)
      : 2;

  const facilitatorBody = JSON.stringify({
    x402Version,
    paymentPayload,
    paymentRequirements: opts.paymentRequirements,
  });

  // Step 1: Verify payment authorization before doing work
  try {
    const verifyRes = await fetchWithTimeout(
      fetchFn,
      `${base}/verify`,
      {
        method: "POST",
        headers,
        body: facilitatorBody,
      },
      opts.verifyTimeoutMs ?? 10_000
    );
    let vr: { isValid?: boolean; invalidReason?: string; error?: string; errorReason?: string } | null = null;
    let rawVerifyText = "";
    try {
      rawVerifyText = await verifyRes.text();
      if (rawVerifyText.trim()) vr = JSON.parse(rawVerifyText);
    } catch {
      vr = null;
    }
    if (!verifyRes.ok) {
      const detail = vr?.invalidReason || vr?.errorReason || vr?.error || rawVerifyText.trim().slice(0, 180);
      return {
        status: 402,
        settlementStatus: "verify_failed",
        error: detail
          ? `Facilitator /verify rejected (HTTP ${verifyRes.status}): ${detail}`
          : `Facilitator /verify returned HTTP ${verifyRes.status}`,
      };
    }
    if (vr?.isValid !== true) {
      return {
        status: 402,
        settlementStatus: "verify_failed",
        error: vr?.invalidReason || vr?.errorReason || vr?.error || "Facilitator rejected payment verification",
      };
    }
  } catch (e: any) {
    return {
      status: 402,
      settlementStatus: "verify_failed",
      error: `Facilitator /verify unavailable: ${String(e?.message || e).slice(0, 120)}`,
    };
  }

  // Step 2: Execute the audit BEFORE settling so clients are never charged on audit failure
  let results: TResult;
  try {
    results = await opts.runAudit();
  } catch (e: any) {
    return {
      status: 500,
      settlementStatus: "not_settled_audit_failed",
      error: `Audit failed before settlement (not charged): ${String(e?.message || e).slice(0, 160)}`,
    };
  }

  // Step 3: Settle via facilitator; check sr.success === true and NEVER return 402 on timeout!
  try {
    const settleRes = await fetchWithTimeout(
      fetchFn,
      `${base}/settle`,
      {
        method: "POST",
        headers,
        body: facilitatorBody,
      },
      opts.settleTimeoutMs ?? 15_000
    );

    let sr: Record<string, any> | null = null;
    let rawSettleText = "";
    try {
      rawSettleText = await settleRes.text();
      if (rawSettleText.trim()) sr = JSON.parse(rawSettleText) as Record<string, any>;
    } catch {
      sr = null;
    }

    if (settleRes.ok && sr && sr.success === true) {
      return {
        status: 200,
        settlementStatus: "settled",
        paymentResponseHeader: safeBase64Encode(JSON.stringify(sr)),
        settlement: sr,
        results,
      };
    }

    // 5xx from facilitator during settle means settlement outcome may be ambiguous -> 503 (never 402)
    if (settleRes.status >= 500) {
      return {
        status: 503,
        settlementStatus: "unknown_timeout",
        error: `Facilitator /settle returned HTTP ${settleRes.status}; settlement outcome unknown. Do not retry with a fresh payment before checking on-chain status.`,
      };
    }

    return {
      status: 402,
      settlementStatus: "settle_rejected",
      error: String(
        sr?.errorReason ||
          sr?.invalidReason ||
          sr?.error ||
          rawSettleText.trim().slice(0, 180) ||
          `Facilitator /settle rejected payment (HTTP ${settleRes.status})`
      ),
    };
  } catch (e: any) {
    // Timeout or transport drop during /settle: outcome is unknown -> MUST return 503, NEVER 402.
    return {
      status: 503,
      settlementStatus: "unknown_timeout",
      error: `Facilitator /settle timed out or dropped (${String(e?.message || e).slice(0, 120)}); settlement status unknown. Do not resend a new payment without verifying chain state.`,
    };
  }
}

// -----------------------------------------------------------------------------
// Optional delivery date from vet402 (informational, never part of the verdict)
// -----------------------------------------------------------------------------
export type LastDeliveredStatus = "delivered" | "none_on_record" | "unavailable";

export interface LastDeliveredResult {
  source: "vet402";
  status: LastDeliveredStatus;
  at: string | null;
  recordUrl: string | null;
}

export interface FetchLastDeliveredOptions {
  apiKey: string;
  network?: string;
  fetchFn?: FetchLike;
  timeoutMs?: number;
}

const VET402_DECISION_BASE = "https://vet402.com/api/v1/decision";
const VET402_RECORD_URL_PREFIX = "https://vet402.com/";
const VET402_CELO_NETWORK = "eip155:42220";

function vet402CanonicalUrl(url: string): string {
  const u = new URL(url);
  return u.origin + u.pathname;
}

function parseReadableIsoDateTime(value: unknown): string | null {
  if (typeof value !== "string" || !value.trim()) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms).toISOString();
}

export async function fetchLastDelivered(
  url: string,
  method: string,
  opts: FetchLastDeliveredOptions
): Promise<LastDeliveredResult> {
  const unavailable: LastDeliveredResult = {
    source: "vet402",
    status: "unavailable",
    at: null,
    recordUrl: null,
  };
  const noneOnRecord: LastDeliveredResult = {
    source: "vet402",
    status: "none_on_record",
    at: null,
    recordUrl: null,
  };

  const apiKey = opts.apiKey.trim();
  if (!apiKey) return unavailable;

  try {
    const network = (opts.network ?? VET402_CELO_NETWORK).trim() || VET402_CELO_NETWORK;
    const params = new URLSearchParams({
      url: vet402CanonicalUrl(url),
      method: method.toUpperCase(),
      network,
    });
    const fetchFn = opts.fetchFn ?? fetch;
    // The timer also covers the body read.
    const ac = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        ac.abort();
        reject(new Error("timeout"));
      }, opts.timeoutMs ?? 2500);
    });
    let body: unknown;
    try {
      const read = async () => {
        const res = await fetchFn(`${VET402_DECISION_BASE}?${params.toString()}`, {
          method: "GET",
          headers: { Authorization: `Bearer ${apiKey}` },
          signal: ac.signal,
        });
        return res.ok ? await res.json() : null;
      };
      body = await Promise.race([read(), timedOut]);
    } finally {
      clearTimeout(timer);
    }

    if (!body || typeof body !== "object" || Array.isArray(body)) return unavailable;
    const obj = body as Record<string, unknown>;

    if (obj.not_in_catalog === true || obj.network_unmatched === true) {
      return noneOnRecord;
    }

    const evidenceAge = obj.evidence_age;
    if (!evidenceAge || typeof evidenceAge !== "object" || Array.isArray(evidenceAge)) {
      return unavailable;
    }

    const lastDeliveredAt = (evidenceAge as Record<string, unknown>).last_delivered_at;
    if (lastDeliveredAt === null) return noneOnRecord;

    const at = parseReadableIsoDateTime(lastDeliveredAt);
    if (!at) return unavailable;

    let recordUrl: string | null = null;
    if (typeof obj.record_url === "string" && obj.record_url.startsWith(VET402_RECORD_URL_PREFIX)) {
      recordUrl = obj.record_url;
    }

    return { source: "vet402", status: "delivered", at, recordUrl };
  } catch {
    return unavailable;
  }
}
