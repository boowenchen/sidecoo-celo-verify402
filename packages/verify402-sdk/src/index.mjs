/**
 * @sidecoo/verify402 — Zero-dependency x402 & ERC-8004 pre-payment verification SDK.
 * Works natively on Node.js 20+, Cloudflare Workers, Bun, and Deno.
 */

export const HEADER_WARN_BYTES = 8192;
export const HEADER_BLOCK_BYTES = 16384;
export const DEFAULT_HOSTED_API = "https://verify402.sidecoo.com";

export const FLAGS = {
  MISSING_OUTPUT_SCHEMA: 1 << 0,
  HEADER_OVERFLOW_16KB: 1 << 1,
  EMPTY_OR_NON_JSON_200: 1 << 2,
  MISSING_REG_BACKREF: 1 << 3,
  PAYTO_MISMATCH: 1 << 4,
  LONG_REPLAY_TIMEOUT: 1 << 5,
  UNREACHABLE_ENDPOINT: 1 << 6,
  ZERO_SERVICES: 1 << 7,
  LARGE_HEADER_8KB: 1 << 8,
  NOT_PAYABLE: 1 << 9,
  NETWORK_MISMATCH: 1 << 10,
  BAD_USDT_DOMAIN: 1 << 11,
};

export function decodeFlagNames(mask) {
  const out = [];
  if (mask & FLAGS.MISSING_OUTPUT_SCHEMA) out.push("MISSING_OUTPUT_SCHEMA");
  if (mask & FLAGS.HEADER_OVERFLOW_16KB) out.push("HEADER_OVERFLOW_16KB");
  if (mask & FLAGS.EMPTY_OR_NON_JSON_200) out.push("EMPTY_OR_NON_JSON_200");
  if (mask & FLAGS.MISSING_REG_BACKREF) out.push("MISSING_REG_BACKREF");
  if (mask & FLAGS.PAYTO_MISMATCH) out.push("PAYTO_MISMATCH");
  if (mask & FLAGS.LONG_REPLAY_TIMEOUT) out.push("LONG_REPLAY_TIMEOUT");
  if (mask & FLAGS.UNREACHABLE_ENDPOINT) out.push("UNREACHABLE_ENDPOINT");
  if (mask & FLAGS.ZERO_SERVICES) out.push("ZERO_SERVICES");
  if (mask & FLAGS.LARGE_HEADER_8KB) out.push("LARGE_HEADER_8KB");
  if (mask & FLAGS.NOT_PAYABLE) out.push("NOT_PAYABLE");
  if (mask & FLAGS.NETWORK_MISMATCH) out.push("NETWORK_MISMATCH");
  if (mask & FLAGS.BAD_USDT_DOMAIN) out.push("BAD_USDT_DOMAIN");
  return out;
}

export function normalizeNetworkId(raw) {
  const v = String(raw || "").trim().toLowerCase();
  if (v === "base" || v === "base-mainnet") return "eip155:8453";
  if (v === "celo" || v === "celo-mainnet") return "eip155:42220";
  return v;
}

export function networkMatches(declaredNetworks, requestedNetwork) {
  const want = normalizeNetworkId(requestedNetwork);
  if (!want) return true;
  return declaredNetworks.some((n) => normalizeNetworkId(n) === want);
}

export function classifyHeaderBytes(headerBytes) {
  if (headerBytes > HEADER_BLOCK_BYTES) {
    return { overflow16KB: true, largeWarn8KB: false, flag: FLAGS.HEADER_OVERFLOW_16KB };
  }
  if (headerBytes > HEADER_WARN_BYTES) {
    return { overflow16KB: false, largeWarn8KB: true, flag: FLAGS.LARGE_HEADER_8KB };
  }
  return { overflow16KB: false, largeWarn8KB: false, flag: 0 };
}

export function extractOutputDeclaration(parsed) {
  let hasBazaarOutputExample = false;
  let hasLegacyOutputSchema = false;

  if (!parsed || typeof parsed !== "object") {
    return { hasBazaarOutputExample, hasLegacyOutputSchema, hasOutputSchema: false };
  }

  const bazaarEx = parsed?.extensions?.bazaar?.info?.output?.example;
  if (bazaarEx !== undefined && bazaarEx !== null) {
    if (typeof bazaarEx === "string") {
      if (bazaarEx.trim().length > 0) hasBazaarOutputExample = true;
    } else if (Array.isArray(bazaarEx)) {
      if (bazaarEx.length > 0) hasBazaarOutputExample = true;
    } else if (typeof bazaarEx === "object") {
      if (Object.keys(bazaarEx).length > 0) hasBazaarOutputExample = true;
    } else {
      hasBazaarOutputExample = true;
    }
  }

  if (parsed.outputSchema && typeof parsed.outputSchema === "object" && Object.keys(parsed.outputSchema).length > 0) {
    hasLegacyOutputSchema = true;
  }
  if (Array.isArray(parsed.accepts)) {
    for (const acc of parsed.accepts) {
      if (!acc || typeof acc !== "object") continue;
      const os = acc.outputSchema || acc.extra?.outputSchema;
      if (os && typeof os === "object" && Object.keys(os).length > 0) {
        hasLegacyOutputSchema = true;
      }
    }
  }

  return {
    hasBazaarOutputExample,
    hasLegacyOutputSchema,
    hasOutputSchema: hasBazaarOutputExample || hasLegacyOutputSchema,
  };
}

export function computeVerdict(flags) {
  const blockMask =
    FLAGS.HEADER_OVERFLOW_16KB |
    FLAGS.EMPTY_OR_NON_JSON_200 |
    FLAGS.PAYTO_MISMATCH |
    FLAGS.UNREACHABLE_ENDPOINT |
    FLAGS.NOT_PAYABLE |
    FLAGS.NETWORK_MISMATCH |
    FLAGS.BAD_USDT_DOMAIN;
  if ((flags & blockMask) !== 0) return "BLOCK";
  if (flags !== 0) return "WARN";
  return "ALLOW";
}

function decodeBase64Utf8(b64) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(b64, "base64").toString("utf8");
  }
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function fetchWithTimeout(fetchFn, url, init, timeoutMs) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: ac.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Preflight an x402 payment endpoint (Celo, Base, Solana, Arbitrum, etc.) before signing payment.
 */
export async function preflightX402(rawUrl, opts = {}) {
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 10_000;

  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl);
    if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
      throw new Error("Only http/https URLs are supported");
    }
  } catch (err) {
    return {
      url: String(rawUrl),
      verdict: "BLOCK",
      outcome: "invalid_url",
      riskFlags: FLAGS.UNREACHABLE_ENDPOINT,
      flags: ["UNREACHABLE_ENDPOINT"],
      error: String(err?.message || err),
    };
  }

  if (opts.hosted) {
    const base = (opts.hostedApiUrl || DEFAULT_HOSTED_API).replace(/\/+$/, "");
    const params = new URLSearchParams({ url: parsedUrl.toString() });
    if (opts.network) params.set("network", opts.network);
    if (opts.method) params.set("method", String(opts.method).toUpperCase());
    if (opts.expectedPayTo) params.set("expectedPayTo", opts.expectedPayTo);
    const res = await fetchWithTimeout(
      fetchFn,
      `${base}/api/v1/preflight?${params.toString()}`,
      { method: "GET", headers: { Accept: "application/json" } },
      timeoutMs
    );
    if (!res.ok) {
      throw new Error(`Hosted verify402 preflight returned HTTP ${res.status}`);
    }
    return await res.json();
  }

  const t0 = Date.now();
  const explicitMethod = opts.method ? String(opts.method).toUpperCase() : null;
  const methodsToTry = explicitMethod ? [explicitMethod] : ["GET", "POST"];

  let bestNon402 = null;
  let finalResult = null;

  for (const method of methodsToTry) {
    try {
      const res = await fetchWithTimeout(
        fetchFn,
        parsedUrl.toString(),
        {
          method,
          headers: {
            "User-Agent": "SidecooVerify402-SDK/0.2",
            Accept: "application/json",
            ...(method === "POST" || method === "PUT" || method === "PATCH"
              ? { "Content-Type": "application/json" }
              : {}),
          },
          body: method === "POST" || method === "PUT" || method === "PATCH" ? "{}" : undefined,
        },
        timeoutMs
      );
      const httpStatus = res.status;
      const bodyText = await res.text();
      const bodyBytes = new TextEncoder().encode(bodyText).length;

      if (httpStatus === 402) {
        let flags = 0;
        const pr = res.headers.get("payment-required") || res.headers.get("x-payment-required") || "";
        const headerBytes = new TextEncoder().encode(pr).length;
        flags |= classifyHeaderBytes(headerBytes).flag;

        let parsed = null;
        let parseError = null;
        try {
          if (pr) parsed = JSON.parse(decodeBase64Utf8(pr));
          else if (bodyText.trim()) parsed = JSON.parse(bodyText);
        } catch (err) {
          parseError = String(err?.message || err).slice(0, 120);
        }

        const decl = extractOutputDeclaration(parsed);
        const livePayTos = [];
        const declaredNetworks = [];
        let maxTimeoutSeconds = 0;
        let badUsdtDomain = false;
        let validAcceptCount = 0;

        if (parsed && typeof parsed === "object" && Array.isArray(parsed.accepts)) {
          for (const a of parsed.accepts) {
            if (!a || typeof a !== "object") continue;
            validAcceptCount += 1;
            if (typeof a.payTo === "string" && a.payTo.trim()) livePayTos.push(a.payTo.trim().toLowerCase());
            if (typeof a.network === "string" && a.network.trim()) declaredNetworks.push(a.network.trim());
            if (typeof a.maxTimeoutSeconds === "number" && a.maxTimeoutSeconds > maxTimeoutSeconds) {
              maxTimeoutSeconds = a.maxTimeoutSeconds;
            }
            if (
              typeof a.asset === "string" &&
              a.asset.toLowerCase() === "0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e"
            ) {
              if (a.extra?.name !== "Tether USD" || String(a.extra?.version) !== "1") {
                badUsdtDomain = true;
              }
            }
          }
        }

        const uniqueNetworks = Array.from(new Set(declaredNetworks));
        const uniquePayTos = Array.from(new Set(livePayTos));

        if (validAcceptCount === 0) {
          flags |= FLAGS.NOT_PAYABLE;
        } else {
          if (!decl.hasOutputSchema) flags |= FLAGS.MISSING_OUTPUT_SCHEMA;
          if (maxTimeoutSeconds > 3600) flags |= FLAGS.LONG_REPLAY_TIMEOUT;
          if (badUsdtDomain) flags |= FLAGS.BAD_USDT_DOMAIN;
          if (opts.network && !networkMatches(uniqueNetworks, opts.network)) {
            flags |= FLAGS.NETWORK_MISMATCH;
          }
          if (opts.expectedPayTo) {
            const expected = opts.expectedPayTo.trim().toLowerCase();
            if (uniquePayTos.length === 0 || !uniquePayTos.includes(expected)) {
              flags |= FLAGS.PAYTO_MISMATCH;
            }
          }
        }

        finalResult = {
          url: parsedUrl.toString(),
          method,
          httpStatus,
          latencyMs: Date.now() - t0,
          outcome: validAcceptCount > 0 ? "valid_402" : "invalid_402_no_accepts",
          headerBytes,
          headerThresholds: { warnBytes: HEADER_WARN_BYTES, blockBytes: HEADER_BLOCK_BYTES },
          bodyBytes,
          hasBazaarOutputExample: decl.hasBazaarOutputExample,
          hasLegacyOutputSchema: decl.hasLegacyOutputSchema,
          hasOutputSchema: decl.hasOutputSchema,
          maxTimeoutSeconds,
          badUsdtDomain,
          declaredNetworks: uniqueNetworks,
          livePayTos: uniquePayTos,
          parseError,
          riskFlags: flags,
          flags: decodeFlagNames(flags),
          verdict: computeVerdict(flags),
        };
        break;
      }

      // Non-402 response: record candidate and try next method (e.g. POST) if available
      let flags = FLAGS.NOT_PAYABLE;
      let outcome;
      if (httpStatus >= 200 && httpStatus < 300) {
        const trimmed = bodyText.trim();
        const isEmpty =
          trimmed.length === 0 ||
          trimmed === "{}" ||
          trimmed === "[]" ||
          trimmed === "null" ||
          trimmed === '{"data":[]}' ||
          trimmed === '{"items":[]}';
        outcome = isEmpty ? "empty_200" : "unexpected_200";
        if (isEmpty) flags |= FLAGS.EMPTY_OR_NON_JSON_200;
      } else {
        outcome = `http_${httpStatus}`;
        if (httpStatus >= 500 || httpStatus === 404) flags |= FLAGS.UNREACHABLE_ENDPOINT;
      }

      const candidate = {
        url: parsedUrl.toString(),
        method,
        httpStatus,
        latencyMs: Date.now() - t0,
        outcome,
        headerBytes: 0,
        headerThresholds: { warnBytes: HEADER_WARN_BYTES, blockBytes: HEADER_BLOCK_BYTES },
        bodyBytes,
        hasBazaarOutputExample: false,
        hasLegacyOutputSchema: false,
        hasOutputSchema: false,
        maxTimeoutSeconds: 0,
        badUsdtDomain: false,
        declaredNetworks: [],
        livePayTos: [],
        parseError: null,
        riskFlags: flags,
        flags: decodeFlagNames(flags),
        verdict: computeVerdict(flags),
      };

      // Prefer a non-405/404 candidate if the first attempt was 404/405
      if (!bestNon402 || ((bestNon402.httpStatus === 404 || bestNon402.httpStatus === 405) && httpStatus !== 404 && httpStatus !== 405)) {
        bestNon402 = candidate;
      }
    } catch (err) {
      if (!bestNon402) {
        const flags = FLAGS.UNREACHABLE_ENDPOINT | FLAGS.NOT_PAYABLE;
        bestNon402 = {
          url: parsedUrl.toString(),
          method,
          httpStatus: 0,
          latencyMs: Date.now() - t0,
          outcome: "unreachable",
          headerBytes: 0,
          headerThresholds: { warnBytes: HEADER_WARN_BYTES, blockBytes: HEADER_BLOCK_BYTES },
          bodyBytes: 0,
          hasBazaarOutputExample: false,
          hasLegacyOutputSchema: false,
          hasOutputSchema: false,
          maxTimeoutSeconds: 0,
          badUsdtDomain: false,
          declaredNetworks: [],
          livePayTos: [],
          parseError: String(err?.message || err).slice(0, 120),
          riskFlags: flags,
          flags: decodeFlagNames(flags),
          verdict: computeVerdict(flags),
        };
      }
      break;
    }
  }

  return finalResult || bestNon402;
}

/**
 * Validate an ERC-8004 agent registration JSON URL (detects HTML blob non_json_200, missing backrefs, zero services).
 */
export async function verifyAgentCard(rawUrl, opts = {}) {
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 10_000;
  let flags = 0;

  try {
    const res = await fetchWithTimeout(
      fetchFn,
      rawUrl,
      { method: "GET", headers: { "User-Agent": "Verify402-SDK/0.1", Accept: "application/json" } },
      timeoutMs
    );
    const text = await res.text();
    if (!res.ok) {
      flags |= FLAGS.UNREACHABLE_ENDPOINT;
      return {
        url: rawUrl,
        httpStatus: res.status,
        status: `http_${res.status}`,
        riskFlags: flags,
        flags: decodeFlagNames(flags),
        verdict: computeVerdict(flags),
      };
    }

    let doc;
    try {
      doc = JSON.parse(text);
    } catch {
      flags |= FLAGS.EMPTY_OR_NON_JSON_200;
      return {
        url: rawUrl,
        httpStatus: res.status,
        status: "non_json_200",
        riskFlags: flags,
        flags: decodeFlagNames(flags),
        verdict: computeVerdict(flags),
      };
    }

    if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
      flags |= FLAGS.EMPTY_OR_NON_JSON_200;
      return {
        url: rawUrl,
        httpStatus: res.status,
        status: "empty_200",
        riskFlags: flags,
        flags: decodeFlagNames(flags),
        verdict: computeVerdict(flags),
      };
    }

    const registrations = Array.isArray(doc.registrations) ? doc.registrations : [];
    const services = Array.isArray(doc.services) ? doc.services : [];
    if (registrations.length === 0) flags |= FLAGS.MISSING_REG_BACKREF;
    if (services.length === 0) flags |= FLAGS.ZERO_SERVICES;

    return {
      url: rawUrl,
      httpStatus: res.status,
      status: "ok",
      name: typeof doc.name === "string" ? doc.name : null,
      registrationCount: registrations.length,
      serviceCount: services.length,
      riskFlags: flags,
      flags: decodeFlagNames(flags),
      verdict: computeVerdict(flags),
    };
  } catch (err) {
    flags |= FLAGS.UNREACHABLE_ENDPOINT;
    return {
      url: rawUrl,
      httpStatus: 0,
      status: "unreachable",
      error: String(err?.message || err).slice(0, 120),
      riskFlags: flags,
      flags: decodeFlagNames(flags),
      verdict: computeVerdict(flags),
    };
  }
}

export class Verify402BlockedError extends Error {
  constructor(report) {
    super(`Verify402 blocked ${report.url}: verdict=${report.verdict} flags=${(report.flags || []).join(",")}`);
    this.name = "Verify402BlockedError";
    this.report = report;
  }
}

function hasPaymentHeader(input, init) {
  const check = (h) => {
    if (!h) return false;
    if (typeof Headers !== "undefined" && h instanceof Headers) {
      return Boolean(h.get("payment-signature") || h.get("x-payment"));
    }
    if (Array.isArray(h)) {
      return h.some(([k]) => /^(payment-signature|x-payment)$/i.test(String(k)));
    }
    if (typeof h === "object") {
      return Object.keys(h).some((k) => /^(payment-signature|x-payment)$/i.test(k));
    }
    return false;
  };
  if (check(init?.headers)) return true;
  if (typeof Request !== "undefined" && input instanceof Request && check(input.headers)) return true;
  return false;
}

/**
 * Drop-in fetch wrapper that runs Verify402 preflight before executing an unpaid/initial x402 request.
 * Uses the actual request method and skips duplicate preflight when a PAYMENT-SIGNATURE / X-PAYMENT retry header is already attached.
 */
export function createGuardedFetch(opts = {}) {
  const baseFetch = opts.fetchFn ?? fetch;
  const blockOnWarn = Boolean(opts.blockOnWarn);
  const skipWhenPaymentHeaderPresent = opts.skipWhenPaymentHeaderPresent !== false;
  return async function guardedFetch(input, init) {
    if (skipWhenPaymentHeaderPresent && hasPaymentHeader(input, init)) {
      return await baseFetch(input, init);
    }
    const targetUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const reqMethod = (
      init?.method ||
      (typeof Request !== "undefined" && input instanceof Request ? input.method : undefined) ||
      opts.method ||
      "GET"
    ).toUpperCase();
    const report = await preflightX402(targetUrl, {
      ...opts,
      method: reqMethod,
      fetchFn: opts.preflightFetchFn ?? baseFetch,
    });
    if (report.verdict === "BLOCK" || (blockOnWarn && report.verdict === "WARN")) {
      throw new Verify402BlockedError(report);
    }
    return await baseFetch(input, init);
  };
}
