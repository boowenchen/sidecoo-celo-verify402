import {
  createPublicClient,
  http,
  parseAbi,
  recoverMessageAddress,
  keccak256,
  toHex,
  stringToBytes,
  isAddress,
  getAddress,
  type Address,
  type Hex,
} from "viem";
import epoch1Data from "../../data/epoch-1.json";
import {
  DEFAULT_SELF_HOURLY_LIMIT,
  FLAGS,
  HEADER_BLOCK_BYTES,
  HEADER_WARN_BYTES,
  MemoryRateLimitStore,
  buildX402PaymentRequiredPayload,
  classifyHeaderBytes,
  computeX402Verdict,
  consumeHumanNullifierQuota,
  decodeFlagNames,
  executePaidDeepAudit,
  extractOutputDeclaration,
  fetchLastDelivered,
  networkMatches,
  normalizeNetworkId,
  safeBase64Decode,
  safeBase64Encode,
  type RateLimitStore,
} from "./core";

const CELO_CHAIN_ID = 42220;
const CELO_RPCS = [
  "https://forno.celo.org",
  "https://celo.drpc.org",
  "https://rpc.ankr.com/celo",
];

// Audit epochs stay permanently on Verify402Registry v1 so Epoch 1 proofs remain verifiable.
const VERIFY402_EPOCH_REGISTRY: Address = "0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44";
const ERC8004_IDENTITY: Address = "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432";
const SELF_AGENT_REGISTRY: Address = "0xaC3DF9ABf80d0F5c020C06B04Cced27763355944";
const OWNER_PAYOUT: Address = "0x17dcBb0Be5ac525441619Ee573fdA02C6305AD06";
const CELO_USDC: Address = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C";
const SELF_AGENT_ID = 332;
const SELF_AGENT_ADDR: Address = "0xF4cbE6E06dd639628F9fc37bC135f02acF9D1273";
const DEFAULT_ERC8004_AGENT_ID = 10364;
const DEFAULT_FACILITATOR_URL = "https://api.x402.celo.org";

const BASE_URL = "https://verify402.sidecoo.com";
const REPO_URL = "https://github.com/boowenchen/sidecoo-celo-verify402";
const DASHBOARD_URL = "https://boowenchen.github.io/sidecoo-celo-verify402/";

const EPOCH_REGISTRY_ABI = parseAbi([
  "function latestEpochId() view returns (uint32)",
  "function totalEpochsPublished() view returns (uint256)",
  "function totalAttestations() view returns (uint256)",
  "function auditEpochs(uint32) view returns (bytes32 merkleRoot, uint32 endpointsAudited, uint32 issuesFound, uint64 publishedAt, address publisher, string reportURI)",
  "function verifyFinding(uint32 epochId, bytes32 leafDigest, bytes32[] proof) view returns (bool)",
  "function checkSelfVerification(address agentAddr) view returns (bool verified, uint256 selfAgentId, uint256 humanNullifier)",
  "function getTargetTrustSummary(uint256 targetAgentId, bytes32 targetUrlHash, address candidateSelfAddr) view returns (bool erc8004Exists, address erc8004Owner, bool selfHumanBacked, uint256 selfAgentId, (uint32 allowCount, uint32 warnCount, uint32 blockCount, uint32 selfAllowCount, uint32 selfWarnCount, uint32 selfBlockCount, uint64 lastUpdated) stats)",
]);

const ATTESTATION_V11_ABI = parseAbi([
  "function totalAttestations() view returns (uint256)",
  "function checkSelfVerification(address agentAddr) view returns (bool verified, uint256 selfAgentId, uint256 humanNullifier)",
  "function getTargetTrustSummary(uint256 targetAgentId, address candidateSelfAddr) view returns (bool erc8004Exists, address erc8004Owner, bool selfHumanBacked, uint256 selfAgentId, (uint32 allowCount, uint32 warnCount, uint32 blockCount, uint32 selfAllowCount, uint32 selfWarnCount, uint32 selfBlockCount, uint64 lastUpdated) stats)",
]);

const ERC8004_ABI = parseAbi([
  "function ownerOf(uint256 tokenId) view returns (address)",
  "function getAgentWallet(uint256 agentId) view returns (address)",
  "function tokenURI(uint256 tokenId) view returns (string)",
]);

export interface Env {
  ERC8004_AGENT_ID?: string;
  ATTESTATION_REGISTRY?: string;
  BASE_EPOCH_REGISTRY?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_API_KEY?: string;
  SELF_HOURLY_LIMIT?: string;
  RATE_LIMIT_KV?: KVNamespace;
  VET402_API_KEY?: string;
}

const VET402_CACHE_TTL_SECONDS = 600;
const EPOCH_CACHE_TTL_SECONDS = 300;
const BASE_CHAIN_ID = 8453;
const BASE_RPC_URLS = [
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
  "https://1rpc.io/base",
];
let lastKnownBaseEpoch: number | null = null;

async function withBaseClient<T>(fn: (client: ReturnType<typeof createPublicClient>) => Promise<T>): Promise<T> {
  const attempts = BASE_RPC_URLS.map((rpcUrl) => {
    const client = createPublicClient({
      transport: http(rpcUrl, { timeout: 6000, retryCount: 0 }),
    });
    return fn(client);
  });
  return await Promise.any(attempts);
}

async function readBaseLatestEpoch(baseRegistryAddr: string | undefined): Promise<number | null> {
  if (!baseRegistryAddr || !isAddress(baseRegistryAddr)) return null;
  const addr = getAddress(baseRegistryAddr);
  let cacheKey: Request | null = null;
  let edgeCache: Cache | null = null;
  try {
    cacheKey = new Request(`https://verify402-edge-cache.internal/base-epoch?addr=${addr}`, { method: "GET" });
    edgeCache = (globalThis as any).caches?.default ?? null;
    if (edgeCache) {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        const j = (await hit.json()) as { epoch?: number };
        if (typeof j?.epoch === "number") {
          lastKnownBaseEpoch = j.epoch;
          return j.epoch;
        }
      }
    }
  } catch {}
  try {
    const ep = await withBaseClient((c) =>
      c.readContract({
        address: addr,
        abi: EPOCH_REGISTRY_ABI,
        functionName: "latestEpochId",
      })
    );
    const val = Number(ep);
    lastKnownBaseEpoch = val;
    if (edgeCache && cacheKey) {
      try {
        await edgeCache.put(
          cacheKey,
          new Response(JSON.stringify({ epoch: val }), {
            headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=60" },
          })
        );
      } catch {}
    }
    return val;
  } catch {
    return lastKnownBaseEpoch;
  }
}

async function fetchCachedJson(url: string, ttlSeconds = EPOCH_CACHE_TTL_SECONDS): Promise<any | null> {
  let cacheKey: Request | null = null;
  let edgeCache: Cache | null = null;
  try {
    cacheKey = new Request(`https://verify402-edge-cache.internal/json?url=${encodeURIComponent(url)}`, {
      method: "GET",
    });
    edgeCache = (globalThis as any).caches?.default ?? null;
    if (edgeCache) {
      const hit = await edgeCache.match(cacheKey);
      if (hit) return await hit.json();
    }
  } catch {}
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 5000);
    const res = await fetch(url, {
      headers: { Accept: "application/json", "User-Agent": "SidecooVerify402/1.2.1" },
      signal: ac.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = await res.json();
    if (edgeCache && cacheKey) {
      try {
        await edgeCache.put(
          cacheKey,
          new Response(JSON.stringify(data), {
            headers: {
              "Content-Type": "application/json",
              "Cache-Control": `public, max-age=${ttlSeconds}`,
            },
          })
        );
      } catch {}
    }
    return data;
  } catch {
    return null;
  }
}

async function fetchLatestEpochSummary(chain: "celo" | "base") {
  const file = chain === "base" ? "base-epoch-latest.json" : "epoch-latest.json";
  const fromPages = await fetchCachedJson(`${DASHBOARD_URL}${file}`);
  if (fromPages) return fromPages;
  const fromRaw = await fetchCachedJson(
    `https://raw.githubusercontent.com/boowenchen/sidecoo-celo-verify402/main/docs/${file}`
  );
  return fromRaw;
}

async function fetchLastDeliveredCached(
  targetUrl: string,
  method: string,
  network: string,
  apiKey: string
) {
  let cacheKey: Request | null = null;
  let edgeCache: Cache | null = null;
  try {
    const u = new URL(targetUrl);
    const canonical = u.origin + u.pathname;
    const keyParams = new URLSearchParams({
      url: canonical,
      method: method.toUpperCase(),
      network,
    });
    cacheKey = new Request(`https://verify402-edge-cache.internal/vet402?${keyParams.toString()}`, {
      method: "GET",
    });
    edgeCache = (globalThis as any).caches?.default ?? null;
    if (edgeCache) {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        return await hit.json();
      }
    }
  } catch {}

  const fresh = await fetchLastDelivered(targetUrl, method, { apiKey, network });
  // Only cache definitive results (delivered / none_on_record); never cache transient unavailable errors.
  if (edgeCache && cacheKey && fresh.status !== "unavailable") {
    try {
      await edgeCache.put(
        cacheKey,
        new Response(JSON.stringify(fresh), {
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": `public, max-age=${VET402_CACHE_TTL_SECONDS}`,
          },
        })
      );
    } catch {}
  }
  return fresh;
}

const isolateRateLimitStore = new MemoryRateLimitStore();

function getRateLimitStore(env: Env): RateLimitStore {
  if (env.RATE_LIMIT_KV) {
    const kv = env.RATE_LIMIT_KV;
    return {
      async increment(key: string, ttlSeconds: number): Promise<number> {
        const prevRaw = await kv.get(key);
        const next = (prevRaw ? Number.parseInt(prevRaw, 10) || 0 : 0) + 1;
        await kv.put(key, String(next), { expirationTtl: Math.max(60, ttlSeconds) });
        return next;
      },
    };
  }
  return isolateRateLimitStore;
}

function getAttestationRegistry(env: Env): { address: Address; isV11: boolean } {
  if (env.ATTESTATION_REGISTRY && isAddress(env.ATTESTATION_REGISTRY)) {
    const addr = getAddress(env.ATTESTATION_REGISTRY);
    return { address: addr, isV11: addr.toLowerCase() !== VERIFY402_EPOCH_REGISTRY.toLowerCase() };
  }
  return { address: VERIFY402_EPOCH_REGISTRY, isV11: false };
}

function getClient(rpcIndex = 0) {
  return createPublicClient({
    transport: http(CELO_RPCS[rpcIndex % CELO_RPCS.length], { timeout: 8_000 }),
  });
}

async function withCeloClient<T>(fn: (client: ReturnType<typeof getClient>) => Promise<T>): Promise<T> {
  let lastErr: unknown;
  for (let i = 0; i < CELO_RPCS.length; i++) {
    try {
      return await fn(getClient(i));
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr;
}

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Accept, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, x-self-agent-address, x-self-agent-signature, x-self-agent-timestamp",
    "Access-Control-Expose-Headers":
      "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Verify402-Auth-Tier, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After",
    ...extra,
  };
}

function jsonResp(data: unknown, status = 200, extraHeaders: Record<string, string> = {}) {
  return new Response(JSON.stringify(data, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8", ...extraHeaders }),
  });
}

function isSafePublicUrl(raw: string): { ok: boolean; url?: URL; reason?: string } {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.protocol !== "http:") {
      return { ok: false, reason: "Only http/https URLs are allowed" };
    }
    const host = u.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      /^(127\.|10\.|192\.168\.|169\.254\.|0\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host) ||
      host === "[::1]"
    ) {
      return { ok: false, reason: "Private or loopback host blocked" };
    }
    return { ok: true, url: u };
  } catch {
    return { ok: false, reason: "Invalid URL" };
  }
}

async function preflightX402(
  rawUrl: string,
  env: Env = {},
  requestedNetwork?: string,
  requestedMethod?: string,
  expectedPayTo?: string
) {
  const check = isSafePublicUrl(rawUrl);
  if (!check.ok || !check.url) {
    return {
      url: rawUrl,
      verdict: "BLOCK",
      riskFlags: FLAGS.UNREACHABLE_ENDPOINT | FLAGS.NOT_PAYABLE,
      flags: decodeFlagNames(FLAGS.UNREACHABLE_ENDPOINT | FLAGS.NOT_PAYABLE),
      error: check.reason,
    };
  }
  const t0 = Date.now();
  const explicitMethod = requestedMethod ? requestedMethod.trim().toUpperCase() : "";
  const methodsToTry: string[] = explicitMethod ? [explicitMethod] : ["GET", "POST"];

  let bestNon402: {
    method: string;
    httpStatus: number;
    bodyBytes: number;
    outcome: string;
    parseError: string | null;
    flags: number;
  } | null = null;

  let chosen402: {
    method: string;
    httpStatus: number;
    headerBytes: number;
    bodyBytes: number;
    hasBazaarOutputExample: boolean;
    hasLegacyOutputSchema: boolean;
    hasOutputSchema: boolean;
    maxTimeoutSeconds: number;
    livePayTos: string[];
    liveNetworks: string[];
    badUsdtDomain: boolean;
    parseError: string | null;
    outcome: string;
    flags: number;
  } | null = null;

  for (const method of methodsToTry) {
    try {
      let res: Response;
      if (check.url.origin === BASE_URL && check.url.pathname === "/api/v1/deep-audit") {
        // Call the real in-process route handler to avoid Cloudflare same-zone subrequest loops
        if (method === "POST") {
          const fakeReq = new Request(check.url.toString(), {
            method: "POST",
            headers: { "Content-Type": "application/json", "User-Agent": "SidecooVerify402/1.2.1" },
            body: "{}",
          });
          res = await handleDeepAudit(fakeReq, env);
        } else {
          res = jsonResp({ error: "Not found", docs: `${BASE_URL}/llms.txt` }, 404);
        }
      } else {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), 7500);
        res = await fetch(check.url.toString(), {
          method,
          headers:
            method === "POST" || method === "PUT" || method === "PATCH"
              ? { "User-Agent": "SidecooVerify402/1.2.1", "Content-Type": "application/json", Accept: "application/json" }
              : { "User-Agent": "SidecooVerify402/1.2.1", Accept: "application/json" },
          body: method === "POST" || method === "PUT" || method === "PATCH" ? "{}" : undefined,
          signal: ac.signal,
        });
        clearTimeout(timer);
      }

      const httpStatus = res.status;
      const bodyText = (await res.text()).slice(0, 16384);
      const bodyBytes = new TextEncoder().encode(bodyText).length;

      if (httpStatus === 402) {
        let flags = 0;
        const pr = res.headers.get("payment-required") || res.headers.get("x-payment-required") || "";
        const headerBytes = new TextEncoder().encode(pr).length;
        const hdrCheck = classifyHeaderBytes(headerBytes);
        flags |= hdrCheck.flag;

        let parsed: any = null;
        let parseError: string | null = null;
        try {
          if (pr) parsed = JSON.parse(safeBase64Decode(pr));
          else if (bodyText.trim()) parsed = JSON.parse(bodyText);
        } catch (e: any) {
          parseError = String(e?.message || e).slice(0, 120);
        }

        const decl = extractOutputDeclaration(parsed);
        const livePayTos: string[] = [];
        const liveNetworks: string[] = [];
        let maxTimeoutSeconds = 0;
        let badUsdtDomain = false;
        let validAcceptCount = 0;

        if (parsed && typeof parsed === "object" && Array.isArray(parsed.accepts)) {
          for (const a of parsed.accepts) {
            if (!a || typeof a !== "object") continue;
            validAcceptCount += 1;
            if (typeof a.payTo === "string" && a.payTo.trim()) livePayTos.push(a.payTo.trim().toLowerCase());
            if (typeof a.network === "string" && a.network.trim()) liveNetworks.push(a.network.trim());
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

        const uniquePayTos = Array.from(new Set(livePayTos));
        const uniqueNetworks = Array.from(new Set(liveNetworks));

        if (validAcceptCount === 0) {
          flags |= FLAGS.NOT_PAYABLE;
        } else {
          if (!decl.hasOutputSchema) flags |= FLAGS.MISSING_OUTPUT_SCHEMA;
          if (maxTimeoutSeconds > 3600) flags |= FLAGS.LONG_REPLAY_TIMEOUT;
          if (badUsdtDomain) flags |= FLAGS.BAD_USDT_DOMAIN;
          if (requestedNetwork && requestedNetwork.trim() && !networkMatches(uniqueNetworks, requestedNetwork)) {
            flags |= FLAGS.NETWORK_MISMATCH;
          }
          if (expectedPayTo && expectedPayTo.trim()) {
            const want = expectedPayTo.trim().toLowerCase();
            if (uniquePayTos.length === 0 || !uniquePayTos.includes(want)) {
              flags |= FLAGS.PAYTO_MISMATCH;
            }
          }
        }

        chosen402 = {
          method,
          httpStatus,
          headerBytes,
          bodyBytes,
          hasBazaarOutputExample: decl.hasBazaarOutputExample,
          hasLegacyOutputSchema: decl.hasLegacyOutputSchema,
          hasOutputSchema: decl.hasOutputSchema,
          maxTimeoutSeconds,
          livePayTos: uniquePayTos,
          liveNetworks: uniqueNetworks,
          badUsdtDomain,
          parseError,
          outcome: validAcceptCount > 0 ? "valid_402" : "invalid_402_no_accepts",
          flags,
        };
        break;
      }

      // Non-402 response: record candidate and continue to POST fallback if available
      let flags = FLAGS.NOT_PAYABLE;
      let outcome: string;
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

      if (
        !bestNon402 ||
        ((bestNon402.httpStatus === 404 || bestNon402.httpStatus === 405) && httpStatus !== 404 && httpStatus !== 405)
      ) {
        bestNon402 = { method, httpStatus, bodyBytes, outcome, parseError: null, flags };
      }
    } catch (e: any) {
      if (!bestNon402) {
        bestNon402 = {
          method,
          httpStatus: 0,
          bodyBytes: 0,
          outcome: "unreachable",
          parseError: String(e?.message || e).slice(0, 120),
          flags: FLAGS.UNREACHABLE_ENDPOINT | FLAGS.NOT_PAYABLE,
        };
      }
      break;
    }
  }

  const methodUsed = chosen402 ? chosen402.method : bestNon402?.method || "GET";
  const httpStatus = chosen402 ? chosen402.httpStatus : bestNon402?.httpStatus || 0;
  const headerBytes = chosen402 ? chosen402.headerBytes : 0;
  const bodyBytes = chosen402 ? chosen402.bodyBytes : bestNon402?.bodyBytes || 0;
  const hasBazaarOutputExample = chosen402 ? chosen402.hasBazaarOutputExample : false;
  const hasLegacyOutputSchema = chosen402 ? chosen402.hasLegacyOutputSchema : false;
  const hasOutputSchema = chosen402 ? chosen402.hasOutputSchema : false;
  const maxTimeoutSeconds = chosen402 ? chosen402.maxTimeoutSeconds : 0;
  const badUsdtDomain = chosen402 ? chosen402.badUsdtDomain : false;
  const uniqueNetworks = chosen402 ? chosen402.liveNetworks : [];
  const uniquePayTos = chosen402 ? chosen402.livePayTos : [];
  const parseError = chosen402 ? chosen402.parseError : bestNon402?.parseError || null;
  const outcome = chosen402 ? chosen402.outcome : bestNon402?.outcome || "unreachable";
  const flags = chosen402 ? chosen402.flags : bestNon402?.flags ?? (FLAGS.UNREACHABLE_ENDPOINT | FLAGS.NOT_PAYABLE);

  const urlHash = keccak256(stringToBytes(check.url.toString()));
  const hdrCheck = classifyHeaderBytes(headerBytes);
  const verdict = computeX402Verdict(flags);
  const latencyMs = Date.now() - t0;

  const normalizedReq = requestedNetwork ? normalizeNetworkId(requestedNetwork) : "";
  const resolvedNetwork =
    normalizedReq ||
    (uniqueNetworks.some((n) => normalizeNetworkId(n) === "eip155:42220")
      ? "eip155:42220"
      : uniqueNetworks[0]
      ? normalizeNetworkId(uniqueNetworks[0])
      : "eip155:42220");

  const result = {
    chainId: resolvedNetwork === "eip155:8453" ? BASE_CHAIN_ID : CELO_CHAIN_ID,
    network: resolvedNetwork,
    declaredNetworks: uniqueNetworks,
    epochRegistry: VERIFY402_EPOCH_REGISTRY,
    baseEpochRegistry: env.BASE_EPOCH_REGISTRY && isAddress(env.BASE_EPOCH_REGISTRY) ? getAddress(env.BASE_EPOCH_REGISTRY) : null,
    url: check.url.toString(),
    urlHash,
    method: methodUsed,
    httpStatus,
    latencyMs,
    outcome,
    headerBytes,
    headerThresholds: { warnBytes: HEADER_WARN_BYTES, blockBytes: HEADER_BLOCK_BYTES },
    nodeJs16KBOverflowRisk: hdrCheck.overflow16KB,
    largeHeaderWarn: hdrCheck.largeWarn8KB,
    bodyBytes,
    hasBazaarOutputExample,
    hasLegacyOutputSchema,
    hasOutputSchema,
    maxTimeoutSeconds,
    badUsdtDomain,
    livePayTos: uniquePayTos,
    parseError,
    riskFlags: flags,
    flags: decodeFlagNames(flags),
    verdict,
    // Endpoint-only findings live in Merkle audit epochs (not agentId=0 attestations).
    endpointOnchainSource: "merkle_epoch",
  };

  const vet402Key = (env.VET402_API_KEY ?? "").trim();
  if (vet402Key && outcome === "valid_402") {
    const lastDelivered = await fetchLastDeliveredCached(
      check.url.toString(),
      methodUsed,
      resolvedNetwork,
      vet402Key
    );
    return { ...result, lastDelivered };
  }

  return result;
}

async function auditErc8004Agent(agentIdNum: number, env: Env = {}) {
  if (!Number.isInteger(agentIdNum) || agentIdNum <= 0) {
    return { error: "agentId must be a positive integer" };
  }
  const aid = BigInt(agentIdNum);
  let owner: Address | null = null;
  let agentWallet: Address | null = null;
  let tokenUri = "";
  try {
    owner = await withCeloClient((c) =>
      c.readContract({ address: ERC8004_IDENTITY, abi: ERC8004_ABI, functionName: "ownerOf", args: [aid] })
    );
  } catch {
    return {
      chainId: CELO_CHAIN_ID,
      registry: ERC8004_IDENTITY,
      agentId: agentIdNum,
      exists: false,
      verdict: "BLOCK",
      riskFlags: FLAGS.UNREACHABLE_ENDPOINT,
      flags: ["UNREACHABLE_ENDPOINT"],
    };
  }

  try {
    agentWallet = await withCeloClient((c) =>
      c.readContract({ address: ERC8004_IDENTITY, abi: ERC8004_ABI, functionName: "getAgentWallet", args: [aid] })
    );
  } catch {}
  try {
    tokenUri = await withCeloClient((c) =>
      c.readContract({ address: ERC8004_IDENTITY, abi: ERC8004_ABI, functionName: "tokenURI", args: [aid] })
    );
  } catch {}

  let flags = 0;
  let uriStatus = "empty_uri";
  let doc: any = null;
  const trimmed = (tokenUri || "").trim();

  if (!trimmed) {
    flags |= FLAGS.UNREACHABLE_ENDPOINT;
  } else if (trimmed.startsWith("data:")) {
    try {
      const idx = trimmed.indexOf(",");
      const raw = trimmed.slice(idx + 1);
      const decoded = trimmed.includes(";base64,") ? safeBase64Decode(raw) : decodeURIComponent(raw);
      doc = JSON.parse(decoded);
      uriStatus = "ok_inline";
    } catch {
      uriStatus = "invalid_data_uri";
      flags |= FLAGS.EMPTY_OR_NON_JSON_200;
    }
  } else if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    const safe = isSafePublicUrl(trimmed);
    if (!safe.ok) {
      uriStatus = "blocked_url";
      flags |= FLAGS.UNREACHABLE_ENDPOINT;
    } else if (
      safe.url &&
      safe.url.origin === BASE_URL &&
      (safe.url.pathname === "/.well-known/agent.json" || safe.url.pathname === "/agent.json")
    ) {
      doc = buildAgentRegistrationJson(env);
      uriStatus = "ok_http";
    } else {
      try {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), 7500);
        const r = await fetch(trimmed, { headers: { "User-Agent": "SidecooVerify402/1.1" }, signal: ac.signal });
        clearTimeout(timer);
        if (!r.ok) {
          uriStatus = `http_${r.status}`;
          flags |= FLAGS.UNREACHABLE_ENDPOINT;
        } else {
          const txt = (await r.text()).slice(0, 65536);
          if (!txt.trim()) {
            uriStatus = "empty_200";
            flags |= FLAGS.EMPTY_OR_NON_JSON_200;
          } else {
            try {
              doc = JSON.parse(txt);
              uriStatus = "ok_http";
            } catch {
              uriStatus = "non_json_200";
              flags |= FLAGS.EMPTY_OR_NON_JSON_200;
            }
          }
        }
      } catch {
        uriStatus = "unreachable";
        flags |= FLAGS.UNREACHABLE_ENDPOINT;
      }
    }
  } else if (trimmed.startsWith("ipfs://")) {
    uriStatus = "ipfs_uri";
  } else {
    uriStatus = "non_standard_uri";
    flags |= FLAGS.UNREACHABLE_ENDPOINT;
  }

  let name = "";
  let hasRegBackref = false;
  let serviceCount = 0;
  let serviceTypes: string[] = [];
  let x402Support = false;

  if (doc && typeof doc === "object" && !Array.isArray(doc)) {
    name = String(doc.name || "").slice(0, 80);
    x402Support = Boolean(doc.x402Support);
    const svcs = Array.isArray(doc.services) ? doc.services : Array.isArray(doc.endpoints) ? doc.endpoints : [];
    serviceCount = svcs.length;
    serviceTypes = svcs
      .map((s: any) => String(s?.name || s?.type || "").toLowerCase())
      .filter(Boolean)
      .slice(0, 8);
    const regs = Array.isArray(doc.registrations) ? doc.registrations : [];
    hasRegBackref = regs.some((r: any) => String(r?.agentId) === String(agentIdNum));
    if (!hasRegBackref) flags |= FLAGS.MISSING_REG_BACKREF;
    if (serviceCount === 0) flags |= FLAGS.ZERO_SERVICES;
  } else if (uriStatus === "ok_http" || uriStatus === "ok_inline") {
    uriStatus = "json_not_object";
    flags |= FLAGS.EMPTY_OR_NON_JSON_200;
  }

  const attReg = getAttestationRegistry(env);
  const zeroBytes32: Hex = "0x0000000000000000000000000000000000000000000000000000000000000000";
  const candidateSelf =
    agentWallet && agentWallet !== "0x0000000000000000000000000000000000000000" ? agentWallet : owner;
  let selfHumanBacked = false;
  let selfAgentId = 0n;
  let onchainStats: any = null;
  try {
    if (attReg.isV11) {
      const s = await withCeloClient((c) =>
        c.readContract({
          address: attReg.address,
          abi: ATTESTATION_V11_ABI,
          functionName: "getTargetTrustSummary",
          args: [aid, candidateSelf],
        })
      );
      selfHumanBacked = s[2];
      selfAgentId = s[3];
      onchainStats = s[4];
    } else {
      const s = await withCeloClient((c) =>
        c.readContract({
          address: attReg.address,
          abi: EPOCH_REGISTRY_ABI,
          functionName: "getTargetTrustSummary",
          args: [aid, zeroBytes32, candidateSelf],
        })
      );
      selfHumanBacked = s[2];
      selfAgentId = s[3];
      onchainStats = s[4];
    }
  } catch {}

  const verdict =
    flags & (FLAGS.EMPTY_OR_NON_JSON_200 | FLAGS.UNREACHABLE_ENDPOINT)
      ? "BLOCK"
      : flags !== 0
      ? "WARN"
      : "ALLOW";

  return {
    chainId: CELO_CHAIN_ID,
    erc8004Registry: ERC8004_IDENTITY,
    epochRegistry: VERIFY402_EPOCH_REGISTRY,
    attestationRegistry: attReg.address,
    agentId: agentIdNum,
    exists: true,
    owner,
    agentWallet,
    name,
    uriPreview: trimmed.slice(0, 180),
    uriStatus,
    hasRegistrationBackref: hasRegBackref,
    serviceCount,
    serviceTypes,
    x402Support,
    selfHumanBacked,
    selfAgentId: Number(selfAgentId),
    riskFlags: flags,
    flags: decodeFlagNames(flags),
    verdict,
    onchainStats,
  };
}

async function checkSelfAgent(rawAddr: string, env: Env = {}) {
  if (!isAddress(rawAddr)) {
    return { error: "Invalid EVM address" };
  }
  const addr = getAddress(rawAddr);
  const attReg = getAttestationRegistry(env);
  const [verifiedRaw, selfAgentId, humanNullifier] = await withCeloClient((c) =>
    c.readContract({
      address: attReg.address,
      abi: attReg.isV11 ? ATTESTATION_V11_ABI : EPOCH_REGISTRY_ABI,
      functionName: "checkSelfVerification",
      args: [addr],
    })
  );
  // Fail-closed on zero nullifier even when reading legacy v1 contract
  const verified = Boolean(verifiedRaw) && humanNullifier !== 0n;
  const humanNullifierHash = humanNullifier !== 0n ? keccak256(toHex(humanNullifier, { size: 32 })) : null;
  return {
    chainId: CELO_CHAIN_ID,
    selfAgentRegistry: SELF_AGENT_REGISTRY,
    verify402Registry: attReg.address,
    agentAddress: addr,
    verified,
    selfAgentId: Number(selfAgentId),
    hasHumanNullifier: humanNullifier !== 0n,
    humanNullifierHash,
  };
}

async function verifyMerkleProofOnchain(
  epochId: number,
  leafDigest: string,
  proof: string[],
  chain: "celo" | "base" = "celo",
  env: Env = {}
) {
  if (!Number.isInteger(epochId) || epochId <= 0) return { error: "epochId must be a positive integer" };
  if (!/^0x[0-9a-fA-F]{64}$/.test(leafDigest)) return { error: "leafDigest must be bytes32 hex" };
  if (!Array.isArray(proof) || !proof.every((p) => /^0x[0-9a-fA-F]{64}$/.test(p))) {
    return { error: "proof must be an array of bytes32 hex strings" };
  }

  const useBase = chain === "base";
  if (useBase && (!env.BASE_EPOCH_REGISTRY || !isAddress(env.BASE_EPOCH_REGISTRY))) {
    return { error: "Base epoch registry is not configured on this worker" };
  }
  const registryAddr: Address = useBase
    ? getAddress(env.BASE_EPOCH_REGISTRY!)
    : VERIFY402_EPOCH_REGISTRY;
  const runRead = <T,>(fn: (c: any) => Promise<T>) =>
    useBase ? withBaseClient(fn) : withCeloClient(fn);

  const valid = (await runRead((c) =>
    c.readContract({
      address: registryAddr,
      abi: EPOCH_REGISTRY_ABI,
      functionName: "verifyFinding",
      args: [epochId, leafDigest as Hex, proof as Hex[]],
    })
  )) as boolean;
  const epoch = (await runRead((c) =>
    c.readContract({
      address: registryAddr,
      abi: EPOCH_REGISTRY_ABI,
      functionName: "auditEpochs",
      args: [epochId],
    })
  )) as readonly [Hex, number, number, bigint, Address, string];
  return {
    chain: useBase ? "base" : "celo",
    chainId: useBase ? BASE_CHAIN_ID : CELO_CHAIN_ID,
    verify402Registry: registryAddr,
    epochId,
    leafDigest,
    validOnChain: valid,
    onChainRoot: epoch[0],
    endpointsAudited: Number(epoch[1]),
    issuesFound: Number(epoch[2]),
    publishedAt: Number(epoch[3]),
    reportURI: epoch[5],
  };
}

async function handleDeepAudit(req: Request, env: Env): Promise<Response> {
  const selfAddrHdr = req.headers.get("x-self-agent-address") || "";
  const selfSigHdr = req.headers.get("x-self-agent-signature") || "";
  const selfTsHdr = req.headers.get("x-self-agent-timestamp") || "";
  const paySig = req.headers.get("payment-signature") || req.headers.get("x-payment");

  const paymentRequiredPayload = buildX402PaymentRequiredPayload(BASE_URL, CELO_USDC, OWNER_PAYOUT);
  const encodedChallenge = safeBase64Encode(JSON.stringify(paymentRequiredPayload));

  // Unpaid/unauthenticated probes (including empty POST / `{}` quotes from @celo/buy or x402 SDKs)
  // MUST receive the HTTP 402 quote before request body validation.
  const hasSelfHeaders = Boolean(selfAddrHdr && selfSigHdr && selfTsHdr && isAddress(selfAddrHdr));
  if (!hasSelfHeaders && !paySig) {
    return jsonResp(paymentRequiredPayload, 402, {
      "PAYMENT-REQUIRED": encodedChallenge,
      "X-Verify402-Auth-Tier": "unverified-402",
    });
  }

  const rawBody = await req.text();
  let body: any = {};
  try {
    body = rawBody ? JSON.parse(rawBody) : {};
  } catch {
    return jsonResp({ error: "Invalid JSON body" }, 400);
  }

  const urls: string[] = Array.isArray(body.urls) ? body.urls.slice(0, 5).map(String) : [];
  const agentIds: number[] = Array.isArray(body.agentIds) ? body.agentIds.slice(0, 5).map(Number) : [];
  const requestedNetwork = typeof body.network === "string" ? body.network : undefined;
  if (urls.length === 0 && agentIds.length === 0) {
    return jsonResp({ error: "Provide non-empty urls[] and/or agentIds[] (max 5 each)" }, 400);
  }

  const runBatchAudit = async () => {
    const [x402Results, ercResults] = await Promise.all([
      Promise.all(urls.map((u) => preflightX402(u, env, requestedNetwork))),
      Promise.all(agentIds.map((id) => auditErc8004Agent(id, env))),
    ]);
    return [...x402Results, ...ercResults];
  };

  // Path A: Self Agent ID free sybil-resistant tier (rate-limited strictly by humanNullifier)
  if (hasSelfHeaders) {
    const tsNum = Number(selfTsHdr);
    const tsMs = tsNum > 1e12 ? tsNum : tsNum * 1000;
    const skewMs = Math.abs(Date.now() - tsMs);
    if (Number.isFinite(tsMs) && skewMs <= 300_000) {
      const bodyHash = keccak256(stringToBytes(rawBody));
      const urlObj = new URL(req.url);
      const candidates = [
        `verify402-deep-audit:${selfTsHdr}:${bodyHash}`,
        `${selfTsHdr}\nPOST\n${urlObj.pathname}\n${bodyHash}`,
        `${selfTsHdr}:POST:${urlObj.pathname}:${rawBody}`,
      ];
      const expected = getAddress(selfAddrHdr);
      let sigMatched = false;
      for (const msg of candidates) {
        try {
          const recovered = await recoverMessageAddress({ message: msg, signature: selfSigHdr as Hex });
          if (getAddress(recovered) === expected) {
            sigMatched = true;
            break;
          }
        } catch {}
      }
      if (sigMatched) {
        const selfRes = await checkSelfAgent(expected, env);
        if (!("error" in selfRes) && selfRes.verified && selfRes.selfAgentId > 0 && selfRes.humanNullifierHash) {
          const parsedLimit = Number(env.SELF_HOURLY_LIMIT || DEFAULT_SELF_HOURLY_LIMIT);
          const hourlyLimit =
            Number.isFinite(parsedLimit) && parsedLimit > 0 ? Math.floor(parsedLimit) : DEFAULT_SELF_HOURLY_LIMIT;

          const quota = await consumeHumanNullifierQuota(
            getRateLimitStore(env),
            selfRes.humanNullifierHash,
            hourlyLimit
          );

          const rlHeaders: Record<string, string> = {
            "X-Verify402-Auth-Tier": "self-human-verified",
            "X-RateLimit-Limit": String(quota.limit),
            "X-RateLimit-Remaining": String(quota.remaining),
            "X-RateLimit-Reset": String(quota.resetAtUnix),
          };

          if (!quota.allowed) {
            return jsonResp(
              {
                error: "Hourly free deep-audit quota exhausted for this Self humanNullifier",
                limitPerHour: quota.limit,
                resetAtUnix: quota.resetAtUnix,
                retryAfterSeconds: quota.retryAfterSeconds,
                note: "Quota is shared across all agent wallets backed by the same humanNullifier. Wait for reset or pay via x402.",
              },
              429,
              { ...rlHeaders, "Retry-After": String(quota.retryAfterSeconds) }
            );
          }

          const results = await runBatchAudit();
          return jsonResp(
            {
              authTier: "self-human-verified",
              selfAgentId: selfRes.selfAgentId,
              humanNullifierHash: selfRes.humanNullifierHash,
              quota: { limit: quota.limit, remaining: quota.remaining, resetAtUnix: quota.resetAtUnix },
              auditedAtUtc: new Date().toISOString(),
              results,
            },
            200,
            rlHeaders
          );
        }
      }
    }
  }

  // Path B: x402 payment header -> verify -> execute -> settle -> 200
  if (paySig) {
    const outcome = await executePaidDeepAudit({
      paymentSignatureHeader: paySig,
      paymentRequirements: paymentRequiredPayload.accepts[0],
      facilitatorUrl: env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL,
      facilitatorApiKey: env.X402_FACILITATOR_API_KEY,
      runAudit: runBatchAudit,
    });

    if (outcome.status === 200) {
      return jsonResp(
        {
          authTier: "x402-paid",
          selfAgentId: null,
          settlementStatus: outcome.settlementStatus,
          settlement: outcome.settlement,
          auditedAtUtc: new Date().toISOString(),
          results: outcome.results,
        },
        200,
        {
          "X-Verify402-Auth-Tier": "x402-paid",
          "PAYMENT-RESPONSE": outcome.paymentResponseHeader,
        }
      );
    }

    if (outcome.status === 503) {
      return jsonResp(
        {
          error: outcome.error,
          settlementStatus: outcome.settlementStatus,
          retryWithNewPaymentWarning: true,
        },
        503,
        { "X-Verify402-Auth-Tier": "x402-settlement-unknown" }
      );
    }

    if (outcome.status === 500) {
      return jsonResp(
        {
          error: outcome.error,
          settlementStatus: outcome.settlementStatus,
        },
        500,
        { "X-Verify402-Auth-Tier": "x402-not-settled" }
      );
    }

    return jsonResp(
      {
        ...paymentRequiredPayload,
        error: outcome.error,
        settlementStatus: outcome.settlementStatus,
      },
      402,
      {
        "PAYMENT-REQUIRED": encodedChallenge,
        "X-Verify402-Auth-Tier": "unverified-402",
      }
    );
  }

  return jsonResp(paymentRequiredPayload, 402, {
    "PAYMENT-REQUIRED": encodedChallenge,
    "X-Verify402-Auth-Tier": "unverified-402",
  });
}

const MCP_TOOLS = [
  {
    name: "verify402_preflight_x402",
    description:
      "Live preflight audit for any Celo (eip155:42220) or Base (eip155:8453) x402 seller URL before an agent pays. Supports GET and POST-only sellers, verifies valid HTTP 402 + non-empty accepts[], network match, expectedPayTo, PAYMENT-REQUIRED header size (>16,384 B BLOCK; 8,193-16,384 B WARN), x402 v2 bazaar output declarations, Celo USDT EIP-712 domain, replay timeout, silent empty_200 failures, and optional vet402 delivery history.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: {
        url: { type: "string", description: "Public HTTPS x402 endpoint URL to preflight" },
        network: {
          type: "string",
          description: "Optional CAIP-2 network to require/check (e.g. eip155:42220 for Celo, eip155:8453 for Base)",
        },
        method: {
          type: "string",
          enum: ["GET", "POST"],
          description: "Optional HTTP method to probe (defaults to GET with automatic POST fallback when non-402)",
        },
        expectedPayTo: {
          type: "string",
          pattern: "^0x[0-9a-fA-F]{40}$",
          description: "Optional expected payTo EVM address; flags PAYTO_MISMATCH if missing or different",
        },
      },
    },
  },
  {
    name: "verify402_audit_erc8004",
    description:
      "Audit a Celo Mainnet ERC-8004 Identity agentId on-chain and off-chain. Checks ownerOf, tokenURI reachability, silent non_json_200/empty_200 failures, cross-domain registrations back-reference, declared MCP/x402 services, Self Agent ID human backing, and on-chain attestation counts.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["agentId"],
      properties: {
        agentId: { type: "integer", minimum: 1, description: "Celo Mainnet ERC-8004 agentId" },
      },
    },
  },
  {
    name: "verify402_check_self_agent",
    description:
      "Verify whether an EVM address holds an active, fresh, official-Hub Self Protocol Agent ID with a non-zero humanNullifier on Celo Mainnet.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["address"],
      properties: {
        address: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$", description: "EVM agent address" },
      },
    },
  },
  {
    name: "verify402_verify_proof",
    description:
      "Cryptographically verify an audit finding leaf digest and Merkle proof against the immutable Merkle root stored on Celo Mainnet (Verify402Registry 0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44) or Base Mainnet (Verify402BaseEpochRegistry 0xbfDEF62c7C51d1f3455E45aF6e3101F697D88550).",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["epochId", "leafDigest", "proof"],
      properties: {
        chain: {
          type: "string",
          enum: ["celo", "base"],
          description: "Target chain registry (default: celo)",
        },
        epochId: { type: "integer", minimum: 1 },
        leafDigest: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" },
        proof: { type: "array", items: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" } },
      },
    },
  },
  {
    name: "verify402_ecosystem_report",
    description:
      "Return the latest anchored Celo Mainnet or Base Mainnet ecosystem audit summary, Merkle root, and corrections link.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        chain: {
          type: "string",
          enum: ["celo", "base"],
          description: "Target chain ecosystem report (default: celo)",
        },
      },
    },
  },
];

async function handleMcp(req: Request, env: Env): Promise<Response> {
  let rpc: any;
  try {
    rpc = await req.json();
  } catch {
    return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const id = rpc?.id ?? null;
  const method = rpc?.method;

  if (method === "notifications/initialized") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (method === "ping") {
    return jsonResp({ jsonrpc: "2.0", id, result: {} });
  }
  if (method === "initialize") {
    return jsonResp({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-06-18",
        capabilities: { tools: { listChanged: false }, resources: { listChanged: false } },
        serverInfo: { name: "sidecoo-verify402", version: "1.2.1" },
        instructions:
          "Sidecoo Verify402 is a read-only, non-custodial multi-chain verification MCP server covering Celo Mainnet (eip155:42220) and Base Mainnet (eip155:8453). It never asks for private keys or seed phrases. Use it to preflight GET/POST x402 endpoints, audit Celo ERC-8004 agents, verify Self Agent IDs, and check on-chain Merkle audit proofs on Celo (0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44) and Base (0xbfDEF62c7C51d1f3455E45aF6e3101F697D88550).",
      },
    });
  }
  if (method === "tools/list") {
    return jsonResp({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }
  if (method === "resources/list") {
    return jsonResp({
      jsonrpc: "2.0",
      id,
      result: {
        resources: [
          {
            uri: `${BASE_URL}/api/v1/epochs/1`,
            name: "Celo Mainnet Epoch 1 Audit Report (historical; see CORRECTIONS.md)",
            mimeType: "application/json",
          },
          {
            uri: `${BASE_URL}/llms.txt`,
            name: "Verify402 LLM & Agent Quickstart Guide",
            mimeType: "text/plain",
          },
        ],
      },
    });
  }
  if (method === "resources/read") {
    const uri = rpc?.params?.uri;
    if (uri === `${BASE_URL}/api/v1/epochs/1`) {
      return jsonResp({
        jsonrpc: "2.0",
        id,
        result: { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(epoch1Data.summary) }] },
      });
    }
    return jsonResp({ jsonrpc: "2.0", id, error: { code: -32602, message: "Unknown resource URI" } }, 404);
  }
  if (method === "tools/call") {
    const name = rpc?.params?.name;
    const args = rpc?.params?.arguments || {};
    let out: unknown;
    try {
      if (name === "verify402_preflight_x402") {
        out = await preflightX402(
          String(args.url || ""),
          env,
          typeof args.network === "string" ? args.network : undefined,
          typeof args.method === "string" ? args.method : undefined,
          typeof args.expectedPayTo === "string" ? args.expectedPayTo : undefined
        );
      } else if (name === "verify402_audit_erc8004") {
        out = await auditErc8004Agent(Number(args.agentId), env);
      } else if (name === "verify402_check_self_agent") {
        out = await checkSelfAgent(String(args.address || ""), env);
      } else if (name === "verify402_verify_proof") {
        const chainArg = args.chain === "base" ? "base" : "celo";
        out = await verifyMerkleProofOnchain(Number(args.epochId), String(args.leafDigest), args.proof, chainArg, env);
      } else if (name === "verify402_ecosystem_report") {
        const chainArg = args.chain === "base" ? "base" : "celo";
        const liveLatest = await fetchLatestEpochSummary(chainArg);
        if (liveLatest) {
          out = {
            ...liveLatest,
            correctionsUrl: `${REPO_URL}/blob/main/CORRECTIONS.md`,
            dashboardUrl: DASHBOARD_URL,
            fullReportUrl: `${BASE_URL}/api/v1/epochs/latest?chain=${chainArg}`,
          };
        } else {
          out = {
            epochId: epoch1Data.epochId,
            chain: "celo",
            chainId: epoch1Data.chainId,
            registryContract: VERIFY402_EPOCH_REGISTRY,
            merkleRoot: epoch1Data.merkleRoot,
            generatedAtUtc: epoch1Data.generatedAtUtc,
            correctionsUrl: `${REPO_URL}/blob/main/CORRECTIONS.md`,
            summary: epoch1Data.summary,
            fullReportUrl: `${BASE_URL}/api/v1/epochs/1`,
            dashboardUrl: DASHBOARD_URL,
          };
        }
      } else {
        return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } }, 404);
      }
      return jsonResp({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2) }],
          structuredContent: out,
        },
      });
    } catch (e: any) {
      return jsonResp({
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `Tool error: ${String(e?.message || e)}` }],
        },
      });
    }
  }
  return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

function buildAgentRegistrationJson(env: Env) {
  const ercId = Number(env.ERC8004_AGENT_ID || DEFAULT_ERC8004_AGENT_ID);
  const attReg = getAttestationRegistry(env);
  const registrations: any[] = [
    {
      agentId: SELF_AGENT_ID,
      agentRegistry: `eip155:42220:${SELF_AGENT_REGISTRY}`,
    },
  ];
  if (ercId > 0) {
    registrations.unshift({
      agentId: ercId,
      agentRegistry: `eip155:42220:${ERC8004_IDENTITY}`,
    });
  }
  return {
    type: "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    name: "Sidecoo Verify402",
    description:
      "Celo Mainnet preflight verification & on-chain Merkle audit infrastructure for ERC-8004 agents and x402 sellers. Checks x402 v2 extensions.bazaar output examples, PAYMENT-REQUIRED header size (>16,384 B BLOCK / 8,193-16,384 B WARN), and non_json_200/empty_200 failures.",
    image: `${BASE_URL}/logo.svg`,
    active: true,
    x402Support: true,
    supportedTrust: ["reputation", "crypto-economic", "self-proof-of-human"],
    services: [
      { name: "web", endpoint: DASHBOARD_URL },
      { name: "MCP", endpoint: `${BASE_URL}/mcp`, version: "2025-06-18" },
      { name: "A2A", endpoint: `${BASE_URL}/.well-known/agent-card.json`, version: "0.3.0" },
      { name: "x402", endpoint: `${BASE_URL}/api/v1/deep-audit`, version: "2" },
      { name: "docs", endpoint: `${BASE_URL}/llms.txt` },
    ],
    contracts: {
      chainId: CELO_CHAIN_ID,
      verify402EpochRegistry: VERIFY402_EPOCH_REGISTRY,
      verify402AttestationRegistry: attReg.address,
      baseChainId: BASE_CHAIN_ID,
      baseEpochRegistry: env.BASE_EPOCH_REGISTRY && isAddress(env.BASE_EPOCH_REGISTRY) ? getAddress(env.BASE_EPOCH_REGISTRY) : null,
      erc8004Identity: ERC8004_IDENTITY,
      selfAgentRegistry: SELF_AGENT_REGISTRY,
    },
    selfAgent: {
      agentId: SELF_AGENT_ID,
      agentAddress: SELF_AGENT_ADDR,
      ownerAddress: OWNER_PAYOUT,
    },
    registrations,
  };
}

const LLMS_TXT = `# Sidecoo Verify402 — Multi-Chain (Celo & Base) x402 & ERC-8004 Verification Layer

> Non-custodial pre-payment verification firewall, GET/POST silent-failure detection (NOT_PAYABLE, NETWORK_MISMATCH, BAD_USDT_DOMAIN, empty_200, non_json_200, x402 v2 bazaar output declarations, >16,384 B PAYMENT-REQUIRED header overflow), and on-chain Merkle proofs across Celo Mainnet (eip155:42220) and Base Mainnet (eip155:8453).

## Corrections Notice
- See ${REPO_URL}/blob/main/CORRECTIONS.md for our permanent public corrections log (including Epoch 1 threshold retractions and Base Epoch 1 GET/POST fallback retraction).

## Contracts
- Celo Mainnet (42220) Verify402Registry (MIT, Sourcify exact_match & Blockscout verified): ${VERIFY402_EPOCH_REGISTRY}
- Celo Mainnet (42220) Verify402AttestationRegistry (v1.1): 0xca2ebb3777f34ffF44a1428e512C2c0DfC965a41
- Base Mainnet (8453) Verify402BaseEpochRegistry (MIT, Sourcify exact_match verified): 0xbfDEF62c7C51d1f3455E45aF6e3101F697D88550
- Celo ERC-8004 Identity Registry: ${ERC8004_IDENTITY}
- Celo SelfAgentRegistry: ${SELF_AGENT_REGISTRY}
- Sidecoo Self Agent ID: #${SELF_AGENT_ID} (${SELF_AGENT_ADDR})

## Public Endpoints
- MCP (Streamable HTTP, JSON-RPC 2.0, read-only, Celo + Base): POST ${BASE_URL}/mcp
- Single x402 Preflight (free, Celo or Base): GET ${BASE_URL}/api/v1/preflight?url=<https_url>&network=eip155:42220|eip155:8453
- Single ERC-8004 Audit (free, Celo): GET ${BASE_URL}/api/v1/agent/<agentId>
- Self Agent Verification Check (free, Celo): GET ${BASE_URL}/api/v1/self/<address>
- Batch Deep Audit (free up to 60/hr per Self humanNullifier; $0.001 USDC on Celo x402 verify->execute->settle otherwise): POST ${BASE_URL}/api/v1/deep-audit
- Latest Audit Epoch (Celo / Base): GET ${BASE_URL}/api/v1/epochs/latest?chain=celo|base
- Epoch Index (all chains): GET ${BASE_URL}/api/v1/epochs/index
- Terms & Support: GET ${BASE_URL}/terms · GET ${BASE_URL}/support
- ERC-8004 Registration JSON: GET ${BASE_URL}/.well-known/agent.json
- Interactive Multi-Chain Dashboard: ${DASHBOARD_URL}
- Zero-Dependency SDK & GitHub Action (MIT): ${REPO_URL}

## Quick MCP Call (Base or Celo)
curl -s -X POST ${BASE_URL}/mcp \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify402_preflight_x402","arguments":{"url":"https://api.exa.ai/search","network":"eip155:8453"}}}'
`;

const TERMS_TXT = `# Sidecoo Verify402 — Terms of Service & Support

Operator: Sidecoo (Bao-Wen Chen / GitHub @boowenchen)
Service Origin: ${BASE_URL}
Repository (MIT License): ${REPO_URL}
Contact & Support: hackou.com@gmail.com · ${REPO_URL}/issues

## Service Scope
- Sidecoo Verify402 performs live read-only HTTP preflight checks (unpaid GET/POST 402 quote probes) and public on-chain reads on Celo Mainnet (eip155:42220) and Base Mainnet (eip155:8453).
- Non-custodial: Verify402 never asks for, receives, or stores user private keys or seed phrases.
- Informational verification only: verdicts (ALLOW / WARN / BLOCK) reflect deterministic protocol checks at probe time and do not constitute financial, legal, or investment advice.

## Paid Route Settlement & Refund Policy (POST /api/v1/deep-audit)
- Price: $0.001 USDC on Celo Mainnet via x402 exact scheme (facilitator: https://api.x402.celo.org).
- Execution order: Verify402 verifies the payment authorization, runs the requested audit BEFORE calling /settle, and only settles on successful execution. If the audit throws an internal error (HTTP 500), the payment is NOT settled and the buyer is not charged.
- Timeout / Ambiguous Settlement (HTTP 503): Do not automatically resend a new payment before checking on-chain USDC settlement status.
- Refunds / Disputes: If a buyer was charged on-chain (provide Celo TX hash and request timestamp) without receiving a valid JSON response, email hackou.com@gmail.com or open an issue at ${REPO_URL}/issues for manual verification and on-chain USDC refund within 72 hours.

## Privacy & Data Sources
- Stateless request handling: audit queries are not sold or stored as user profiles. Optional delivery timestamps are queried from vet402.com (cached up to 10 minutes by canonical URL + method + network).
- No personal data, face/image generation, or user PII lookup is performed.
`;

const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <rect width="256" height="256" rx="48" fill="#0B1F1A"/>
  <path d="M128 34 L208 66 V128 C208 176 172 210 128 224 C84 210 48 176 48 128 V66 Z" fill="#13382E" stroke="#35D07F" stroke-width="10"/>
  <path d="M90 128 L116 154 L168 98" fill="none" stroke="#FBCC5C" stroke-width="16" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="128" y="206" text-anchor="middle" fill="#E9FFF4" font-family="ui-monospace,SFMono-Regular,monospace" font-size="22" font-weight="700">V402</text>
</svg>`;

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }
    const url = new URL(req.url);
    const path = url.pathname;

    if (path === "/" || path === "/health") {
      const attReg = getAttestationRegistry(env);
      let blockNumber: string | null = null;
      let latestEpoch = 0;
      let totalAttestations = "0";
      try {
        const blk = await withCeloClient((c) => c.getBlockNumber());
        blockNumber = blk.toString();
        const ep = await withCeloClient((c) =>
          c.readContract({ address: VERIFY402_EPOCH_REGISTRY, abi: EPOCH_REGISTRY_ABI, functionName: "latestEpochId" })
        );
        latestEpoch = Number(ep);
        const ta = await withCeloClient((c) =>
          c.readContract({
            address: attReg.address,
            abi: attReg.isV11 ? ATTESTATION_V11_ABI : EPOCH_REGISTRY_ABI,
            functionName: "totalAttestations",
          })
        );
        totalAttestations = ta.toString();
      } catch {}
      const baseLatestEpoch = await readBaseLatestEpoch(env.BASE_EPOCH_REGISTRY);
      return jsonResp({
        service: "sidecoo-verify402",
        version: "1.2.1",
        status: "ok",
        chainId: CELO_CHAIN_ID,
        supportedNetworks: ["eip155:42220", "eip155:8453"],
        blockNumber,
        verify402Registry: VERIFY402_EPOCH_REGISTRY,
        verify402AttestationRegistry: attReg.address,
        baseEpochRegistry: env.BASE_EPOCH_REGISTRY && isAddress(env.BASE_EPOCH_REGISTRY) ? getAddress(env.BASE_EPOCH_REGISTRY) : null,
        selfAgentId: SELF_AGENT_ID,
        erc8004AgentId: Number(env.ERC8004_AGENT_ID || DEFAULT_ERC8004_AGENT_ID),
        onchainLatestEpoch: latestEpoch,
        baseOnchainLatestEpoch: baseLatestEpoch,
        onchainTotalAttestations: totalAttestations,
        facilitatorKeyConfigured: Boolean((env.X402_FACILITATOR_API_KEY ?? "").trim()),
        vet402Enabled: Boolean((env.VET402_API_KEY ?? "").trim()),
        epoch1MerkleRoot: epoch1Data.merkleRoot,
        headerThresholds: { warnBytes: HEADER_WARN_BYTES, blockBytes: HEADER_BLOCK_BYTES },
        correctionsUrl: `${REPO_URL}/blob/main/CORRECTIONS.md`,
        endpoints: {
          mcp: `${BASE_URL}/mcp`,
          preflight: `${BASE_URL}/api/v1/preflight?url=...&network=eip155:42220|eip155:8453`,
          agentAudit: `${BASE_URL}/api/v1/agent/10072`,
          selfCheck: `${BASE_URL}/api/v1/self/${SELF_AGENT_ADDR}`,
          deepAudit: `${BASE_URL}/api/v1/deep-audit`,
          epochLatest: `${BASE_URL}/api/v1/epochs/latest?chain=celo|base`,
          epochIndex: `${BASE_URL}/api/v1/epochs/index`,
          epoch1: `${BASE_URL}/api/v1/epochs/1`,
          terms: `${BASE_URL}/terms`,
          support: `${BASE_URL}/support`,
          agentJson: `${BASE_URL}/.well-known/agent.json`,
          llmsTxt: `${BASE_URL}/llms.txt`,
          dashboard: DASHBOARD_URL,
        },
      });
    }

    if (path === "/mcp" && req.method === "POST") {
      return handleMcp(req, env);
    }
    if (path === "/api/v1/preflight" && req.method === "GET") {
      const target = url.searchParams.get("url") || "";
      const network = url.searchParams.get("network") || undefined;
      const method = url.searchParams.get("method") || undefined;
      const expectedPayTo = url.searchParams.get("expectedPayTo") || undefined;
      if (!target) return jsonResp({ error: "Missing ?url= parameter" }, 400);
      return jsonResp(await preflightX402(target, env, network, method, expectedPayTo));
    }
    if (path.startsWith("/api/v1/agent/") && req.method === "GET") {
      const idNum = Number(path.split("/").pop());
      return jsonResp(await auditErc8004Agent(idNum, env));
    }
    if (path.startsWith("/api/v1/self/") && req.method === "GET") {
      const addr = path.split("/").pop() || "";
      return jsonResp(await checkSelfAgent(addr, env));
    }
    if (path === "/api/v1/deep-audit" && req.method === "POST") {
      return handleDeepAudit(req, env);
    }
    if (path === "/api/v1/epochs/1" && req.method === "GET") {
      return jsonResp(epoch1Data);
    }
    if (path === "/api/v1/epochs/index" && req.method === "GET") {
      const idx =
        (await fetchCachedJson(`${DASHBOARD_URL}epochs-index.json`)) ||
        (await fetchCachedJson("https://raw.githubusercontent.com/boowenchen/sidecoo-celo-verify402/main/docs/epochs-index.json"));
      if (idx) return jsonResp(idx);
      return jsonResp({ error: "Epoch index temporarily unavailable" }, 503);
    }
    if ((path === "/api/v1/epochs/latest" || path === "/api/v1/epochs/base/latest") && req.method === "GET") {
      const chainParam =
        path === "/api/v1/epochs/base/latest" || url.searchParams.get("chain") === "base" ? "base" : "celo";
      const liveLatest = await fetchLatestEpochSummary(chainParam);
      if (liveLatest) return jsonResp(liveLatest);
      if (chainParam === "celo") return jsonResp(epoch1Data);
      return jsonResp({ error: "Base latest epoch temporarily unavailable" }, 503);
    }
    if (path === "/.well-known/agent.json" || path === "/.well-known/agent-card.json" || path === "/agent.json") {
      return jsonResp(buildAgentRegistrationJson(env));
    }
    if (path === "/llms.txt" || path === "/skill.md") {
      return new Response(LLMS_TXT, {
        status: 200,
        headers: corsHeaders({ "Content-Type": "text/plain; charset=utf-8" }),
      });
    }
    if (path === "/terms" || path === "/support" || path === "/legal") {
      return new Response(TERMS_TXT, {
        status: 200,
        headers: corsHeaders({ "Content-Type": "text/plain; charset=utf-8" }),
      });
    }
    if (path === "/logo.svg") {
      return new Response(LOGO_SVG, {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        }),
      });
    }

    return jsonResp({ error: "Not found", docs: `${BASE_URL}/llms.txt` }, 404);
  },
};
