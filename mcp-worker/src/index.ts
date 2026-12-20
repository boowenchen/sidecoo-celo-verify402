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

const CELO_CHAIN_ID = 42220;
const CELO_RPCS = [
  "https://forno.celo.org",
  "https://celo.drpc.org",
  "https://rpc.ankr.com/celo",
];

const VERIFY402_REGISTRY: Address = "0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44";
const ERC8004_IDENTITY: Address = "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432";
const SELF_AGENT_REGISTRY: Address = "0xaC3DF9ABf80d0F5c020C06B04Cced27763355944";
const OWNER_PAYOUT: Address = "0x17dcBb0Be5ac525441619Ee573fdA02C6305AD06";
const CELO_USDC: Address = "0xcebA9300f2b948710d2653dD7B07f33A8B32118C";
const SELF_AGENT_ID = 332;
const SELF_AGENT_ADDR: Address = "0xF4cbE6E06dd639628F9fc37bC135f02acF9D1273";
const DEFAULT_ERC8004_AGENT_ID = 10364;

const BASE_URL = "https://verify402.sidecoo.com";
const REPO_URL = "https://github.com/boowenchen/sidecoo-celo-verify402";
const DASHBOARD_URL = "https://boowenchen.github.io/sidecoo-celo-verify402/";

const FLAGS = {
  MISSING_OUTPUT_SCHEMA: 1 << 0,
  HEADER_OVERFLOW_8KB: 1 << 1,
  EMPTY_OR_NON_JSON_200: 1 << 2,
  MISSING_REG_BACKREF: 1 << 3,
  PAYTO_MISMATCH: 1 << 4,
  LONG_REPLAY_TIMEOUT: 1 << 5,
  UNREACHABLE_ENDPOINT: 1 << 6,
  ZERO_SERVICES: 1 << 7,
} as const;

const REGISTRY_ABI = parseAbi([
  "function latestEpochId() view returns (uint32)",
  "function totalEpochsPublished() view returns (uint256)",
  "function totalAttestations() view returns (uint256)",
  "function auditEpochs(uint32) view returns (bytes32 merkleRoot, uint32 endpointsAudited, uint32 issuesFound, uint64 publishedAt, address publisher, string reportURI)",
  "function verifyFinding(uint32 epochId, bytes32 leafDigest, bytes32[] proof) view returns (bool)",
  "function checkSelfVerification(address agentAddr) view returns (bool verified, uint256 selfAgentId, uint256 humanNullifier)",
  "function getTargetTrustSummary(uint256 targetAgentId, bytes32 targetUrlHash, address candidateSelfAddr) view returns (bool erc8004Exists, address erc8004Owner, bool selfHumanBacked, uint256 selfAgentId, (uint32 allowCount, uint32 warnCount, uint32 blockCount, uint32 selfAllowCount, uint32 selfWarnCount, uint32 selfBlockCount, uint64 lastUpdated) stats)",
]);

const ERC8004_ABI = parseAbi([
  "function ownerOf(uint256 tokenId) view returns (address)",
  "function getAgentWallet(uint256 agentId) view returns (address)",
  "function tokenURI(uint256 tokenId) view returns (string)",
]);

interface Env {
  ERC8004_AGENT_ID?: string;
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
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, X-Verify402-Auth-Tier",
    ...extra,
  };
}

function jsonResp(data: unknown, status = 200, extraHeaders: Record<string, string> = {}) {
  return new Response(JSON.stringify(data, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8", ...extraHeaders }),
  });
}

function decodeFlagNames(mask: number): string[] {
  const names: string[] = [];
  if (mask & FLAGS.MISSING_OUTPUT_SCHEMA) names.push("MISSING_OUTPUT_SCHEMA");
  if (mask & FLAGS.HEADER_OVERFLOW_8KB) names.push("HEADER_OVERFLOW_8KB");
  if (mask & FLAGS.EMPTY_OR_NON_JSON_200) names.push("EMPTY_OR_NON_JSON_200");
  if (mask & FLAGS.MISSING_REG_BACKREF) names.push("MISSING_REG_BACKREF");
  if (mask & FLAGS.PAYTO_MISMATCH) names.push("PAYTO_MISMATCH");
  if (mask & FLAGS.LONG_REPLAY_TIMEOUT) names.push("LONG_REPLAY_TIMEOUT");
  if (mask & FLAGS.UNREACHABLE_ENDPOINT) names.push("UNREACHABLE_ENDPOINT");
  if (mask & FLAGS.ZERO_SERVICES) names.push("ZERO_SERVICES");
  return names;
}

function safeBase64Decode(b64: string): string {
  const norm = b64.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function safeBase64Encode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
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

async function preflightX402(rawUrl: string) {
  const check = isSafePublicUrl(rawUrl);
  if (!check.ok || !check.url) {
    return { url: rawUrl, verdict: "BLOCK", riskFlags: FLAGS.UNREACHABLE_ENDPOINT, flags: ["UNREACHABLE_ENDPOINT"], error: check.reason };
  }
  const t0 = Date.now();
  let flags = 0;
  let httpStatus = 0;
  let methodUsed = "GET";
  let headerBytes = 0;
  let bodyBytes = 0;
  let hasOutputSchema = false;
  let maxTimeoutSeconds = 0;
  const livePayTos: string[] = [];
  let badUsdtDomain = false;
  let parseError: string | null = null;
  let outcome = "unreachable";

  for (const method of ["GET", "POST"] as const) {
    methodUsed = method;
    try {
      let res: Response;
      if (check.url.origin === BASE_URL && check.url.pathname === "/api/v1/deep-audit") {
        // Avoid Cloudflare Worker same-zone subrequest loop when self-auditing
        if (method === "GET") continue;
        const payload = buildX402PaymentRequiredPayload();
        const encoded = safeBase64Encode(JSON.stringify(payload));
        res = jsonResp(payload, 402, { "PAYMENT-REQUIRED": encoded });
      } else {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), 7500);
        res = await fetch(check.url.toString(), {
          method,
          headers:
            method === "POST"
              ? { "User-Agent": "SidecooVerify402/1.0", "Content-Type": "application/json" }
              : { "User-Agent": "SidecooVerify402/1.0" },
          body: method === "POST" ? "{}" : undefined,
          signal: ac.signal,
        });
        clearTimeout(timer);
      }
      httpStatus = res.status;
      if (httpStatus === 405 && method === "GET") continue;

      const bodyText = (await res.text()).slice(0, 16384);
      bodyBytes = new TextEncoder().encode(bodyText).length;

      if (httpStatus === 402) {
        outcome = "valid_402";
        const pr = res.headers.get("payment-required") || res.headers.get("x-payment-required") || "";
        headerBytes = new TextEncoder().encode(pr).length;
        if (headerBytes > 8192) flags |= FLAGS.HEADER_OVERFLOW_8KB;

        let parsed: any = null;
        try {
          if (pr) parsed = JSON.parse(safeBase64Decode(pr));
          else if (bodyText.trim()) parsed = JSON.parse(bodyText);
        } catch (e: any) {
          parseError = String(e?.message || e).slice(0, 120);
        }

        if (parsed && typeof parsed === "object" && Array.isArray(parsed.accepts)) {
          for (const a of parsed.accepts) {
            if (typeof a.payTo === "string") livePayTos.push(a.payTo.toLowerCase());
            if (typeof a.maxTimeoutSeconds === "number" && a.maxTimeoutSeconds > maxTimeoutSeconds) {
              maxTimeoutSeconds = a.maxTimeoutSeconds;
            }
            const os = a.outputSchema || a.extra?.outputSchema;
            if (os && typeof os === "object" && Object.keys(os).length > 0) hasOutputSchema = true;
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
        if (!hasOutputSchema) flags |= FLAGS.MISSING_OUTPUT_SCHEMA;
        if (maxTimeoutSeconds > 3600) flags |= FLAGS.LONG_REPLAY_TIMEOUT;
        break;
      } else if (httpStatus >= 200 && httpStatus < 300) {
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
        break;
      } else {
        outcome = `http_${httpStatus}`;
        if (httpStatus >= 500 || httpStatus === 404) flags |= FLAGS.UNREACHABLE_ENDPOINT;
        break;
      }
    } catch (e: any) {
      outcome = "unreachable";
      flags |= FLAGS.UNREACHABLE_ENDPOINT;
      parseError = String(e?.message || e).slice(0, 120);
      break;
    }
  }

  // Also check on-chain attestations for this URL hash
  const urlHash = keccak256(stringToBytes(check.url.toString()));
  let onchainStats: any = null;
  try {
    const res = await withCeloClient((c) =>
      c.readContract({
        address: VERIFY402_REGISTRY,
        abi: REGISTRY_ABI,
        functionName: "getTargetTrustSummary",
        args: [0n, urlHash, "0x0000000000000000000000000000000000000000"],
      })
    );
    onchainStats = res[4];
  } catch {}

  const verdict =
    flags & (FLAGS.HEADER_OVERFLOW_8KB | FLAGS.EMPTY_OR_NON_JSON_200 | FLAGS.PAYTO_MISMATCH | FLAGS.UNREACHABLE_ENDPOINT)
      ? "BLOCK"
      : flags !== 0
      ? "WARN"
      : "ALLOW";

  return {
    chainId: CELO_CHAIN_ID,
    registry: VERIFY402_REGISTRY,
    url: check.url.toString(),
    urlHash,
    method: methodUsed,
    httpStatus,
    latencyMs: Date.now() - t0,
    outcome,
    headerBytes,
    nodeJs8KBOverflowRisk: headerBytes > 8192,
    bodyBytes,
    hasOutputSchema,
    maxTimeoutSeconds,
    badUsdtDomain,
    livePayTos: Array.from(new Set(livePayTos)),
    parseError,
    riskFlags: flags,
    flags: decodeFlagNames(flags),
    verdict,
    onchainStats,
  };
}

async function auditErc8004Agent(agentIdNum: number) {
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
    } else if (safe.url && safe.url.origin === BASE_URL && (safe.url.pathname === "/.well-known/agent.json" || safe.url.pathname === "/agent.json")) {
      // Avoid Cloudflare Worker same-zone subrequest loop when self-auditing
      doc = buildAgentRegistrationJson({ ERC8004_AGENT_ID: String(DEFAULT_ERC8004_AGENT_ID) });
      uriStatus = "ok_http";
    } else {
      try {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), 7500);
        const r = await fetch(trimmed, { headers: { "User-Agent": "SidecooVerify402/1.0" }, signal: ac.signal });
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
    serviceTypes = svcs.map((s: any) => String(s?.name || s?.type || "").toLowerCase()).filter(Boolean).slice(0, 8);
    const regs = Array.isArray(doc.registrations) ? doc.registrations : [];
    hasRegBackref = regs.some((r: any) => String(r?.agentId) === String(agentIdNum));
    if (!hasRegBackref) flags |= FLAGS.MISSING_REG_BACKREF;
    if (serviceCount === 0) flags |= FLAGS.ZERO_SERVICES;
  } else if (uriStatus === "ok_http" || uriStatus === "ok_inline") {
    uriStatus = "json_not_object";
    flags |= FLAGS.EMPTY_OR_NON_JSON_200;
  }

  // Check Verify402Registry + Self verification for agentWallet / owner
  const zeroBytes32: Hex = "0x0000000000000000000000000000000000000000000000000000000000000000";
  const candidateSelf = agentWallet && agentWallet !== "0x0000000000000000000000000000000000000000" ? agentWallet : owner;
  let selfHumanBacked = false;
  let selfAgentId = 0n;
  let onchainStats: any = null;
  try {
    const s = await withCeloClient((c) =>
      c.readContract({
        address: VERIFY402_REGISTRY,
        abi: REGISTRY_ABI,
        functionName: "getTargetTrustSummary",
        args: [aid, zeroBytes32, candidateSelf],
      })
    );
    selfHumanBacked = s[2];
    selfAgentId = s[3];
    onchainStats = s[4];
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
    verify402Registry: VERIFY402_REGISTRY,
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

async function checkSelfAgent(rawAddr: string) {
  if (!isAddress(rawAddr)) {
    return { error: "Invalid EVM address" };
  }
  const addr = getAddress(rawAddr);
  const [verified, selfAgentId, humanNullifier] = await withCeloClient((c) =>
    c.readContract({
      address: VERIFY402_REGISTRY,
      abi: REGISTRY_ABI,
      functionName: "checkSelfVerification",
      args: [addr],
    })
  );
  return {
    chainId: CELO_CHAIN_ID,
    selfAgentRegistry: SELF_AGENT_REGISTRY,
    verify402Registry: VERIFY402_REGISTRY,
    agentAddress: addr,
    verified,
    selfAgentId: Number(selfAgentId),
    hasHumanNullifier: humanNullifier !== 0n,
    humanNullifierHash: humanNullifier !== 0n ? keccak256(toHex(humanNullifier, { size: 32 })) : null,
  };
}

async function verifyMerkleProofOnchain(epochId: number, leafDigest: string, proof: string[]) {
  if (!Number.isInteger(epochId) || epochId <= 0) return { error: "epochId must be a positive integer" };
  if (!/^0x[0-9a-fA-F]{64}$/.test(leafDigest)) return { error: "leafDigest must be bytes32 hex" };
  if (!Array.isArray(proof) || !proof.every((p) => /^0x[0-9a-fA-F]{64}$/.test(p))) {
    return { error: "proof must be an array of bytes32 hex strings" };
  }
  const valid = await withCeloClient((c) =>
    c.readContract({
      address: VERIFY402_REGISTRY,
      abi: REGISTRY_ABI,
      functionName: "verifyFinding",
      args: [epochId, leafDigest as Hex, proof as Hex[]],
    })
  );
  const epoch = await withCeloClient((c) =>
    c.readContract({
      address: VERIFY402_REGISTRY,
      abi: REGISTRY_ABI,
      functionName: "auditEpochs",
      args: [epochId],
    })
  );
  return {
    chainId: CELO_CHAIN_ID,
    verify402Registry: VERIFY402_REGISTRY,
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

function buildX402PaymentRequiredPayload() {
  return {
    x402Version: 2,
    error: "Self Agent ID verification or x402 USDC payment required for batch deep-audit",
    resource: {
      url: `${BASE_URL}/api/v1/deep-audit`,
      description: "Batch preflight audit (up to 5 x402 URLs / ERC-8004 agents). Free for Self Agent ID verified agents.",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:42220",
        amount: "1000", // $0.001 USDC
        asset: CELO_USDC,
        payTo: OWNER_PAYOUT,
        maxTimeoutSeconds: 300,
        extra: {
          name: "USDC",
          version: "2",
          outputSchema: {
            type: "object",
            required: ["authTier", "results", "auditedAtUtc"],
            properties: {
              authTier: { type: "string", enum: ["self-human-verified", "x402-paid"] },
              selfAgentId: { type: ["integer", "null"] },
              results: { type: "array" },
              auditedAtUtc: { type: "string" },
            },
          },
        },
      },
    ],
  };
}

async function handleDeepAudit(req: Request): Promise<Response> {
  const rawBody = await req.text();
  let body: any = {};
  try {
    body = rawBody ? JSON.parse(rawBody) : {};
  } catch {
    return jsonResp({ error: "Invalid JSON body" }, 400);
  }

  const urls: string[] = Array.isArray(body.urls) ? body.urls.slice(0, 5).map(String) : [];
  const agentIds: number[] = Array.isArray(body.agentIds) ? body.agentIds.slice(0, 5).map(Number) : [];
  if (urls.length === 0 && agentIds.length === 0) {
    return jsonResp({ error: "Provide non-empty urls[] and/or agentIds[] (max 5 each)" }, 400);
  }

  // Path A: Self Agent ID free sybil-resistant tier
  const selfAddrHdr = req.headers.get("x-self-agent-address") || "";
  const selfSigHdr = req.headers.get("x-self-agent-signature") || "";
  const selfTsHdr = req.headers.get("x-self-agent-timestamp") || "";

  let authTier: "self-human-verified" | "x402-paid" | null = null;
  let verifiedSelfAgentId: number | null = null;

  if (selfAddrHdr && selfSigHdr && selfTsHdr && isAddress(selfAddrHdr)) {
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
        const selfRes = await checkSelfAgent(expected);
        if (!("error" in selfRes) && selfRes.verified && selfRes.selfAgentId > 0) {
          authTier = "self-human-verified";
          verifiedSelfAgentId = selfRes.selfAgentId;
        }
      }
    }
  }

  // Path B: x402 payment header verified via official Celo x402 facilitator
  if (!authTier) {
    const paySig = req.headers.get("payment-signature") || req.headers.get("x-payment");
    if (paySig) {
      try {
        const payReq = buildX402PaymentRequiredPayload();
        const paymentPayload = JSON.parse(safeBase64Decode(paySig));
        const verifyRes = await fetch("https://api.x402.celo.org/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ paymentPayload, paymentRequirements: payReq.accepts[0] }),
        });
        if (verifyRes.ok) {
          const vr: any = await verifyRes.json();
          if (vr?.isValid === true) {
            authTier = "x402-paid";
          }
        }
      } catch {}
    }
  }

  if (!authTier) {
    const payload = buildX402PaymentRequiredPayload();
    const encoded = safeBase64Encode(JSON.stringify(payload));
    return jsonResp(payload, 402, {
      "PAYMENT-REQUIRED": encoded,
      "X-Verify402-Auth-Tier": "unverified-402",
    });
  }

  const [x402Results, ercResults] = await Promise.all([
    Promise.all(urls.map((u) => preflightX402(u))),
    Promise.all(agentIds.map((id) => auditErc8004Agent(id))),
  ]);

  return jsonResp(
    {
      authTier,
      selfAgentId: verifiedSelfAgentId,
      auditedAtUtc: new Date().toISOString(),
      results: [...x402Results, ...ercResults],
    },
    200,
    { "X-Verify402-Auth-Tier": authTier }
  );
}

const MCP_TOOLS = [
  {
    name: "verify402_preflight_x402",
    description:
      "Live preflight audit for any Celo x402 seller URL before an agent pays. Checks HTTP 402 validity, PAYMENT-REQUIRED header size (flags >8192B Node.js overflow crashes), outputSchema presence, USDT EIP-712 domain, replay timeout window, silent empty_200 failures, and on-chain Verify402Registry stats.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: {
        url: { type: "string", description: "Public HTTPS x402 endpoint URL to preflight" },
      },
    },
  },
  {
    name: "verify402_audit_erc8004",
    description:
      "Audit a Celo Mainnet ERC-8004 Identity agentId on-chain and off-chain. Checks ownerOf, tokenURI reachability, silent non_json_200/empty_200 failures, cross-domain registrations back-reference, declared MCP/x402 services, Self Agent ID human backing, and Verify402Registry attestation counts.",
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
      "Verify whether an EVM address holds an active, fresh, official-Hub Self Protocol Agent ID on Celo Mainnet via Verify402Registry.checkSelfVerification().",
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
      "Cryptographically verify an audit finding leaf digest and Merkle proof against the immutable Merkle root stored in Verify402Registry on Celo Mainnet.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["epochId", "leafDigest", "proof"],
      properties: {
        epochId: { type: "integer", minimum: 1 },
        leafDigest: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" },
        proof: { type: "array", items: { type: "string", pattern: "^0x[0-9a-fA-F]{64}$" } },
      },
    },
  },
  {
    name: "verify402_ecosystem_report",
    description:
      "Return the latest Celo Mainnet Epoch 1 ecosystem health audit summary (32 live x402 facilitator endpoints + 108 ERC-8004 agents), Merkle root, and top BLOCK findings.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

async function handleMcp(req: Request): Promise<Response> {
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
        serverInfo: { name: "sidecoo-celo-verify402", version: "1.0.0" },
        instructions:
          "Sidecoo Verify402 is a read-only, non-custodial Celo Mainnet verification MCP server. It never asks for private keys or seed phrases. Use it to preflight x402 endpoints, audit ERC-8004 agents, verify Self Agent IDs, and check on-chain Merkle audit proofs on Verify402Registry (0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44).",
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
            name: "Celo Mainnet Epoch 1 Audit Report (140 entries + Merkle proofs)",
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
        out = await preflightX402(String(args.url || ""));
      } else if (name === "verify402_audit_erc8004") {
        out = await auditErc8004Agent(Number(args.agentId));
      } else if (name === "verify402_check_self_agent") {
        out = await checkSelfAgent(String(args.address || ""));
      } else if (name === "verify402_verify_proof") {
        out = await verifyMerkleProofOnchain(Number(args.epochId), String(args.leafDigest), args.proof);
      } else if (name === "verify402_ecosystem_report") {
        const blocks = (epoch1Data.entries as any[]).filter((e) => e.record.verdict === "BLOCK").slice(0, 15);
        out = {
          epochId: epoch1Data.epochId,
          chainId: epoch1Data.chainId,
          registryContract: VERIFY402_REGISTRY,
          merkleRoot: epoch1Data.merkleRoot,
          generatedAtUtc: epoch1Data.generatedAtUtc,
          summary: epoch1Data.summary,
          sampleBlockFindings: blocks.map((b) => ({
            kind: b.record.kind,
            target: b.record.target || `ERC-8004 #${b.record.agentId}`,
            flags: decodeFlagNames(b.record.riskFlags),
            headerBytes: b.record.headerBytes,
            uriStatus: b.record.uriStatus,
            digest: b.digest,
          })),
          fullReportUrl: `${BASE_URL}/api/v1/epochs/1`,
          dashboardUrl: DASHBOARD_URL,
        };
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
      "Celo Mainnet silent-failure guard & cryptographic verification infrastructure for ERC-8004 agents and x402 sellers. Audits PAYMENT-REQUIRED >8KB overflows, missing outputSchema, non_json_200/empty_200 responses, and anchors Merkle proofs on Verify402Registry.",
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
      verify402Registry: VERIFY402_REGISTRY,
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

const LLMS_TXT = `# Sidecoo Verify402 — Celo Mainnet ERC-8004 & x402 Verification Layer

> Non-custodial preflight verification, silent-failure detection (empty_200, non_json_200, Node.js >8KB 402 header overflow), and Sybil-resistant on-chain Merkle attestations for the Celo Agent Economy.

## Contracts (Celo Mainnet 42220)
- Verify402Registry (MIT, Sourcify exact_match & Blockscout verified): ${VERIFY402_REGISTRY}
- ERC-8004 Identity Registry: ${ERC8004_IDENTITY}
- SelfAgentRegistry: ${SELF_AGENT_REGISTRY}
- Sidecoo Self Agent ID: #${SELF_AGENT_ID} (${SELF_AGENT_ADDR})

## Public Endpoints
- MCP (Streamable HTTP, JSON-RPC 2.0, read-only): POST ${BASE_URL}/mcp
- Single x402 Preflight (free): GET ${BASE_URL}/api/v1/preflight?url=<https_url>
- Single ERC-8004 Audit (free): GET ${BASE_URL}/api/v1/agent/<agentId>
- Self Agent Verification Check (free): GET ${BASE_URL}/api/v1/self/<address>
- Batch Deep Audit (free for Self Agent ID holders; $0.001 USDC x402 otherwise): POST ${BASE_URL}/api/v1/deep-audit
- Epoch 1 Merkle Audit Report (140 targets + proofs): GET ${BASE_URL}/api/v1/epochs/1
- ERC-8004 Registration JSON: GET ${BASE_URL}/.well-known/agent.json
- Interactive Dashboard: ${DASHBOARD_URL}
- Open-Source Repo (MIT): ${REPO_URL}

## Quick MCP Call
curl -s -X POST ${BASE_URL}/mcp \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify402_ecosystem_report","arguments":{}}}'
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
      let blockNumber: string | null = null;
      let latestEpoch = 0;
      let totalAttestations = "0";
      try {
        const blk = await withCeloClient((c) => c.getBlockNumber());
        blockNumber = blk.toString();
        const ep = await withCeloClient((c) =>
          c.readContract({ address: VERIFY402_REGISTRY, abi: REGISTRY_ABI, functionName: "latestEpochId" })
        );
        latestEpoch = Number(ep);
        const ta = await withCeloClient((c) =>
          c.readContract({ address: VERIFY402_REGISTRY, abi: REGISTRY_ABI, functionName: "totalAttestations" })
        );
        totalAttestations = ta.toString();
      } catch {}
      return jsonResp({
        service: "sidecoo-celo-verify402",
        status: "ok",
        chainId: CELO_CHAIN_ID,
        blockNumber,
        verify402Registry: VERIFY402_REGISTRY,
        selfAgentId: SELF_AGENT_ID,
        erc8004AgentId: Number(env.ERC8004_AGENT_ID || DEFAULT_ERC8004_AGENT_ID),
        onchainLatestEpoch: latestEpoch,
        onchainTotalAttestations: totalAttestations,
        epoch1MerkleRoot: epoch1Data.merkleRoot,
        endpoints: {
          mcp: `${BASE_URL}/mcp`,
          preflight: `${BASE_URL}/api/v1/preflight?url=...`,
          agentAudit: `${BASE_URL}/api/v1/agent/10072`,
          selfCheck: `${BASE_URL}/api/v1/self/${SELF_AGENT_ADDR}`,
          deepAudit: `${BASE_URL}/api/v1/deep-audit`,
          epoch1: `${BASE_URL}/api/v1/epochs/1`,
          agentJson: `${BASE_URL}/.well-known/agent.json`,
          llmsTxt: `${BASE_URL}/llms.txt`,
          dashboard: DASHBOARD_URL,
        },
      });
    }

    if (path === "/mcp" && req.method === "POST") {
      return handleMcp(req);
    }
    if (path === "/api/v1/preflight" && req.method === "GET") {
      const target = url.searchParams.get("url") || "";
      if (!target) return jsonResp({ error: "Missing ?url= parameter" }, 400);
      return jsonResp(await preflightX402(target));
    }
    if (path.startsWith("/api/v1/agent/") && req.method === "GET") {
      const idNum = Number(path.split("/").pop());
      return jsonResp(await auditErc8004Agent(idNum));
    }
    if (path.startsWith("/api/v1/self/") && req.method === "GET") {
      const addr = path.split("/").pop() || "";
      return jsonResp(await checkSelfAgent(addr));
    }
    if (path === "/api/v1/deep-audit" && req.method === "POST") {
      return handleDeepAudit(req);
    }
    if ((path === "/api/v1/epochs/1" || path === "/api/v1/epochs/latest") && req.method === "GET") {
      return jsonResp(epoch1Data);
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
    if (path === "/logo.svg") {
      return new Response(LOGO_SVG, {
        status: 200,
        headers: corsHeaders({ "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=86400" }),
      });
    }

    return jsonResp({ error: "Not found", docs: `${BASE_URL}/llms.txt` }, 404);
  },
};
