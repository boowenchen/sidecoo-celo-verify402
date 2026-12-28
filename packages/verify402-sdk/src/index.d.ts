export declare const HEADER_WARN_BYTES: number;
export declare const HEADER_BLOCK_BYTES: number;
export declare const DEFAULT_HOSTED_API: string;

export declare const FLAGS: {
  readonly MISSING_OUTPUT_SCHEMA: number;
  readonly HEADER_OVERFLOW_16KB: number;
  readonly EMPTY_OR_NON_JSON_200: number;
  readonly MISSING_REG_BACKREF: number;
  readonly PAYTO_MISMATCH: number;
  readonly LONG_REPLAY_TIMEOUT: number;
  readonly UNREACHABLE_ENDPOINT: number;
  readonly ZERO_SERVICES: number;
  readonly LARGE_HEADER_8KB: number;
  readonly NOT_PAYABLE: number;
  readonly NETWORK_MISMATCH: number;
  readonly BAD_USDT_DOMAIN: number;
};

export type Verdict = "ALLOW" | "WARN" | "BLOCK";

export interface PreflightOptions {
  hosted?: boolean;
  hostedApiUrl?: string;
  network?: string;
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  expectedPayTo?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export interface PreflightReport {
  url: string;
  method?: string;
  httpStatus?: number;
  latencyMs?: number;
  outcome: string;
  headerBytes?: number;
  bodyBytes?: number;
  hasBazaarOutputExample?: boolean;
  hasLegacyOutputSchema?: boolean;
  hasOutputSchema?: boolean;
  maxTimeoutSeconds?: number;
  badUsdtDomain?: boolean;
  declaredNetworks?: string[];
  livePayTos?: string[];
  parseError?: string | null;
  riskFlags: number;
  flags: string[];
  verdict: Verdict;
  lastDelivered?: {
    source: "vet402";
    status: "delivered" | "none_on_record" | "unavailable";
    at: string | null;
    recordUrl: string | null;
  };
}

export interface AgentCardReport {
  url: string;
  httpStatus: number;
  status: string;
  name?: string | null;
  registrationCount?: number;
  serviceCount?: number;
  error?: string;
  riskFlags: number;
  flags: string[];
  verdict: Verdict;
}

export interface GuardedFetchOptions extends PreflightOptions {
  blockOnWarn?: boolean;
  skipWhenPaymentHeaderPresent?: boolean;
  preflightFetchFn?: typeof fetch;
}

export declare class Verify402BlockedError extends Error {
  report: PreflightReport;
  constructor(report: PreflightReport);
}

export declare function decodeFlagNames(mask: number): string[];
export declare function normalizeNetworkId(raw: string): string;
export declare function networkMatches(declaredNetworks: string[], requestedNetwork: string): boolean;
export declare function classifyHeaderBytes(headerBytes: number): {
  overflow16KB: boolean;
  largeWarn8KB: boolean;
  flag: number;
};
export declare function extractOutputDeclaration(parsed: unknown): {
  hasBazaarOutputExample: boolean;
  hasLegacyOutputSchema: boolean;
  hasOutputSchema: boolean;
};
export declare function computeVerdict(flags: number): Verdict;
export declare function preflightX402(rawUrl: string, opts?: PreflightOptions): Promise<PreflightReport>;
export declare function verifyAgentCard(rawUrl: string, opts?: Pick<PreflightOptions, "timeoutMs" | "fetchFn">): Promise<AgentCardReport>;
export declare function createGuardedFetch(opts?: GuardedFetchOptions): typeof fetch;
