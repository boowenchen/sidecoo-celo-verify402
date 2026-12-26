# Security Architecture & Known Limits — Sidecoo Verify402

## 1. Contract Separation & Immutability

Verify402 uses non-custodial, zero-proxy contracts on Celo Mainnet (Chain ID `42220`):

| Contract | Role | Address / Status |
|---|---|---|
| `Verify402Registry.sol` (v1) | **Audit Epochs & Merkle Root Registry** (`publishAuditEpoch`, `verifyFinding`, `auditEpochs`). Kept permanently so Epoch 1 proofs remain valid and all historical links continue working. | `0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44` (Sourcify `exact_match` + Blockscout verified) |
| `Verify402AttestationRegistry.sol` (v1.1) | **ERC-8004 Agent Attestations**. Contains fixes for two issues reported by `@Zealynx` on the Celo Forum plus three fail-open lookup fixes. | `0xca2ebb3777f34ffF44a1428e512C2c0DfC965a41` (Celo Mainnet, Sourcify `exact_match`; `39/39` Foundry tests passing) |
| `contracts/examples/Verify402EscrowGuard.sol` | **Reference Consumer**. Shows how a downstream escrow contract verifies Epoch 2+ ABI-encoded Merkle leaves on-chain before releasing funds. | Example contract with full Foundry test suite |

---

## 2. Threat Model & Implemented Defenses

### 2.1 Smart Contract Layer (`Verify402AttestationRegistry` v1.1)
- **Single Agent-Level Key (fixes `@Zealynx` issue #1)**: Daily per-address (`hasAddressRatedAgentInEpoch`) and per-human (`hasHumanRatedAgentInEpoch`) rate limits and `TargetStats` are keyed strictly by `targetAgentId`. `targetUrlHash` is stored only as an informational evidence field and cannot be varied to bypass limits or fragment stats.
- **Reject `targetAgentId == 0` (fixes `@Zealynx` issue #2)**: `submitAttestation()` reverts with `EmptyTarget()` if `targetAgentId == 0`. Endpoint-only findings live exclusively in Merkle audit epochs rather than unverified URL attestations.
- **Fail-Closed ERC-8004 & Self Lookups**:
  - Unknown `targetAgentId` (`ownerOf` reverts or returns zero) reverts with `UnknownAgent()`.
  - `getAgentWallet(targetAgentId)` reverts fail closed with `AgentWalletLookupFailed()` instead of skipping the `agentWallet` self-rating check.
  - `checkSelfVerification()` returns `(false, aid, 0)` whenever `getHumanNullifier(aid)` returns `0` or reverts, or when `getProofProvider(aid)` / `selfProofProvider()` reverts, returns `address(0)`, or mismatches.
- **Anti-Frontrun Attestation IDs**: `attestationId = keccak256(abi.encode(block.chainid, address(this), msg.sender, targetAgentId, targetUrlHash, nonce))`.

### 2.2 On-Chain Merkle Verification (`Verify402EscrowGuard.sol`)
- Epoch 2+ uses ABI-encoded leaf digests:
  ```solidity
  keccak256(abi.encode(
      keccak256("verify402.finding.v2"),
      kind, chainId, epochId, targetHash, verdict, riskFlags, evidenceHash
  ))
  ```
- `Verify402EscrowGuard.verifyTargetVerdict()` recomputes `leafDigest` on-chain from structured fields and enforces `chainId`, `kind`, `targetHash`, `verdict <= maxAllowedVerdict` (`BLOCK` is always forbidden), and epoch freshness (`block.timestamp <= publishedAt + maxEpochAge`) against `Verify402Registry`.
- `Verify402EscrowGuard` deliberately does **not** gate payments on community attestation counters (`selfBlockCount`), preventing any single Self-verified user from unilaterally freezing an arbitrary seller.

### 2.3 Edge Worker Payment & Quota Layer (`mcp-worker`)
- **Preventing Unpaid Execution (`verify -> execute -> settle -> 200`)**: `POST /api/v1/deep-audit` verifies the x402 authorization first, executes the audit before settling (so callers are never charged if auditing fails), and calls `/settle` checking `response.ok && body.success === true`. On `/settle` timeout or 5xx, the worker returns **HTTP `503`** (never `402`) so automated clients do not re-submit a duplicate payment while settlement status is unknown.
- **Sybil-Resistant Self Quota**: Free batch deep-audits are rate-limited to `60/hour` keyed by the caller's on-chain `humanNullifier` (not wallet address or `selfAgentId`). Multiple agents backed by the same human share one quota.

---

## 3. References

1. **arXiv:2607.19545** — *When HTTP 402 Meets the Blockchain: Risks on Emerging x402 Payments* (motivates verifying and settling x402 authorizations atomically around execution to prevent "free shopping" unpaid access).
2. **arXiv:2606.26028** — *Can Trustless Agents Be Trusted? An Empirical Study of the ERC-8004 Decentralized AI Agent Ecosystem* (empirical background on unreachable ERC-8004 endpoints and Sybil concentration in unthrottled reputation systems).

---

## 4. Known Limits

We document current architectural boundaries explicitly:

1. **Cross-Day Accumulation in Attestation Stats**: `Verify402AttestationRegistry` rate-limits each `humanNullifier` and wallet address to once per `targetAgentId` per UTC day, while `TargetStats` accumulates across days. Therefore `selfAllowCount` / `selfWarnCount` / `selfBlockCount` represent **daily-throttled attestation events**, not unique human counts.
2. **Second-Wallet Self-Attestation**: Anti-self-rating checks ERC-8004 `ownerOf(targetAgentId)` and `getAgentWallet(targetAgentId)`. An agent owner who submits an attestation from an unrelated second wallet (with a separate address and no shared on-chain link to the ERC-8004 token) is not blocked at the contract level.
3. **Endpoint-Only Targets Not Attested On-Chain**: Because `targetAgentId == 0` is rejected in v1.1, x402 URLs without an associated ERC-8004 token are covered only by reproducible Merkle audit epochs (`Verify402Registry`), not ad-hoc attestations.
4. **Worker Quota Persistence Without KV**: `mcp-worker` supports Cloudflare `KVNamespace` (`RATE_LIMIT_KV`) for globally shared `humanNullifier` hourly counters; when `RATE_LIMIT_KV` is not bound, it falls back to a per-isolate in-memory window.
5. **Facilitator Key Configuration**: `mcp-worker` supports optional `X402_FACILITATOR_API_KEY` (`Authorization: Bearer ...`) for `/verify` and `/settle`; production settlement requires confirming whether `api.x402.celo.org/settle` enforces bearer auth for the deployed worker.
