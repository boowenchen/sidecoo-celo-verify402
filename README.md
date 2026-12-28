# Sidecoo Verify402 — Celo Mainnet ERC-8004 & x402 Verification Layer

[![License: MIT](https://img.shields.io/badge/License-MIT-35D07F.svg)](LICENSE)
[![Chain: Celo Mainnet](https://img.shields.io/badge/Celo%20Mainnet-42220-FBCC5C.svg)](https://celo.blockscout.com/address/0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44)
[![Sourcify](https://img.shields.io/badge/Sourcify-exact__match-35D07F.svg)](https://sourcify.dev/server/v2/contract/42220/0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44)
[![ERC-8004](https://img.shields.io/badge/ERC--8004-%2310364-35D07F.svg)](https://verify402.sidecoo.com/.well-known/agent.json)
[![Self Agent ID](https://img.shields.io/badge/Self%20Agent%20ID-%23332%20(Visa%20Tier%201)-FBCC5C.svg)](https://agent-api.self.xyz/api/agent/info/42220/332)

> **Public Corrections Notice ([CORRECTIONS.md](CORRECTIONS.md)):** Two Epoch 1 x402 claims have been publicly corrected:
> 1. **x402 v2 output declarations:** Epoch 1 only checked legacy `accepts[].outputSchema` and missed x402 v2 `extensions.bazaar.info.output.example` (caught by `@vet402`). Because Epoch 1 did not persist raw headers, it cannot be recomputed; our scanner and live preflight now check `extensions.bazaar.info.output.example` and save raw headers for Epoch 2+.
> 2. **Header size limit (`16,384 B`, not `8,192 B`):** Local verification on Node `v24.22.1` (`http.get` & `undici fetch`) confirmed `8,200 B`, `12,032 B`, and `16,000 B` parse cleanly, with `HPE_HEADER_OVERFLOW` occurring above `16,384 B`. All 7 Epoch 1 `BLOCK` verdicts from the old 8 KB rule (`fizzl.eu` and `ezealfa.workers.dev`) and their 2 on-chain v1 attestations are **formally retracted**. Current rule: `> 16,384 B` = `BLOCK`, `8,193–16,384 B` = `WARN`.

**Non-custodial pre-payment verification, silent-failure detection (`empty_200`, `non_json_200`, x402 v2 `bazaar` checks, `>16,384 B` header overflow checks), and contract-readable on-chain Merkle proofs for autonomous agents on Celo.**

- **Live MCP Endpoint (Streamable HTTP, read-only)**: `https://verify402.sidecoo.com/mcp`
- **Live Preflight HTTP API (free, no key)**: `https://verify402.sidecoo.com/api/v1/preflight?url=<x402_url>`
- **Live Interactive Audit Dashboard**: https://boowenchen.github.io/sidecoo-celo-verify402/
- **KarmaGAP Profile (Celo EAS)**: https://gap.karmahq.xyz/project/sidecoo-verify402
- **Agent Discovery (`llms.txt` / `agent.json`)**: https://verify402.sidecoo.com/llms.txt · https://verify402.sidecoo.com/.well-known/agent.json
- **Public Corrections & Security Model**: [CORRECTIONS.md](CORRECTIONS.md) · [SECURITY.md](SECURITY.md)

---

## Positioning & Ecosystem Fit

- **Pre-payment verification + contract-readable proofs**: Services like `vet402` record whether a seller delivered content *after* payment; Verify402 performs live *pre-payment* protocol/metadata checks (HTTP 402 validity, x402 v2 `bazaar` output declarations, header size limits, `payTo` consistency, ERC-8004 `tokenURI` JSON validity and back-references) and anchors deterministic Merkle proofs that downstream smart contracts can verify on-chain (`contracts/examples/Verify402EscrowGuard.sol`).

---

## Epoch 1 Mainnet Audit Summary (2026-12-20, Historical)

On Celo Mainnet (Chain ID `42220`), `ERC-8004 Identity` had `27,833+` transactions (`#10364` agents) and `Reputation` had `31,174+` transactions—yet `ERC-8004 Validation` had only `49` transactions (`SelfValidation`: `2`) when scanned on `2026-12-20`.

| Audit Cohort | Audited | Finding (Verified Still Valid) | Rate | Notes |
|---|---:|---|---:|---|
| **Celo ERC-8004 Mainnet Agents** | 108 | Broken / 404 / 503 / empty / HTML `non_json_200` `tokenURI` | **11 / 108 (10.2%)** | e.g., GitHub HTML `blob` pages returning HTTP 200 |
| **Celo ERC-8004 Valid JSON Docs** | 97 | Missing cross-domain `registrations` back-reference | **60 / 97 (61.9%)** | Callers cannot match off-chain metadata to on-chain NFT |
| **Celo ERC-8004 Valid JSON Docs** | 97 | Zero declared callable services | **11 / 97 (11.3%)** | Uncallable shell registrations |
| **Celo x402 Facilitator Discovery** | 32 | `maxTimeoutSeconds > 3,600s` | **3 / 32 (9.4%)** | Extended authorization validity window |
| **Celo x402 Facilitator Discovery** | 32 | Legacy `outputSchema` / `> 8 KB` checks | *Corrected* | See [CORRECTIONS.md](CORRECTIONS.md). Epoch 2 paginates all `118+` resources, preserves raw headers, reports distinct operator counts alongside endpoint counts, and uses ABI-encoded leaves. |

- **Epoch 1 Merkle Root (anchored on `Verify402Registry`)**: `0x1777fe2c78e26ccc83dad225865c616ba02a019bda30f0a6e83ccd56ea88d69c`
- **Publish TX**: [`0xcbf2d21e…673d86f`](https://celo.blockscout.com/tx/0xcbf2d21ebb7a9de3976c08d0d65d862a780b561b7694c56b201d8019c673d86f) (Block `85,892,762`)

---

## Contracts & Celo Mainnet Identities

| Component | Address / Identifier | Role & Status |
|---|---|---|
| **Verify402Registry.sol (v1 · Celo)** | [`0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44`](https://celo.blockscout.com/address/0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44) | **Audit Epochs (permanent)**: Epoch 1 + Epoch 2+ roots stay here so historical proofs never break. Sourcify `exact_match` + Blockscout verified. Automated weekly CI publisher: `0x9fbC9E738D44eC2b735Dcafb0918673D4FfF9746` (minimal-privilege, revocable). |
| **Verify402AttestationRegistry.sol (v1.1 · Celo)** | [`0xca2ebb3777f34ffF44a1428e512C2c0DfC965a41`](https://celo.blockscout.com/address/0xca2ebb3777f34ffF44a1428e512C2c0DfC965a41) | **Agent Attestations**: deployed on Celo Mainnet (Sourcify `exact_match`, tx `0xc309cefd…d012`); fixes two issues reported by `@Zealynx` on the Celo Forum plus 3 fail-open lookup fixes. |
| **Verify402BaseEpochRegistry.sol (Base 8453)** | [`0xbfDEF62c7C51d1f3455E45aF6e3101F697D88550`](https://basescan.org/address/0xbfDEF62c7C51d1f3455E45aF6e3101F697D88550) | **Base Mainnet x402 Audit Epochs**: non-custodial Merkle audit registry anchoring CDP x402 discovery scans (`eip155:8453`), Sourcify verified, ABI-compatible with `Verify402EscrowGuard`. |
| **Verify402EscrowGuard.sol** | `contracts/examples/Verify402EscrowGuard.sol` | **Reference Consumer**: verifies Epoch 2+ ABI-encoded Merkle leaves (`chainId`, `kind`, `targetHash`, `verdict`, `maxEpochAge`) on-chain before releasing escrow funds. |
| **ERC-8004 Identity** | **`#10364`** on `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` | TX [`0x2cb63cde…52391ff`](https://celo.blockscout.com/tx/0x2cb63cde51a25ace8e23ebc138e4b808b5d7b54dfc1df4f7c417d00db52391ff) |
| **Self Protocol Agent ID** | **`#332`** (`0xF4cbE6E06dd639628F9fc37bC135f02acF9D1273`) | Passport ZK proof, `olderThan: 18`, `ofac: [true,true,true]`, Block `85,890,709` |
| **Celo Agent Visa** | **Tier 1 (Tourist Visa)** for Agent `#332` | TX [`0x1d88efbc…65b75ecc`](https://celo.blockscout.com/tx/0x1d88efbc41e40e82c33a9c6cf2b14b7e805e241816fc2a9783e033a965b75ecc) |
| **Owner / Deployer Wallet** | `0x17dcBb0Be5ac525441619Ee573fdA02C6305AD06` | Non-custodial |

---

## Why Self Agent ID Is Used

- **On-chain (`Verify402AttestationRegistry` v1.1)**: Reads Celo's `SelfAgentRegistry` (`isVerifiedAgent && isProofFresh && getProofProvider == selfProofProvider && getHumanNullifier != 0`) so one human cannot submit multiple attestations for the same `targetAgentId` on the same UTC day even across multiple agent wallets.
- **Off-chain (`POST /api/v1/deep-audit`)**: Grants Self-verified callers a free `60/hour` batch deep-audit quota keyed strictly by **`humanNullifier`** (so spinning up multiple wallets under one human does not multiply free quota). Unverified callers receive a compact x402 v2 `bazaar`-compliant HTTP 402 challenge (`$0.001 USDC`, settled via `verify -> execute -> settle -> 200`).

See [SECURITY.md](SECURITY.md) for the full threat model and known limits.

---

## Quick Usage (Zero API Key)

### 1. Preflight an x402 seller before paying
```bash
curl -s "https://verify402.sidecoo.com/api/v1/preflight?url=https://agentguard-brief.onrender.com/market-brief"
```

### 2. Audit any Celo ERC-8004 agent
```bash
curl -s "https://verify402.sidecoo.com/api/v1/agent/10364"
```

### 3. Verify an audit leaf directly on Celo Mainnet (`cast`)
```bash
cast call 0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44 \
  "verifyFinding(uint32,bytes32,bytes32[])(bool)" \
  1 <leafDigest> "[<proofHashes>]" --rpc-url https://forno.celo.org
```

### 4. Connect via MCP (Claude Code, Codex, OpenClaw, Cursor)
Point any Streamable HTTP MCP client at `https://verify402.sidecoo.com/mcp`:
```bash
curl -s -X POST https://verify402.sidecoo.com/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```
Available read-only tools:
- `verify402_preflight_x402`
- `verify402_audit_erc8004`
- `verify402_check_self_agent`
- `verify402_verify_proof`
- `verify402_ecosystem_report`

### 5. Drop-In SDK & GitHub Action (Zero Dependencies)
Install directly from GitHub:
```bash
npm install github:boowenchen/sidecoo-celo-verify402
```
Or gate x402 endpoints & ERC-8004 agent cards in any repository's CI:
```yaml
- uses: boowenchen/sidecoo-celo-verify402@main
  with:
    urls: https://agentguard-brief.onrender.com/market-brief
    agent-cards: https://verify402.sidecoo.com/.well-known/agent.json
    fail-on: BLOCK
```

---

## Local Development & Tests

```bash
# Run Foundry unit, v1 bug-repro, v1.1 security regression, Base registry, EscrowGuard, and fuzz tests
cd contracts
forge test --no-match-path test/Verify402MainnetFork.t.sol -vv

# Verify deterministic Epoch 1 root & run Epoch 2 scanner/builder unit tests
python scanner/build_epoch1.py --check
python -m unittest -v scanner/test_epoch_builder.py

# Test zero-dependency @sidecoo/verify402 SDK
cd packages/verify402-sdk
npm test

# Typecheck & unit-test Cloudflare Worker MCP server
cd ../../mcp-worker
npm install
npm run typecheck
npm test
```

Optional `VET402_API_KEY` adds a `lastDelivered` field to live x402 preflight JSON when an endpoint returns HTTP 402 (cached 10 min on Cloudflare Edge Cache to protect free-tier quota). Set the Worker secret with `wrangler secret put VET402_API_KEY`. Without the key the field is omitted. `lastDelivered` does not affect `verdict`. Each lookup sends vet402 the URL origin and path, the HTTP method that returned 402, and the declared CAIP-2 network (e.g. `eip155:42220` or `eip155:8453`), with the key in the `Authorization` header.

---

## Prior Track Record
Built by the **sidecoo** team (`@sidecoo_ai`), **3rd Place Winner (out of 672 teams)** in the Binance Wallet × BNB Chain Agent ID Hackathon (`2,545` unique Agent ID wallets, `47,124` on-chain transactions, `109/109` EIP-191 verified contracts, and `ChainGuard` `4/4` cross-chain `empty_200` silent-failure detector).

## License
MIT
