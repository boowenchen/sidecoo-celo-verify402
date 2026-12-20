# Sidecoo Verify402 — Celo Mainnet ERC-8004 & x402 Verification Layer

[![License: MIT](https://img.shields.io/badge/License-MIT-35D07F.svg)](LICENSE)
[![Chain: Celo Mainnet](https://img.shields.io/badge/Celo%20Mainnet-42220-FBCC5C.svg)](https://celo.blockscout.com/address/0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44)
[![Sourcify](https://img.shields.io/badge/Sourcify-exact__match-35D07F.svg)](https://sourcify.dev/server/v2/contract/42220/0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44)
[![ERC-8004](https://img.shields.io/badge/ERC--8004-%2310364-35D07F.svg)](https://verify402.sidecoo.com/.well-known/agent.json)
[![Self Agent ID](https://img.shields.io/badge/Self%20Agent%20ID-%23332%20(Visa%20Tier%201)-FBCC5C.svg)](https://agent-api.self.xyz/api/agent/info/42220/332)

**Non-custodial preflight verification, silent-failure detection (`empty_200`, `non_json_200`, Node.js `>8KB` 402 header overflow), and Sybil-resistant on-chain Merkle attestations for autonomous agents on Celo.**

- **Live MCP Endpoint (Streamable HTTP, read-only)**: `https://verify402.sidecoo.com/mcp`
- **Live Preflight HTTP API (free, no key)**: `https://verify402.sidecoo.com/api/v1/preflight?url=<x402_url>`
- **Live Interactive Audit Dashboard**: https://boowenchen.github.io/sidecoo-celo-verify402/
- **KarmaGAP Profile (Celo EAS)**: https://gap.karmahq.xyz/project/sidecoo-verify402
- **Agent Discovery (`llms.txt` / `agent.json`)**: https://verify402.sidecoo.com/llms.txt · https://verify402.sidecoo.com/.well-known/agent.json

---

## Why Celo Agents Need Verify402 (Epoch 1 Live Mainnet Audit)

On Celo Mainnet (Chain ID `42220`), `ERC-8004 Identity` already has `27,833+` transactions (`#10364` agents) and `Reputation` has `31,174+` transactions—yet `ERC-8004 Validation` had only **`49` transactions** (`SelfValidation`: `2`) when we scanned the live ecosystem on **2026-12-21**.

Our reproducible open-source scan of **all 32 live endpoints** on Celo's official x402 facilitator (`api.x402.celo.org/discovery/resources`) plus **108 Celo ERC-8004 agents** (flagship + latest 100: `#10264..#10363`) uncovered concrete failure modes blocking autonomous agent adoption today:

| Audit Cohort | Audited | Concrete Failure Mode Detected | Rate | Impact on Calling Agents |
|---|---:|---|---:|---|
| **Celo x402 Facilitator Discovery** | 32 | Missing `outputSchema` in live HTTP 402 | **32 / 32 (100.0%)** | Agents pay USDC with no machine-verifiable response schema |
| **Celo x402 Facilitator Discovery** | 32 | `PAYMENT-REQUIRED` header `> 8,192 B` (up to `12,032 B`) | **7 / 32 (21.9%)** | Crashes default Node.js / `undici` HTTP parsers (`HPE_HEADER_OVERFLOW`) |
| **Celo x402 Facilitator Discovery** | 32 | `maxTimeoutSeconds > 3,600s` | **3 / 32 (9.4%)** | Extended replay window if signed auth leaks in logs |
| **Celo ERC-8004 Mainnet Agents** | 108 | Broken / 404 / 503 / empty / HTML `non_json_200` `tokenURI` | **11 / 108 (10.2%)** | Silent parse failures (e.g., GitHub HTML `blob` pages returning HTTP 200) |
| **Celo ERC-8004 Valid JSON Docs** | 97 | Missing cross-domain `registrations` back-reference | **60 / 97 (61.9%)** | Callers cannot cryptographically match off-chain metadata to on-chain NFT |
| **Celo ERC-8004 Valid JSON Docs** | 97 | Zero declared callable services | **11 / 97 (11.3%)** | Uncallable shell registrations |

Every finding in Epoch 1 (`140` entries, `103` flagged, `18` `BLOCK`) is packed into a domain-separated sorted-pair Merkle tree and anchored immutably on Celo Mainnet:

- **Epoch 1 Merkle Root**: `0x1777fe2c78e26ccc83dad225865c616ba02a019bda30f0a6e83ccd56ea88d69c`
- **Publish TX**: [`0xcbf2d21e…673d86f`](https://celo.blockscout.com/tx/0xcbf2d21ebb7a9de3976c08d0d65d862a780b561b7694c56b201d8019c673d86f) (Block `85,892,762`)

---

## Live Celo Mainnet Deployments & Identities

| Component | Address / Identifier | Verification |
|---|---|---|
| **Verify402Registry.sol** | [`0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44`](https://celo.blockscout.com/address/0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44) | Sourcify `exact_match` + Blockscout `is_fully_verified` |
| **ERC-8004 Identity** | **`#10364`** on `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` | TX [`0x2cb63cde…52391ff`](https://celo.blockscout.com/tx/0x2cb63cde51a25ace8e23ebc138e4b808b5d7b54dfc1df4f7c417d00db52391ff) |
| **Self Protocol Agent ID** | **`#332`** (`0xF4cbE6E06dd639628F9fc37bC135f02acF9D1273`) | Passport ZK proof, `olderThan: 18`, `ofac: [true,true,true]`, Block `85,890,709` |
| **Celo Agent Visa** | **Tier 1 (Tourist Visa)** for Agent `#332` | TX [`0x1d88efbc…65b75ecc`](https://celo.blockscout.com/tx/0x1d88efbc41e40e82c33a9c6cf2b14b7e805e241816fc2a9783e033a965b75ecc) |
| **Owner / Deployer Wallet** | `0x17dcBb0Be5ac525441619Ee573fdA02C6305AD06` | Non-custodial, 2-step ownership transfer |

---

## Security Architecture & Why Self Agent ID Matters Here

Verify402 was engineered directly around real security failure modes identified in Celo's agent stack:

1. **Anti-Frontrun Attestation IDs**: Unlike global first-come `requestHash` designs susceptible to mempool squatting, `Verify402Registry.submitAttestation()` derives `attestationId = keccak256(abi.encode(block.chainid, address(this), msg.sender, targetAgentId, targetUrlHash, nonce))`.
2. **Sybil-Resistant Human-Nullifier Rate Limiting (Why Self Agent ID is Essential)**: Anyone can spam anonymous reputation contracts. `Verify402Registry` reads Celo's live `SelfAgentRegistry` (`isVerifiedAgent && isProofFresh && getProofProvider == selfProofProvider`) and extracts `getHumanNullifier(agentId)` so **one human cannot stuff multiple ratings for the same target per day even across multiple registered agents**. On the HTTP/MCP layer (`POST /api/v1/deep-audit`), Self-verified agents receive **free batch deep-audits**, while unverified callers receive a clean `< 1 KB` x402 v2 payment challenge (`$0.001 USDC` with a full `outputSchema`).
3. **Anti-Self-Rating**: Blocks both `ERC-8004 ownerOf(agentId)` and `getAgentWallet(agentId)` from self-attesting.
4. **Never-Reverting Reads**: `getTargetTrustSummary()` safely handles unregistered IDs and zero-attestation targets without reverting.
5. **Non-Custodial & Immutable**: Zero `payable` functions, zero token approvals/custody, zero upgradeable proxy backdoors, immutable audit epochs.

---

## Quick Usage (Zero API Key)

### 1. Preflight an x402 seller before paying
```bash
curl -s "https://verify402.sidecoo.com/api/v1/preflight?url=https://x402-doctor.fizzl.eu/api/v1/preflight/deep"
```

### 2. Audit any Celo ERC-8004 agent
```bash
curl -s "https://verify402.sidecoo.com/api/v1/agent/10364"
```

### 3. Verify an Epoch 1 audit leaf directly on Celo Mainnet (`cast`)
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

---

## Local Development & Tests

```bash
# Run Foundry unit, fuzz (256 runs), fault-injection, and live Celo mainnet fork tests
cd contracts
forge test -vv

# Rebuild deterministic Epoch 1 Merkle tree & verify all 140 proofs locally
python scanner/build_epoch1.py

# Typecheck Cloudflare Worker MCP server
cd mcp-worker
npm install
npx tsc --noEmit
```

---

## Prior Track Record
Built by the **sidecoo** team (`@sidecoo_ai`), **3rd Place Winner (out of 672 teams)** in the Binance Wallet × BNB Chain Agent ID Hackathon (`2,545` unique Agent ID wallets, `47,124` on-chain transactions, `109/109` EIP-191 verified contracts, and `ChainGuard` `4/4` cross-chain `empty_200` silent-failure detector).

## License
MIT
