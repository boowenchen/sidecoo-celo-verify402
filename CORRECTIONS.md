# Public Corrections Log — Sidecoo Verify402

We keep a permanent, public record of every factual or rule error found in Verify402 reports, contracts, or documentation.

## Summary Table

| # | Original Claim / Behavior | What Was Wrong | Reported By | Status & Fix | Corrected Position |
|---|---|---|---|---|---|
| 1 | Epoch 1 reported `32 / 32 (100%)` Celo x402 endpoints missing `outputSchema` | Scanner and live preflight only read legacy `accepts[].outputSchema` / `accepts[].extra.outputSchema` and ignored x402 v2 `extensions.bazaar.info.output.example`. | `@vet402` (Sen) on [Celo Forum #14481](https://forum.celo.org/t/14481) | Fixed in `scanner/scan_celo.py`, `scanner/build_epoch.py`, and `mcp-worker/src/core.ts`. | Epoch 1 did not save raw `PAYMENT-REQUIRED` headers, so Epoch 1 cannot be recomputed. Sen independently measured 18/36 endpoints carrying `bazaar` output examples. Epoch 2 saves raw headers and checks `extensions.bazaar.info.output.example`. |
| 2 | Claimed `PAYMENT-REQUIRED` headers `> 8,192 B` crash default Node.js / `undici` clients (`HPE_HEADER_OVERFLOW`); issued `7 / 32` Epoch 1 `BLOCK` verdicts and 2 on-chain `BLOCK` attestations | Current Node.js (`http` and `undici`) defaults to **`16,384 B`** (`--max-http-header-size`), not `8,192 B`. Tested locally on Node `v24.22.1`: `8,200 B`, `12,032 B`, and `16,000 B` all parsed cleanly as HTTP 402; overflow occurred only at `17,000 B`. | Self-audit before Epoch 2 | Fixed across `mcp-worker`, `scanner`, `README.md`, `docs/index.html`, and `llms.txt`. | **Formal retraction** of all 7 Epoch 1 `BLOCK` verdicts triggered by the 8 KB rule (5 endpoints on `fizzl.eu`, 2 on `ezealfa.workers.dev`) and both on-chain `BLOCK` attestations (`0x55585bc6...`, `0x361cedc9...`). New threshold: `> 16,384 B` = `BLOCK` (`HEADER_OVERFLOW_16KB`); `8,193–16,384 B` = `WARN` (`LARGE_HEADER_8KB`). |
| 3 | `Verify402Registry` v1 `submitAttestation()` allowed varying `targetUrlHash` to bypass daily rate limits, and `targetAgentId = 0` skipped ERC-8004 anti-self-rating | Rate limits and stats were keyed by `(targetAgentId, targetUrlHash)` while `targetUrlHash` was unchecked; `targetAgentId == 0` bypassed `ownerOf`/`getAgentWallet`. | `@Zealynx` (Carlos) on [Celo Forum #14481](https://forum.celo.org/t/14481) | Repro tests + new `Verify402AttestationRegistry.sol` (v1.1). | v1.1 keys rate limits and stats strictly by `targetAgentId` and rejects `targetAgentId == 0` (endpoint findings live exclusively in Merkle audit epochs). Audit epochs remain on `0xF437581B31fbE2E51bC1f312E84Ee4a0CFc56f44`. |
| 4 | `Verify402Registry` v1 failed open on zero/reverting `humanNullifier`, reverting `getProofProvider`/`selfProofProvider`, and non-existent `targetAgentId` | `checkSelfVerification` returned `verified = true, nullifier = 0` when `getHumanNullifier` failed and left `providerOk = true` on revert; `submitAttestation` skipped self-rating checks when `ownerOf` reverted. | Internal code audit during v1.1 hardening | Repro tests + fixed in `Verify402AttestationRegistry.sol` (v1.1). | All three paths now fail closed: zero/reverting nullifier or provider returns `verified = false`; unknown `targetAgentId` reverts `UnknownAgent()`; reverting `getAgentWallet` reverts `AgentWalletLookupFailed()`. |
| 5 | Worker `POST /api/v1/deep-audit` called `/verify` without `/settle`, and had no enforced Self quota | Calling only `/verify` allowed unpaid execution ("free shopping"); SPEC/Tally described hourly Self quotas that were not enforced in code. | Internal security review | Fixed in `mcp-worker/src/core.ts` & `src/index.ts` with automated unit tests. | Paid path now runs `verify -> execute -> settle -> 200` (returning `PAYMENT-RESPONSE`, and `503` rather than `402` on settle timeout). Self free tier enforces 60 req/hr keyed by `humanNullifier`. |
| 6 | Base Epoch 1 (`2026-12-28`) issued 4 `BLOCK` verdicts on POST-only Base sellers (`api.exa.ai/search`, `api.exa.ai/contents`, `glim.sh/api/v1/twitter/search`, `proxy.aproxpay.com/v1/session`), and `core.ts` omitted top-level `x402Version: 2` on facilitator `/verify` & `/settle` | Probers fell back from `GET` to `POST` only on HTTP `405` (missing POST-only endpoints returning `404` on `GET`). Live facilitator `/verify` & `/settle` required top-level `x402Version: 2`, and non-402 URLs (e.g. `example.com`) were not flagged `NOT_PAYABLE`. | Independent Claude Code audit (`2026-12-28`) | Fixed across `mcp-worker` (`v1.2.1`), `@sidecoo/verify402` SDK (`v0.2.0`), `scanner/scan_base.py`, `scanner/scan_celo.py`, and `scanner/build_epoch.py`; verified live with a real `$0.001` USDC Celo x402 settlement TX (`0xdfb2fbb2...`) and anchored **Base Epoch 2**. | **Formal retraction** of all 4 Base Epoch 1 `BLOCK` verdicts (`api.exa.ai/search`, `api.exa.ai/contents`, `glim.sh/api/v1/twitter/search`, `proxy.aproxpay.com/v1/session`). Probers now automatically try `POST {}` whenever `GET` returns non-402, require valid non-empty `accepts[]` (`NOT_PAYABLE`), check requested network (`NETWORK_MISMATCH`), and flag invalid Celo USDT domains (`BAD_USDT_DOMAIN`). |

---

## Detailed Retraction: 8,192 B Header Threshold (`fizzl.eu` & `ezealfa.workers.dev`)

### Local Verification (Node.js `v24.22.1`)

We reproduced synthetic HTTP 402 responses with `PAYMENT-REQUIRED` headers of varying byte lengths against both Node.js built-in `http.get` and `undici` `fetch`:

| Header Payload Size | Node `http.get` | Node `undici fetch` | Result |
|---:|---|---|---|
| `8,200 B` | HTTP 402 parsed cleanly | HTTP 402 parsed cleanly | No overflow |
| `12,032 B` | HTTP 402 parsed cleanly | HTTP 402 parsed cleanly | No overflow |
| `16,000 B` | HTTP 402 parsed cleanly | HTTP 402 parsed cleanly | No overflow |
| `17,000 B` | `HPE_HEADER_OVERFLOW` | `UND_ERR_HEADERS_OVERFLOW` | Overflow (default `16,384 B` limit exceeded) |

### Retracted Epoch 1 `BLOCK` Verdicts (All 7 Triggered Solely by the 8 KB Rule)

None of the 32 endpoints scanned in Epoch 1 exceeded `16,384 B` (maximum observed was `12,032 B`):

1. `https://x402-doctor.fizzl.eu/api/v1/preflight/deep` (`12,032 B`) — **BLOCK retracted** (also retracts on-chain v1 attestation TX `0x55585bc61e1d8edfa11f7737dc6c48cf2f0e375d49ada834149fddda96ad6901`)
2. `https://x402-doctor.fizzl.eu/api/v1/diagnose` (`11,324 B`) — **BLOCK retracted**
3. `https://presign-guard.fizzl.eu/v1/check` (`11,228 B`) — **BLOCK retracted**
4. `https://presign-guard.fizzl.eu/v1/token` (`10,640 B`) — **BLOCK retracted**
5. `https://buy.fizzl.eu/v1/buy` (`9,312 B`) — **BLOCK retracted**
6. `https://legible-check.ezealfa.workers.dev/market/funding` (`8,672 B`) — **BLOCK retracted** (also retracts on-chain v1 attestation TX `0x361cedc9b18cdcb088f2822cdf08fac8ec927db23cf7710280c01428647c7b84`)
7. `https://legible-check.ezealfa.workers.dev/x402/top-movers` (`8,232 B`) — **BLOCK retracted**

Under the corrected policy:
- `> 16,384 B` → `BLOCK` (`FLAG_HEADER_OVERFLOW_16KB`)
- `8,193–16,384 B` → `WARN` (`FLAG_LARGE_HEADER_8KB`, advisory only for stricter proxies/clients)
- `<= 8,192 B` → no header-size flag

---

## Detailed Correction: Epoch 1 `outputSchema` vs x402 v2 `bazaar`

In Epoch 1 (`2026-12-20`), `scanner/scan_celo.py` and `mcp-worker/src/index.ts` checked only `accepts[].outputSchema` and `accepts[].extra.outputSchema`. In x402 v2, machine-readable output declarations moved to `extensions.bazaar.info.output.example` (per `x402/specs/extensions/bazaar.md`).

Because Epoch 1's probe script did not persist the raw `PAYMENT-REQUIRED` headers, we cannot recompute Epoch 1's exact `bazaar` count from saved Epoch 1 artifacts. We do not mix Epoch 1 (32 endpoints) with `@vet402`'s later 36-endpoint count (18/36 with `bazaar` output examples). Starting with Epoch 2, `scanner/scan_celo.py` persists both the raw base64 `PAYMENT-REQUIRED` header and the decoded JSON payload for every endpoint so any third party can audit or re-score every rule deterministically.
