# @sidecoo/verify402

Zero-dependency pre-payment verification SDK and CLI for **x402** endpoints (Celo, Base, Solana, Arbitrum, etc.) and **ERC-8004** agent registration cards.

## Install (directly from GitHub, zero external dependencies)

```bash
npm install github:boowenchen/sidecoo-celo-verify402
```

Or drop-in via GitHub Actions (no install required):

```yaml
- uses: boowenchen/sidecoo-celo-verify402@main
  with:
    urls: https://agentguard-brief.onrender.com/market-brief
    agent-cards: https://verify402.sidecoo.com/.well-known/agent.json
    fail-on: BLOCK
```

## SDK Usage

```js
import { preflightX402, verifyAgentCard, createGuardedFetch } from "@sidecoo/verify402";

// 1. Live preflight before signing an x402 payment
const report = await preflightX402("https://agentguard-brief.onrender.com/market-brief");
console.log(report.verdict, report.flags, report.declaredNetworks);

// 2. Hosted preflight (includes vet402 L1 lastDelivered status)
const hostedReport = await preflightX402("https://agentguard-brief.onrender.com/market-brief", {
  hosted: true,
});

// 3. Drop-in guarded fetch for AI agents
const safeFetch = createGuardedFetch({ blockOnWarn: false });
await safeFetch("https://seller.example/v1/data");

// 4. Validate an ERC-8004 agent registration JSON
const card = await verifyAgentCard("https://verify402.sidecoo.com/.well-known/agent.json");
```

## CLI Usage

```bash
node packages/verify402-sdk/bin/cli.mjs https://agentguard-brief.onrender.com/market-brief \
  --agent-card https://verify402.sidecoo.com/.well-known/agent.json
```

License: MIT
