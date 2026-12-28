#!/usr/bin/env node
import { preflightX402, verifyAgentCard } from "../src/index.mjs";

function parseArgs(argv) {
  const urls = [];
  const agentCards = [];
  let strict = false;
  let hosted = false;
  let network = undefined;
  let expectedPayTo = undefined;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--strict") strict = true;
    else if (a === "--hosted") hosted = true;
    else if (a === "--network" && argv[i + 1]) network = argv[++i];
    else if (a === "--expected-payto" && argv[i + 1]) expectedPayTo = argv[++i];
    else if (a === "--agent-card" && argv[i + 1]) agentCards.push(argv[++i]);
    else if (!a.startsWith("-")) urls.push(a);
  }
  return { urls, agentCards, strict, hosted, network, expectedPayTo };
}

const args = parseArgs(process.argv.slice(2));
if (args.urls.length === 0 && args.agentCards.length === 0) {
  console.error("Usage: verify402 <x402-url> [...] [--agent-card <url>] [--strict] [--hosted] [--network eip155:42220]");
  process.exit(2);
}

const results = [];
for (const u of args.urls) {
  results.push({ kind: "x402", ...(await preflightX402(u, { hosted: args.hosted, network: args.network, expectedPayTo: args.expectedPayTo })) });
}
for (const c of args.agentCards) {
  results.push({ kind: "agent_card", ...(await verifyAgentCard(c)) });
}

console.log(JSON.stringify(results, null, 2));

const failed = results.some((r) => r.verdict === "BLOCK" || (args.strict && r.verdict === "WARN"));
process.exit(failed ? 1 : 0);
