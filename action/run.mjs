import fs from "node:fs";
import { preflightX402, verifyAgentCard } from "../packages/verify402-sdk/src/index.mjs";

function splitList(raw) {
  return String(raw || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const urls = splitList(process.env.INPUT_URLS);
const agentCards = splitList(process.env.INPUT_AGENT_CARDS);
const failOn = (process.env.INPUT_FAIL_ON || "BLOCK").trim().toUpperCase();
const hosted = (process.env.INPUT_HOSTED || "false").trim().toLowerCase() === "true";
const network = (process.env.INPUT_NETWORK || "").trim() || undefined;
const timeoutMs = Number(process.env.INPUT_TIMEOUT_MS || "10000") || 10000;

if (urls.length === 0 && agentCards.length === 0) {
  console.error("Verify402 Action: provide at least one URL in `urls` or `agent-cards`.");
  process.exit(2);
}

const results = [];
for (const u of urls) {
  const r = await preflightX402(u, { hosted, network, timeoutMs });
  results.push({ kind: "x402", ...r });
}
for (const c of agentCards) {
  const r = await verifyAgentCard(c, { timeoutMs });
  results.push({ kind: "agent_card", ...r });
}

const rank = { ALLOW: 1, WARN: 2, BLOCK: 3 };
let worst = "ALLOW";
for (const r of results) {
  if ((rank[r.verdict] || 3) > rank[worst]) worst = r.verdict;
}

const passed = failOn === "WARN" ? worst === "ALLOW" : worst !== "BLOCK";

const mdLines = [
  "### Sidecoo Verify402 Preflight Gate",
  "",
  "| Kind | Target | Verdict | Status / Outcome | Flags |",
  "|---|---|---|---|---|",
  ...results.map(
    (r) =>
      `| \`${r.kind}\` | ${r.url} | **${r.verdict}** | \`${r.outcome || r.status || ""}\` | ${
        (r.flags || []).length ? r.flags.join(", ") : "—"
      } |`
  ),
  "",
  `Worst verdict: **${worst}** · Gate (\`fail-on: ${failOn}\`): **${passed ? "PASS" : "FAIL"}**`,
];
console.log(mdLines.join("\n"));

if (process.env.GITHUB_STEP_SUMMARY) {
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, mdLines.join("\n") + "\n", "utf8");
}
if (process.env.GITHUB_OUTPUT) {
  const out = [
    `verdict=${worst}`,
    `passed=${passed ? "true" : "false"}`,
    `summary_json=${JSON.stringify(results)}`,
  ].join("\n");
  fs.appendFileSync(process.env.GITHUB_OUTPUT, out + "\n", "utf8");
}

process.exit(passed ? 0 : 1);
