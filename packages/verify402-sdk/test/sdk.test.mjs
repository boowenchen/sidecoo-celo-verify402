import test from "node:test";
import assert from "node:assert/strict";
import {
  FLAGS,
  Verify402BlockedError,
  createGuardedFetch,
  preflightX402,
  verifyAgentCard,
} from "../src/index.mjs";

function make402(payloadObj, extraPadBytes = 0) {
  const json = JSON.stringify(payloadObj);
  let b64 = Buffer.from(json, "utf8").toString("base64");
  if (extraPadBytes > 0) {
    const padded = { ...payloadObj, _pad: "a".repeat(extraPadBytes) };
    b64 = Buffer.from(JSON.stringify(padded), "utf8").toString("base64");
  }
  return new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": b64 } });
}

test("preflightX402: ALLOW on clean x402 v2 bazaar endpoint (Base eip155:8453)", async () => {
  const fakeFetch = async () =>
    make402({
      x402Version: 2,
      extensions: { bazaar: { info: { output: { type: "json", example: { ok: true } } } } },
      accepts: [{ network: "eip155:8453", payTo: "0x1111111111111111111111111111111111111111", maxTimeoutSeconds: 300 }],
    });
  const r = await preflightX402("https://seller.example/v1/quote", {
    fetchFn: fakeFetch,
    expectedPayTo: "0x1111111111111111111111111111111111111111",
  });
  assert.equal(r.verdict, "ALLOW");
  assert.deepEqual(r.declaredNetworks, ["eip155:8453"]);
  assert.equal(r.hasBazaarOutputExample, true);
});

test("preflightX402: BLOCK on >16KB header overflow, payTo mismatch, and empty_200", async () => {
  const rOverflow = await preflightX402("https://big.example/x", {
    fetchFn: async () =>
      make402(
        {
          x402Version: 2,
          extensions: { bazaar: { info: { output: { example: { ok: true } } } } },
          accepts: [{ network: "eip155:42220", payTo: "0x1111", maxTimeoutSeconds: 60 }],
        },
        13000
      ),
  });
  assert.equal(rOverflow.verdict, "BLOCK");
  assert.ok(rOverflow.riskFlags & FLAGS.HEADER_OVERFLOW_16KB);

  const rEmpty = await preflightX402("https://silent.example/x", {
    fetchFn: async () => new Response("{}", { status: 200 }),
  });
  assert.equal(rEmpty.verdict, "BLOCK");
  assert.equal(rEmpty.outcome, "empty_200");

  const rMismatch = await preflightX402("https://pay.example/x", {
    fetchFn: async () =>
      make402({
        x402Version: 2,
        extensions: { bazaar: { info: { output: { example: { ok: true } } } } },
        accepts: [{ network: "eip155:8453", payTo: "0xdead", maxTimeoutSeconds: 60 }],
      }),
    expectedPayTo: "0xbeef",
  });
  assert.equal(rMismatch.verdict, "BLOCK");
  assert.ok(rMismatch.riskFlags & FLAGS.PAYTO_MISMATCH);
});

test("verifyAgentCard: flags HTML non_json_200 as BLOCK and clean agent card as ALLOW", async () => {
  const rHtml = await verifyAgentCard("https://github.com/x/y/blob/main/agent.json", {
    fetchFn: async () => new Response("<html><body>GitHub</body></html>", { status: 200 }),
  });
  assert.equal(rHtml.verdict, "BLOCK");
  assert.equal(rHtml.status, "non_json_200");

  const rGood = await verifyAgentCard("https://verify402.sidecoo.com/.well-known/agent.json", {
    fetchFn: async () =>
      new Response(
        JSON.stringify({
          name: "Sidecoo Verify402",
          registrations: [{ agentId: 10364 }],
          services: [{ name: "MCP", endpoint: "https://verify402.sidecoo.com/mcp" }],
        }),
        { status: 200 }
      ),
  });
  assert.equal(rGood.verdict, "ALLOW");
  assert.equal(rGood.serviceCount, 1);
});

test("createGuardedFetch: blocks unsafe x402 seller before calling underlying fetch", async () => {
  let calledUnderlying = false;
  const guarded = createGuardedFetch({
    preflightFetchFn: async () => new Response("{}", { status: 200 }),
    fetchFn: async () => {
      calledUnderlying = true;
      return new Response("paid");
    },
  });
  await assert.rejects(() => guarded("https://broken.example/pay"), Verify402BlockedError);
  assert.equal(calledUnderlying, false);
});
