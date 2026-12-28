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

test("preflightX402: GET 404 -> POST 402 fallback succeeds for POST-only sellers (e.g. Exa)", async () => {
  const seenMethods = [];
  const fakeFetch = async (_url, init) => {
    seenMethods.push(init.method);
    if (init.method === "GET") return new Response("Not Found", { status: 404 });
    return make402({
      x402Version: 2,
      extensions: { bazaar: { info: { output: { example: { results: [] } } } } },
      accepts: [{ network: "eip155:8453", payTo: "0x1111111111111111111111111111111111111111", maxTimeoutSeconds: 60 }],
    });
  };
  const r = await preflightX402("https://api.exa.ai/search", { fetchFn: fakeFetch, network: "eip155:8453" });
  assert.deepEqual(seenMethods, ["GET", "POST"]);
  assert.equal(r.method, "POST");
  assert.equal(r.verdict, "ALLOW");
});

test("preflightX402: BLOCK non-payable endpoints (200 HTML, 400/401/403/429, 402 without accepts, network mismatch, missing payTo, bad USDT domain)", async () => {
  // 200 HTML (e.g. example.com)
  const rHtml = await preflightX402("https://example.com", {
    fetchFn: async () => new Response("<html><body>Hello</body></html>", { status: 200 }),
  });
  assert.equal(rHtml.verdict, "BLOCK");
  assert.ok(rHtml.riskFlags & FLAGS.NOT_PAYABLE);

  // 400 / 401 / 403 / 429
  for (const status of [400, 401, 403, 429]) {
    const r = await preflightX402(`https://err.example/${status}`, {
      fetchFn: async () => new Response("denied", { status }),
    });
    assert.equal(r.verdict, "BLOCK", `status ${status} must BLOCK`);
    assert.ok(r.riskFlags & FLAGS.NOT_PAYABLE);
  }

  // 402 without accepts[]
  const rNoAccepts = await preflightX402("https://empty402.example/pay", {
    fetchFn: async () => make402({ x402Version: 2, accepts: [] }),
  });
  assert.equal(rNoAccepts.verdict, "BLOCK");
  assert.ok(rNoAccepts.riskFlags & FLAGS.NOT_PAYABLE);

  // Network mismatch (requested Base, seller only offers Celo)
  const rNet = await preflightX402("https://celo-only.example/pay", {
    network: "eip155:8453",
    fetchFn: async () =>
      make402({
        x402Version: 2,
        extensions: { bazaar: { info: { output: { example: { ok: true } } } } },
        accepts: [{ network: "eip155:42220", payTo: "0x1111", maxTimeoutSeconds: 60 }],
      }),
  });
  assert.equal(rNet.verdict, "BLOCK");
  assert.ok(rNet.riskFlags & FLAGS.NETWORK_MISMATCH);

  // expectedPayTo specified but seller omitted payTo
  const rMissingPayTo = await preflightX402("https://nopayto.example/pay", {
    expectedPayTo: "0x1111",
    fetchFn: async () =>
      make402({
        x402Version: 2,
        extensions: { bazaar: { info: { output: { example: { ok: true } } } } },
        accepts: [{ network: "eip155:42220", maxTimeoutSeconds: 60 }],
      }),
  });
  assert.equal(rMissingPayTo.verdict, "BLOCK");
  assert.ok(rMissingPayTo.riskFlags & FLAGS.PAYTO_MISMATCH);

  // Bad Celo USDT EIP-712 domain
  const rUsdt = await preflightX402("https://usdt.example/pay", {
    fetchFn: async () =>
      make402({
        x402Version: 2,
        extensions: { bazaar: { info: { output: { example: { ok: true } } } } },
        accepts: [
          {
            network: "eip155:42220",
            asset: "0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e",
            payTo: "0x1111",
            extra: { name: "USD Tether", version: "2" },
          },
        ],
      }),
  });
  assert.equal(rUsdt.verdict, "BLOCK");
  assert.ok(rUsdt.riskFlags & FLAGS.BAD_USDT_DOMAIN);
});

test("createGuardedFetch: respects request method and skips duplicate preflight when PAYMENT-SIGNATURE is attached", async () => {
  let preflightCalls = 0;
  let preflightMethod = null;
  const guarded = createGuardedFetch({
    preflightFetchFn: async (_url, init) => {
      preflightCalls += 1;
      preflightMethod = init.method;
      return make402({
        x402Version: 2,
        extensions: { bazaar: { info: { output: { example: { ok: true } } } } },
        accepts: [{ network: "eip155:8453", payTo: "0x1111", maxTimeoutSeconds: 60 }],
      });
    },
    fetchFn: async () => new Response("ok", { status: 200 }),
  });

  // Initial unpaid POST -> runs preflight once with POST
  await guarded("https://api.example/run", { method: "POST", body: "{}" });
  assert.equal(preflightCalls, 1);
  assert.equal(preflightMethod, "POST");

  // Retry with PAYMENT-SIGNATURE header -> skips duplicate preflight
  await guarded("https://api.example/run", {
    method: "POST",
    headers: { "PAYMENT-SIGNATURE": "eyJ4NDAyVmVyc2lvbiI6Mn0=" },
    body: "{}",
  });
  assert.equal(preflightCalls, 1);
});
