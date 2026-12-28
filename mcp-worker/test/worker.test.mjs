import test from "node:test";
import assert from "node:assert/strict";
import {
  FLAGS,
  MemoryRateLimitStore,
  buildX402PaymentRequiredPayload,
  classifyHeaderBytes,
  computeX402Verdict,
  consumeHumanNullifierQuota,
  decodeFlagNames,
  executePaidDeepAudit,
  extractOutputDeclaration,
  fetchLastDelivered,
  safeBase64Decode,
  safeBase64Encode,
} from "../src/core.ts";

const VET402_SECRET = "vet402-test-key-do-not-leak";

test("header size thresholds: <=8192 clean, 8193..16384 WARN, >16384 BLOCK", () => {
  const c8192 = classifyHeaderBytes(8192);
  assert.equal(c8192.flag, 0);
  assert.equal(computeX402Verdict(c8192.flag), "ALLOW");

  for (const bytes of [8193, 8672, 12032, 16000, 16384]) {
    const c = classifyHeaderBytes(bytes);
    assert.equal(c.flag, FLAGS.LARGE_HEADER_8KB, `expected WARN flag for ${bytes}B`);
    assert.equal(c.largeWarn8KB, true);
    assert.equal(c.overflow16KB, false);
    assert.equal(computeX402Verdict(c.flag), "WARN");
    assert.deepEqual(decodeFlagNames(c.flag), ["LARGE_HEADER_8KB"]);
  }

  const c16385 = classifyHeaderBytes(16385);
  assert.equal(c16385.flag, FLAGS.HEADER_OVERFLOW_16KB);
  assert.equal(c16385.overflow16KB, true);
  assert.equal(computeX402Verdict(c16385.flag), "BLOCK");
  assert.deepEqual(decodeFlagNames(c16385.flag), ["HEADER_OVERFLOW_16KB"]);
});

test("extractOutputDeclaration recognizes x402 v2 bazaar example and legacy outputSchema", () => {
  const bazaarPayload = {
    x402Version: 2,
    accepts: [{ scheme: "exact", payTo: "0x1111" }],
    extensions: {
      bazaar: {
        info: {
          output: {
            type: "json",
            example: { price: 1.23, status: "ok" },
          },
        },
      },
    },
  };
  const r1 = extractOutputDeclaration(bazaarPayload);
  assert.equal(r1.hasBazaarOutputExample, true);
  assert.equal(r1.hasLegacyOutputSchema, false);
  assert.equal(r1.hasOutputSchema, true);

  const legacyPayload = {
    x402Version: 1,
    accepts: [{ outputSchema: { type: "object", properties: { ok: { type: "boolean" } } } }],
  };
  const r2 = extractOutputDeclaration(legacyPayload);
  assert.equal(r2.hasBazaarOutputExample, false);
  assert.equal(r2.hasLegacyOutputSchema, true);
  assert.equal(r2.hasOutputSchema, true);

  const emptyPayload = {
    x402Version: 2,
    extensions: { bazaar: { info: { output: { type: "json" } } } },
    accepts: [{ payTo: "0x1111" }],
  };
  const r3 = extractOutputDeclaration(emptyPayload);
  assert.equal(r3.hasOutputSchema, false);
});

test("self-emitted 402 payload complies with x402 v2 bazaar and stays well under 8KB", () => {
  const payload = buildX402PaymentRequiredPayload(
    "https://verify402.sidecoo.com",
    "0xcebA9300f2b948710d2653dD7B07f33A8B32118C",
    "0x17dcBb0Be5ac525441619Ee573fdA02C6305AD06"
  );
  const decl = extractOutputDeclaration(payload);
  assert.equal(decl.hasBazaarOutputExample, true);
  assert.equal(decl.hasOutputSchema, true);

  const encoded = safeBase64Encode(JSON.stringify(payload));
  assert.ok(encoded.length < 3000, `expected compact header < 3000B, got ${encoded.length}`);
});

test("deep-audit paid flow strictly executes verify -> runAudit -> settle -> 200 with PAYMENT-RESPONSE", async () => {
  const trace = [];
  const payHeader = safeBase64Encode(JSON.stringify({ x402Version: 2, payload: { sig: "0xabc" } }));

  const fakeFetch = async (url, init) => {
    const u = String(url);
    assert.equal(init.headers["X-API-Key"], "test-key");
    const parsedBody = JSON.parse(init.body);
    assert.equal(parsedBody.x402Version, 2, `facilitator ${u} must include top-level x402Version: 2`);
    assert.ok(parsedBody.paymentPayload, "must include paymentPayload");
    assert.ok(parsedBody.paymentRequirements, "must include paymentRequirements");
    if (u.endsWith("/verify")) {
      trace.push("verify");
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    if (u.endsWith("/settle")) {
      trace.push("settle");
      return new Response(JSON.stringify({ success: true, transaction: "0xtxhash" }), { status: 200 });
    }
    throw new Error(`unexpected url ${u}`);
  };

  const out = await executePaidDeepAudit({
    paymentSignatureHeader: payHeader,
    paymentRequirements: { amount: "1000" },
    facilitatorUrl: "https://api.x402.celo.org",
    facilitatorApiKey: "test-key",
    fetchFn: fakeFetch,
    runAudit: async () => {
      trace.push("audit");
      return [{ url: "https://ok.example", verdict: "ALLOW" }];
    },
  });

  assert.deepEqual(trace, ["verify", "audit", "settle"]);
  assert.equal(out.status, 200);
  assert.equal(out.settlementStatus, "settled");
  const decodedResp = JSON.parse(safeBase64Decode(out.paymentResponseHeader));
  assert.equal(decodedResp.success, true);
  assert.equal(decodedResp.transaction, "0xtxhash");
});

test("deep-audit paid flow does NOT call settle if audit execution throws", async () => {
  const trace = [];
  const payHeader = safeBase64Encode(JSON.stringify({ x402Version: 2 }));

  const fakeFetch = async (url) => {
    if (String(url).endsWith("/verify")) {
      trace.push("verify");
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    trace.push("settle-SHOULD-NOT-RUN");
    return new Response(JSON.stringify({ success: true }), { status: 200 });
  };

  const out = await executePaidDeepAudit({
    paymentSignatureHeader: payHeader,
    paymentRequirements: { amount: "1000" },
    facilitatorUrl: "https://api.x402.celo.org",
    fetchFn: fakeFetch,
    runAudit: async () => {
      trace.push("audit-throw");
      throw new Error("RPC boom");
    },
  });

  assert.deepEqual(trace, ["verify", "audit-throw"]);
  assert.equal(out.status, 500);
  assert.equal(out.settlementStatus, "not_settled_audit_failed");
});

test("deep-audit paid flow checks settle success === true (HTTP 200 + success:false -> 402)", async () => {
  const payHeader = safeBase64Encode(JSON.stringify({ x402Version: 2 }));
  const fakeFetch = async (url) => {
    if (String(url).endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: false, errorReason: "insufficient_balance" }), { status: 200 });
  };

  const out = await executePaidDeepAudit({
    paymentSignatureHeader: payHeader,
    paymentRequirements: { amount: "1000" },
    facilitatorUrl: "https://api.x402.celo.org",
    fetchFn: fakeFetch,
    runAudit: async () => [{ ok: true }],
  });

  assert.equal(out.status, 402);
  assert.equal(out.settlementStatus, "settle_rejected");
  assert.match(out.error, /insufficient_balance/);
});

test("deep-audit paid flow returns 503 (NEVER 402) when /settle times out", async () => {
  const payHeader = safeBase64Encode(JSON.stringify({ x402Version: 2 }));
  const fakeFetch = async (url, init) => {
    if (String(url).endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    // Simulate hanging settle aborted by timeout signal
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(new Error("AbortError: timeout")));
    });
  };

  const out = await executePaidDeepAudit({
    paymentSignatureHeader: payHeader,
    paymentRequirements: { amount: "1000" },
    facilitatorUrl: "https://api.x402.celo.org",
    settleTimeoutMs: 30,
    fetchFn: fakeFetch,
    runAudit: async () => [{ ok: true }],
  });

  assert.equal(out.status, 503);
  assert.equal(out.settlementStatus, "unknown_timeout");
});

test("humanNullifier quota is shared across wallets of the same human and resets next hour", async () => {
  let nowMs = 1_766_534_400_000; // exact hour boundary
  const store = new MemoryRateLimitStore(() => nowMs);
  const humanA = "0xaaa0000000000000000000000000000000000000000000000000000000000001";
  const humanB = "0xbbb0000000000000000000000000000000000000000000000000000000000002";

  // Limit = 2/hr for test: Agent #1 and Agent #2 of humanA share the same 2-call quota
  const q1 = await consumeHumanNullifierQuota(store, humanA, 2, nowMs);
  assert.equal(q1.allowed, true);
  assert.equal(q1.remaining, 1);

  const q2 = await consumeHumanNullifierQuota(store, humanA, 2, nowMs + 1000);
  assert.equal(q2.allowed, true);
  assert.equal(q2.remaining, 0);

  // 3rd call for same humanA (even from another agent wallet) is rejected
  const q3 = await consumeHumanNullifierQuota(store, humanA, 2, nowMs + 2000);
  assert.equal(q3.allowed, false);
  assert.equal(q3.remaining, 0);

  // Separate humanB has an independent quota
  const qB = await consumeHumanNullifierQuota(store, humanB, 2, nowMs + 2000);
  assert.equal(qB.allowed, true);
  assert.equal(qB.remaining, 1);

  // Next hour: humanA quota resets
  nowMs += 3_600_000;
  const qNext = await consumeHumanNullifierQuota(store, humanA, 2, nowMs);
  assert.equal(qNext.allowed, true);
  assert.equal(qNext.remaining, 1);
});

test("fetchLastDelivered: delivered with vet402 record_url", async () => {
  const fakeFetch = async (url, init) => {
    assert.match(String(url), /\/api\/v1\/decision\?/);
    assert.equal(init.headers.Authorization, `Bearer ${VET402_SECRET}`);
    assert.match(String(url), /network=eip155%3A42220/);
    return new Response(
      JSON.stringify({
        evidence_age: { last_delivered_at: "2026-10-26T00:00:00.000Z" },
        record_url: "https://vet402.com/observatory/e/abc",
      }),
      { status: 200 }
    );
  };
  const out = await fetchLastDelivered("https://seller.example/path", "GET", {
    apiKey: VET402_SECRET,
    fetchFn: fakeFetch,
  });
  assert.deepEqual(out, {
    source: "vet402",
    status: "delivered",
    at: "2026-10-26T00:00:00.000Z",
    recordUrl: "https://vet402.com/observatory/e/abc",
  });
  assert.equal(JSON.stringify(out).includes(VET402_SECRET), false);
});

test("fetchLastDelivered: none_on_record when last_delivered_at is null", async () => {
  const fakeFetch = async () =>
    new Response(JSON.stringify({ evidence_age: { last_delivered_at: null } }), { status: 200 });
  const out = await fetchLastDelivered("https://seller.example/x", "POST", {
    apiKey: VET402_SECRET,
    fetchFn: fakeFetch,
  });
  assert.equal(out.status, "none_on_record");
  assert.equal(out.at, null);
});

test("fetchLastDelivered: none_on_record for not_in_catalog and network_unmatched", async () => {
  for (const body of [{ not_in_catalog: true }, { network_unmatched: true }]) {
    const fakeFetch = async () => new Response(JSON.stringify(body), { status: 200 });
    const out = await fetchLastDelivered("https://seller.example/x", "GET", {
      apiKey: VET402_SECRET,
      fetchFn: fakeFetch,
    });
    assert.equal(out.status, "none_on_record");
  }
});

test("fetchLastDelivered: unavailable on 401, 500, bad JSON, throw, and timeout", async () => {
  for (const [label, fakeFetch, timeoutMs] of [
    [
      "401",
      async () => new Response("nope", { status: 401 }),
      undefined,
    ],
    [
      "500",
      async () => new Response("err", { status: 500 }),
      undefined,
    ],
    [
      "bad json",
      async () => new Response("not-json", { status: 200 }),
      undefined,
    ],
    [
      "throw",
      async () => {
        throw new Error("network down");
      },
      undefined,
    ],
    [
      "timeout",
      async (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener("abort", () => reject(new Error("AbortError")));
        }),
      20,
    ],
  ]) {
    const out = await fetchLastDelivered("https://seller.example/x", "GET", {
      apiKey: VET402_SECRET,
      fetchFn: fakeFetch,
      timeoutMs,
    });
    assert.equal(out.status, "unavailable", label);
    assert.equal(out.at, null);
    assert.equal(out.recordUrl, null);
  }
});

test("fetchLastDelivered: strips userinfo, query and fragment from url param", async () => {
  const seen = [];
  const fakeFetch = async (url) => {
    seen.push(new URL(String(url)).searchParams);
    return new Response(JSON.stringify({ evidence_age: { last_delivered_at: null } }), { status: 200 });
  };
  await fetchLastDelivered("https://user:secret@seller.example/api/v1/item?foo=bar#frag", "post", {
    apiKey: VET402_SECRET,
    fetchFn: fakeFetch,
  });
  assert.equal(seen.length, 1);
  assert.deepEqual([...seen[0].entries()], [
    ["url", "https://seller.example/api/v1/item"],
    ["method", "POST"],
    ["network", "eip155:42220"],
  ]);
});

test("fetchLastDelivered: the timeout covers a stalled body", async () => {
  const fakeFetch = async () => ({ ok: true, json: () => new Promise(() => {}) });
  const out = await fetchLastDelivered("https://seller.example/x", "GET", {
    apiKey: VET402_SECRET,
    fetchFn: fakeFetch,
    timeoutMs: 20,
  });
  assert.equal(out.status, "unavailable");
});

test("fetchLastDelivered: rejects non-vet402 record_url and unreadable dates", async () => {
  const badRecord = async () =>
    new Response(
      JSON.stringify({
        evidence_age: { last_delivered_at: "2026-01-01T00:00:00Z" },
        record_url: "https://evil.example/phish",
      }),
      { status: 200 }
    );
  const r1 = await fetchLastDelivered("https://seller.example/x", "GET", {
    apiKey: VET402_SECRET,
    fetchFn: badRecord,
  });
  assert.equal(r1.recordUrl, null);

  const badDate = async () =>
    new Response(JSON.stringify({ evidence_age: { last_delivered_at: "not-a-date" } }), { status: 200 });
  const r2 = await fetchLastDelivered("https://seller.example/x", "GET", {
    apiKey: VET402_SECRET,
    fetchFn: badDate,
  });
  assert.equal(r2.status, "unavailable");
});

test("fetchLastDelivered: supports explicit multichain network (Base eip155:8453)", async () => {
  const seen = [];
  const fakeFetch = async (url) => {
    seen.push(new URL(String(url)).searchParams.get("network"));
    return new Response(
      JSON.stringify({
        evidence_age: { last_delivered_at: "2026-12-28T01:00:00Z" },
        record_url: "https://vet402.com/observatory/e/base-1",
      }),
      { status: 200 }
    );
  };
  const out = await fetchLastDelivered("https://base-seller.example/quote", "GET", {
    apiKey: VET402_SECRET,
    network: "eip155:8453",
    fetchFn: fakeFetch,
  });
  assert.deepEqual(seen, ["eip155:8453"]);
  assert.equal(out.status, "delivered");
  assert.equal(out.recordUrl, "https://vet402.com/observatory/e/base-1");
});

test("deep-audit paid flow surfaces invalidReason when facilitator /verify returns HTTP 400", async () => {
  const payHeader = safeBase64Encode(JSON.stringify({ x402Version: 2, payload: { sig: "0xbad" } }));
  const fakeFetch = async (url, init) => {
    assert.equal(JSON.parse(init.body).x402Version, 2);
    return new Response(JSON.stringify({ isValid: false, invalidReason: "expired_authorization" }), { status: 400 });
  };
  const out = await executePaidDeepAudit({
    paymentSignatureHeader: payHeader,
    paymentRequirements: { amount: "1000" },
    facilitatorUrl: "https://api.x402.celo.org",
    facilitatorApiKey: "test-key",
    fetchFn: fakeFetch,
    runAudit: async () => [{ ok: true }],
  });
  assert.equal(out.status, 402);
  assert.equal(out.settlementStatus, "verify_failed");
  assert.match(out.error, /expired_authorization/);
});

test("NOT_PAYABLE, NETWORK_MISMATCH, and BAD_USDT_DOMAIN all map to BLOCK verdict", () => {
  for (const [flag, name] of [
    [FLAGS.NOT_PAYABLE, "NOT_PAYABLE"],
    [FLAGS.NETWORK_MISMATCH, "NETWORK_MISMATCH"],
    [FLAGS.BAD_USDT_DOMAIN, "BAD_USDT_DOMAIN"],
  ]) {
    assert.equal(computeX402Verdict(flag), "BLOCK");
    assert.deepEqual(decodeFlagNames(flag), [name]);
  }
});
