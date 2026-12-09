// verify pq <kind> <id>: a record's post-quantum signature, then the record and
// its stamp. The API and the RPC are stubbed; the signature checks, the memo
// rules and the record's own verifier are the CLI's.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  isPqRecordId,
  memoNamesRecord,
  memoOfPqMessage,
  pinnedKeyConsistent,
  pqVerifierAvailable,
  verifyWithKey,
  verifyPqSignature,
  PQ_SIGNATURE_BYTES,
} from "../src/pq.js";
import { verifyPq, exitCodeFor, VERDICT } from "../src/verify.js";
import { decisionPayload, decisionMemo, sha256, canonicalStringify } from "../src/canonical.js";
import { TREASURY, PQ_PUBLIC_KEY, PQ_FINGERPRINT } from "../src/pinned.js";

const OPTS = { version: "0.0.0" };
const realFetch = global.fetch;
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const H = (c) => c.repeat(64);

// SLH-DSA is in node:crypto from Node 24.8.0; on an older Node these tests
// cannot run, and say so as a skip rather than passing.
const available = pqVerifierAvailable();
const needs = available ? {} : { skip: `Node ${process.version} has no SLH-DSA (24.8.0 or later)` };

test("record ids", () => {
  for (const [k, id] of [["decision", "2026-12-09"], ["claims", "2024-02-29"], ["strategy", `2026-12-09:${H("a")}`], ["monthly", "2026-11-01"], ["annual", "2026"]]) {
    assert.equal(isPqRecordId(k, id), true, `${k} ${id}`);
  }
  for (const [k, id] of [["decision", "2026-13-01"], ["decision", "2025-02-29"], ["strategy", "2026-12-09"], ["strategy", `2026-12-09:${H("A")}`], ["monthly", "2026-11-02"], ["annual", "2025"], ["ledger", "2026-12-09"]]) {
    assert.equal(isPqRecordId(k, id), false, `${k} ${id}`);
  }
});

test("a memo names exactly its record", () => {
  const memo = decisionMemo({ date: "2026-12-09", weights: { gold: 31, spyx: 33, usdy: 36 }, hash: H("c") });
  assert.equal(memoNamesRecord("decision", "2026-12-09", memo), true);
  assert.equal(memoNamesRecord("decision", "2026-12-08", memo), false);
  assert.equal(memoNamesRecord("claims", "2026-12-09", memo), false);
  assert.equal(memoNamesRecord("decision", "2026-12-09", memo + "0"), false);
  assert.equal(memoNamesRecord("annual", "2026", `vaultbags:annual:v1:2026:${H("a")}`), true);
  assert.equal(memoNamesRecord("annual", "2026", `vaultbags:annual:v1:2027:${H("a")}`), false);
  assert.equal(memoOfPqMessage(`vaultbags:pq:v1:${memo}`), memo);
  assert.equal(memoOfPqMessage(memo), null);
});

test("the pinned key is the one its fingerprint names", () => {
  assert.equal(pinnedKeyConsistent(), true);
  assert.equal(Buffer.from(PQ_PUBLIC_KEY, "base64").length, 32);
  assert.match(PQ_FINGERPRINT, /^[0-9a-f]{64}$/);
});

test("signatures: only the key's own, over exactly the message", needs, () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("slh-dsa-sha2-128f");
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(18).toString("base64");
  const message = "vaultbags:pq:v1:x";
  const sig = crypto.sign(null, Buffer.from(message), privateKey).toString("base64");
  assert.equal(Buffer.from(sig, "base64").length, PQ_SIGNATURE_BYTES);
  assert.equal(verifyWithKey(raw, message, sig), true);
  assert.equal(verifyWithKey(raw, message + "y", sig), false);
  const flipped = Buffer.from(sig, "base64");
  flipped[7] ^= 1;
  assert.equal(verifyWithKey(raw, message, flipped.toString("base64")), false);
  assert.equal(verifyWithKey(raw, message, sig.slice(0, -4)), false);
  assert.equal(verifyPqSignature(message, sig), false, "the pinned key did not make it");
});

// A signed and stamped decision, end to end.
const DAY = "2026-12-09";
const WEIGHTS = { gold: 31, spyx: 33, usdy: 36 };
const SIGNALS = { vix: 15.3 };
const HASH = sha256(canonicalStringify(decisionPayload({ date: DAY, weights: WEIGHTS, payload: { signals: SIGNALS } })));
const MEMO = decisionMemo({ date: DAY, weights: WEIGHTS, hash: HASH });

async function run({ kind = "decision", id = DAY, signed, status = 200, memoOnChain = MEMO, blockTime = Date.UTC(2026, 11, 9, 0, 5) / 1000 } = {}) {
  const k = crypto.generateKeyPairSync("slh-dsa-sha2-128f");
  const raw = k.publicKey.export({ type: "spki", format: "der" });
  const testKey = {
    publicKey: raw.subarray(18).toString("base64"),
    fingerprint: crypto.createHash("sha256").update(raw.subarray(18)).digest("hex"),
  };
  const sign = (message) => crypto.sign(null, Buffer.from(message), k.privateKey).toString("base64");
  const body = signed
    ? signed({ testKey, sign })
    : { kind, id, key: { fingerprint: testKey.fingerprint }, message: `vaultbags:pq:v1:${MEMO}`, signature: sign(`vaultbags:pq:v1:${MEMO}`), receipt: { tx: "tx:decision" } };
  global.fetch = async (url, init) => {
    const u = String(url);
    if (init?.method === "POST") {
      return json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          slot: 1,
          blockTime,
          meta: { err: null, logMessages: [], innerInstructions: [], preTokenBalances: [], postTokenBalances: [] },
          transaction: { message: { accountKeys: [{ pubkey: TREASURY, signer: true }], instructions: [{ program: "spl-memo", parsed: memoOnChain }] } },
        },
      });
    }
    if (u.includes("/api/pq/")) return status === 200 ? json(body) : json({ error: "No post-quantum signature" }, status);
    if (u.includes("/api/proof/decision/")) {
      return json({ date: DAY, weights: WEIGHTS, payload: { signals: SIGNALS }, stamped: true, storedHash: HASH, receiptTx: "tx:decision", expectedSigner: TREASURY });
    }
    return json({ error: "unexpected" }, 500);
  };
  try {
    return await verifyPq(kind, id, OPTS, { testKey });
  } finally {
    global.fetch = realFetch;
  }
}

test("a signed, stamped decision verifies", needs, async () => {
  const r = await run();
  assert.equal(r.verdict, VERDICT.VERIFIED, JSON.stringify(r.checks));
  assert.equal(exitCodeFor(r.verdict), 0);
  assert.ok(r.checks.some((c) => c.label.startsWith("SLH-DSA") && c.state === "ok"));
  assert.ok(r.checks.some((c) => c.label === "the signed memo is the one rebuilt here from the record" && c.state === "ok"));
});

test("a tampered signature fails", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign }) => ({ kind: "decision", id: DAY, key: { fingerprint: testKey.fingerprint }, message: `vaultbags:pq:v1:${MEMO}`, signature: sign("something else"), receipt: { tx: "tx:decision" } }),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("a key the tool does not pin fails", needs, async () => {
  const r = await run({
    signed: ({ sign }) => ({ kind: "decision", id: DAY, key: { fingerprint: H("9") }, message: `vaultbags:pq:v1:${MEMO}`, signature: sign(`vaultbags:pq:v1:${MEMO}`), receipt: { tx: "tx:decision" } }),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("a signature over another day's memo fails", needs, async () => {
  const other = decisionMemo({ date: "2026-12-08", weights: WEIGHTS, hash: HASH });
  const r = await run({
    signed: ({ testKey, sign }) => ({ kind: "decision", id: DAY, key: { fingerprint: testKey.fingerprint }, message: `vaultbags:pq:v1:${other}`, signature: sign(`vaultbags:pq:v1:${other}`), receipt: { tx: "tx:decision" } }),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
  // Refused on the message itself, before the record is asked for.
  assert.ok(r.checks.some((c) => c.label === "the signed message is this record's stamp" && c.state === "fail"), JSON.stringify(r.checks));
});

test("a valid signature over a memo the record does not imply fails", needs, async () => {
  const wrong = decisionMemo({ date: DAY, weights: WEIGHTS, hash: H("d") });
  const r = await run({
    signed: ({ testKey, sign }) => ({ kind: "decision", id: DAY, key: { fingerprint: testKey.fingerprint }, message: `vaultbags:pq:v1:${wrong}`, signature: sign(`vaultbags:pq:v1:${wrong}`), receipt: { tx: "tx:decision" } }),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
  assert.ok(r.checks.some((c) => c.label === "the signed memo is the one rebuilt here from the record" && c.state === "fail"));
});

test("another record served fails", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign }) => ({ kind: "decision", id: "2026-12-08", key: { fingerprint: testKey.fingerprint }, message: `vaultbags:pq:v1:${MEMO}`, signature: sign(`vaultbags:pq:v1:${MEMO}`), receipt: { tx: "tx:decision" } }),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("a record not signed yet is not settled", needs, async () => {
  const r = await run({ status: 404 });
  assert.equal(r.verdict, VERDICT.NO_ANCHOR);
  assert.equal(exitCodeFor(r.verdict), 3);
});

test("a stamp from the next day fails, whatever the signature", needs, async () => {
  const r = await run({ blockTime: Date.UTC(2026, 11, 10, 0, 1) / 1000 });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("on a Node without SLH-DSA the check says so and does not pass", () => {
  if (available) return;
  return verifyPq("decision", DAY, OPTS).then((r) => assert.equal(r.verdict, VERDICT.UNRESOLVED));
});
