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
import {
  annualMemo,
  annualPayload,
  buildRoot,
  canonicalStringify,
  claimsMemo,
  decisionMemo,
  decisionPayload,
  monthlyMemo,
  monthlyPayload,
  sha256,
  strategyMemo,
  strategyPayload,
} from "../src/canonical.js";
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

// One record of each kind, signed and stamped, end to end: its API answer, the
// memo it implies and a landing time inside its window.
const DAY = "2026-12-09";
const WEIGHTS = { gold: 31, spyx: 33, usdy: 36 };
const SIGNALS = { vix: 15.3 };
const HASH = sha256(canonicalStringify(decisionPayload({ date: DAY, weights: WEIGHTS, payload: { signals: SIGNALS } })));
const MEMO = decisionMemo({ date: DAY, weights: WEIGHTS, hash: HASH });
const at = (iso) => Math.floor(Date.parse(iso) / 1000);

const SKEY = H("b");
const STRATEGY = {
  date: DAY,
  strategyKey: SKEY,
  presetId: null,
  selection: [{ mint: "GoLDppdjB1vDTPSGxyMJFqdnj134yH6Prg9eqsGDiw6A", base: 50 }, { mint: "A1KLoBrKBde8Ty9qtNQUtq3C2ortoC3u7twggz7sEto6", base: 50 }],
  weights: { GoLDppdjB1vDTPSGxyMJFqdnj134yH6Prg9eqsGDiw6A: 52, A1KLoBrKBde8Ty9qtNQUtq3C2ortoC3u7twggz7sEto6: 48 },
  convictions: { GoLDppdjB1vDTPSGxyMJFqdnj134yH6Prg9eqsGDiw6A: 0.1, A1KLoBrKBde8Ty9qtNQUtq3C2ortoC3u7twggz7sEto6: -0.1 },
};
const STRATEGY_HASH = sha256(canonicalStringify(strategyPayload(STRATEGY)));

const CLAIM_DAY = "2026-12-08";
const LEAVES = [
  { wallet: "w:a", tokenMint: "m:x", gold: "1.5", spyx: "0", usdy: "0", tx: "tx:a" },
  { wallet: "w:b", tokenMint: "m:x", gold: "0", spyx: "2", usdy: "0", tx: "tx:b" },
];
const ROOT = buildRoot(LEAVES);

const MONTH = "2026-11-01";
const MONTH_METRICS = { cycles: { executed: 90 }, holderClaims: { count: 40 } };
const MONTH_HASH = sha256(canonicalStringify(monthlyPayload({ period: MONTH, metrics: MONTH_METRICS })));

const YEAR_METRICS = { cycles: { executed: 3000 }, holderClaims: { count: 613 } };
const YEAR_HASH = sha256(canonicalStringify(annualPayload({ year: 2026, metrics: YEAR_METRICS })));

const RECORDS = {
  decision: {
    id: DAY,
    memo: MEMO,
    blockTime: at("2026-12-09T00:05:00Z"),
    answer: (url) =>
      url.includes("/api/proof/decision/")
        ? { date: DAY, weights: WEIGHTS, payload: { signals: SIGNALS }, stamped: true, storedHash: HASH, receiptTx: "tx:decision", expectedSigner: TREASURY }
        : null,
  },
  strategy: {
    id: `${DAY}:${SKEY}`,
    memo: strategyMemo({ date: DAY, strategyKey: SKEY, hash: STRATEGY_HASH }),
    blockTime: at("2026-12-09T00:06:00Z"),
    answer: (url) =>
      url.includes("/api/proof/strategy/")
        ? { ...STRATEGY, stamped: true, storedHash: STRATEGY_HASH, receiptTx: "tx:strategy", expectedSigner: TREASURY }
        : null,
  },
  claims: {
    id: CLAIM_DAY,
    memo: claimsMemo({ period: CLAIM_DAY, count: LEAVES.length, root: ROOT }),
    blockTime: at("2026-12-09T00:07:00Z"),
    answer: (url) =>
      url.includes("/api/proof/claims/")
        ? { period: CLAIM_DAY, leaves: LEAVES, root: ROOT, stamped: true, receiptTx: "tx:claims", expectedSigner: TREASURY }
        : null,
  },
  monthly: {
    id: MONTH,
    memo: monthlyMemo({ period: MONTH, hash: MONTH_HASH }),
    blockTime: at("2026-12-01T00:08:00Z"),
    answer: (url) =>
      url.includes("/api/reports/") && !url.includes("/api/reports/annual/")
        ? { period: MONTH, payload: monthlyPayload({ period: MONTH, metrics: MONTH_METRICS }), receipt: { hash: MONTH_HASH, tx: "tx:month" }, expectedSigner: TREASURY }
        : null,
  },
  annual: {
    id: "2026",
    now: new Date("2027-01-02T00:00:00Z"),
    memo: annualMemo({ year: 2026, hash: YEAR_HASH }),
    blockTime: at("2027-01-01T00:09:00Z"),
    answer: (url) =>
      url.includes("/api/reports/annual/")
        ? { year: 2026, payload: annualPayload({ year: 2026, metrics: YEAR_METRICS }), receipt: { hash: YEAR_HASH, tx: "tx:year" }, expectedSigner: TREASURY }
        : null,
  },
};

// The answer of /api/pq/<kind>/<id>: one signature per published key.
const entry = (fingerprint, message, signature) => ({ key: { fingerprint }, message, signature, signedAt: "2026-12-09T01:00:00Z" });
const pqAnswer = (kind, id, signatures) => ({ kind, id, algorithm: "SLH-DSA-SHA2-128f", signatures, receipt: { tx: "tx:record" } });

async function run({ kind = "decision", signed, status = 200, memoOnChain, blockTime, now } = {}) {
  const rec = RECORDS[kind];
  const id = rec.id;
  const k = crypto.generateKeyPairSync("slh-dsa-sha2-128f");
  const raw = k.publicKey.export({ type: "spki", format: "der" });
  const testKey = {
    publicKey: raw.subarray(18).toString("base64"),
    fingerprint: crypto.createHash("sha256").update(raw.subarray(18)).digest("hex"),
  };
  const sign = (message) => crypto.sign(null, Buffer.from(message), k.privateKey).toString("base64");
  const message = `vaultbags:pq:v1:${rec.memo}`;
  const body = signed
    ? signed({ testKey, sign, kind, id, message })
    : pqAnswer(kind, id, [entry(testKey.fingerprint, message, sign(message))]);
  global.fetch = async (url, init) => {
    const u = String(url);
    if (init?.method === "POST") {
      return json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          slot: 1,
          blockTime: blockTime ?? rec.blockTime,
          meta: { err: null, logMessages: [], innerInstructions: [], preTokenBalances: [], postTokenBalances: [] },
          transaction: { message: { accountKeys: [{ pubkey: TREASURY, signer: true }], instructions: [{ program: "spl-memo", parsed: memoOnChain ?? rec.memo }] } },
        },
      });
    }
    if (u.includes("/api/pq/")) return status === 200 ? json(body) : json({ error: "No post-quantum signature" }, status);
    const answer = rec.answer(u);
    return answer ? json(answer) : json({ error: "unexpected" }, 500);
  };
  try {
    return await verifyPq(kind, id, OPTS, { testKey, now: now ?? rec.now ?? new Date("2026-12-10T00:00:00Z") });
  } finally {
    global.fetch = realFetch;
  }
}

for (const kind of Object.keys(RECORDS)) {
  test(`${kind}: a signed, stamped record verifies`, needs, async () => {
    const r = await run({ kind });
    assert.equal(r.verdict, VERDICT.VERIFIED, JSON.stringify(r.checks));
    assert.equal(exitCodeFor(r.verdict), 0);
    assert.ok(r.checks.some((c) => c.label.startsWith("SLH-DSA") && c.state === "ok"));
    assert.ok(r.checks.some((c) => c.label === "the signed memo is the one rebuilt here from the record" && c.state === "ok"));
  });

  test(`${kind}: a record whose stamp is not the signed memo fails`, needs, async () => {
    const r = await run({ kind, memoOnChain: `${RECORDS[kind].memo}0` });
    assert.equal(r.verdict, VERDICT.FAILED, JSON.stringify(r.checks));
  });
}

test("a tampered signature fails", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign, kind, id, message }) => pqAnswer(kind, id, [entry(testKey.fingerprint, message, sign("something else"))]),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("a record signed only by a key the tool does not pin is unresolved, not verified", needs, async () => {
  const r = await run({
    signed: ({ sign, kind, id, message }) => pqAnswer(kind, id, [entry(H("9"), message, sign(message))]),
  });
  assert.equal(r.verdict, VERDICT.UNRESOLVED, JSON.stringify(r.checks));
  assert.equal(exitCodeFor(r.verdict), 3);
  assert.ok(r.checks.some((c) => c.label === "signed by the key this tool pins" && c.state === "unresolved"));
});

test("beside another key's signature, the pinned key's one is the one checked", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign, kind, id, message }) =>
      pqAnswer(kind, id, [entry(H("9"), message, "AAAA"), entry(testKey.fingerprint, message, sign(message))]),
  });
  assert.equal(r.verdict, VERDICT.VERIFIED, JSON.stringify(r.checks));
});

test("a bad signature by the pinned key fails even beside a good one by another key", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign, kind, id, message }) =>
      pqAnswer(kind, id, [entry(H("9"), message, sign(message)), entry(testKey.fingerprint, message, sign("other"))]),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("two signatures by the pinned key fail: a record carries one per key", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign, kind, id, message }) =>
      pqAnswer(kind, id, [entry(testKey.fingerprint, message, sign(message)), entry(testKey.fingerprint, message, sign(message))]),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("an answer without a signatures list fails", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign, kind, id, message }) => ({ kind, id, key: { fingerprint: testKey.fingerprint }, message, signature: sign(message) }),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("an answer listing more signatures than it will read is not checked in part", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign, kind, id, message }) =>
      pqAnswer(kind, id, [entry(testKey.fingerprint, message, sign(message)), ...Array.from({ length: 8 }, () => entry(H("9"), message, "AAAA"))]),
  });
  assert.equal(r.verdict, VERDICT.UNRESOLVED);
});

test("a signature over another day's memo fails", needs, async () => {
  const other = decisionMemo({ date: "2026-12-08", weights: WEIGHTS, hash: HASH });
  const r = await run({
    signed: ({ testKey, sign, kind, id }) => pqAnswer(kind, id, [entry(testKey.fingerprint, `vaultbags:pq:v1:${other}`, sign(`vaultbags:pq:v1:${other}`))]),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
  // Refused on the message itself, before the record is asked for.
  assert.ok(r.checks.some((c) => c.label === "the signed message is this record's stamp" && c.state === "fail"), JSON.stringify(r.checks));
});

test("a valid signature over a memo the record does not imply fails", needs, async () => {
  const wrong = decisionMemo({ date: DAY, weights: WEIGHTS, hash: H("d") });
  const r = await run({
    signed: ({ testKey, sign, kind, id }) => pqAnswer(kind, id, [entry(testKey.fingerprint, `vaultbags:pq:v1:${wrong}`, sign(`vaultbags:pq:v1:${wrong}`))]),
  });
  assert.equal(r.verdict, VERDICT.FAILED);
  assert.ok(r.checks.some((c) => c.label === "the signed memo is the one rebuilt here from the record" && c.state === "fail"));
});

test("another record served fails", needs, async () => {
  const r = await run({
    signed: ({ testKey, sign, kind, message }) => pqAnswer(kind, "2026-12-08", [entry(testKey.fingerprint, message, sign(message))]),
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

test("a year's books are not settled before the year is over, whatever the signature", needs, async () => {
  const r = await run({ kind: "annual", now: new Date("2026-12-31T23:59:00Z") });
  assert.notEqual(r.verdict, VERDICT.VERIFIED);
  assert.equal(exitCodeFor(r.verdict), 3);
});

test("on a Node without SLH-DSA the check says so and does not pass", () => {
  if (available) return;
  return verifyPq("decision", DAY, OPTS).then((r) => assert.equal(r.verdict, VERDICT.UNRESOLVED));
});
