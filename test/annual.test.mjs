// verify report <YYYY>: a closed calendar year, against its receipt. The API
// and the RPC are stubbed; the memo, the hash and the landing window are the
// CLI's own (src/canonical.js, src/anchorWindow.js).
import { test } from "node:test";
import assert from "node:assert/strict";
import { annualPayload, annualMemo, sha256, canonicalStringify } from "../src/canonical.js";
import { afterYearWindow, landedInWindow } from "../src/anchorWindow.js";
import { verifyReport, latestClosedYear, exitCodeFor, VERDICT } from "../src/verify.js";
import { TREASURY } from "../src/pinned.js";

const OPTS = { version: "0.0.0" };
const realFetch = global.fetch;
const at = (iso) => Math.floor(Date.parse(iso) / 1000);
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const METRICS = {
  since: "2026-03-24",
  cycles: { executed: 3, projects: 2, totalSolLamports: "79450569278", lpSolLamports: "6703013747", rwaDistributedRaw: { gold: "435566", spyx: "295608936", usdy: "1727850084" }, otherAssetsRaw: {} },
  holderClaims: { count: 613, uniqueWallets: 79, totalValueUsd: "4655.06" },
  decisions: { frozen: 162, stampedOnChain: 159, firstDay: "2026-07-01" },
  agentEarnings: { paidCalls: 6, usdcAtomic: "1500000" },
};
const HASH = sha256(canonicalStringify(annualPayload({ year: 2026, metrics: METRICS })));
const AFTER = new Date("2027-01-02T00:00:00Z");

function txResult({ signers = [TREASURY], memos = [], blockTime }) {
  return {
    slot: 1,
    blockTime,
    meta: { err: null, logMessages: [], innerInstructions: [], preTokenBalances: [], postTokenBalances: [] },
    transaction: { message: { accountKeys: signers.map((pubkey) => ({ pubkey, signer: true })), instructions: memos.map((m) => ({ program: "spl-memo", parsed: m })) } },
  };
}

// Run verifyReport for a year against a stubbed API answer and anchor.
async function run({ year = "2026", now = AFTER, report, memo = annualMemo({ year: 2026, hash: HASH }), blockTime = at("2027-01-01T00:01:00Z"), signers } = {}) {
  const calls = [];
  global.fetch = async (url, init) => {
    calls.push(String(url));
    if (init?.method === "POST") {
      const { method } = JSON.parse(init.body);
      return json({ jsonrpc: "2.0", id: 1, result: method === "getTransaction" ? txResult({ memos: [memo], blockTime, signers }) : null });
    }
    return json(
      report ?? {
        year: 2026,
        payload: annualPayload({ year: 2026, metrics: METRICS }),
        receipt: { hash: HASH, tx: "tx:year", url: "https://solscan.io/tx/x", at: "2027-01-01T00:01:00Z" },
        expectedSigner: TREASURY,
      }
    );
  };
  try {
    return { ...(await verifyReport(year, OPTS, now)), calls };
  } finally {
    global.fetch = realFetch;
  }
}

test("the annual memo and payload have the protocol's shape", () => {
  assert.equal(annualMemo({ year: 2026, hash: "ab" }), "vaultbags:annual:v1:2026:ab");
  assert.deepEqual(Object.keys(annualPayload({ year: 2026, metrics: {} })), ["v", "kind", "year", "metrics"]);
  assert.equal(annualPayload({ year: 2026 }).kind, "annual-report");
});

test("a year's books are proof only when stamped after the year", () => {
  const w = afterYearWindow(2026);
  assert.equal(landedInWindow(at("2027-01-01T00:00:00Z"), w).state, "ok");
  assert.equal(landedInWindow(at("2026-12-31T23:59:59Z"), w).state, "fail");
  assert.equal(landedInWindow(at("2030-06-01T00:00:00Z"), w).state, "ok", "no upper bound");
  assert.equal(afterYearWindow("2026"), null);
});

test("the latest closed year is none until 2026 is over", () => {
  assert.equal(latestClosedYear(new Date("2026-12-31T23:59:59Z")), null);
  assert.equal(latestClosedYear(new Date("2027-01-01T00:00:00Z")), 2026);
  assert.equal(latestClosedYear(new Date("2028-07-01T00:00:00Z")), 2027);
});

test("a year that is not over yet is not checked, and nothing is asked", async () => {
  const r = await run({ now: new Date("2026-12-09T12:00:00Z") });
  assert.equal(r.verdict, VERDICT.NO_ANCHOR);
  assert.equal(r.calls.length, 0);
  assert.notEqual(exitCodeFor(r.verdict), 0);
});

test("a closed year whose books hash into a treasury memo stamped after it verifies", async () => {
  const r = await run();
  assert.equal(r.verdict, VERDICT.VERIFIED, JSON.stringify(r.checks));
  assert.ok(r.calls.some((u) => u.includes("/api/reports/annual/2026")));
});

test("a stamp from before the year was over fails", async () => {
  const r = await run({ blockTime: at("2026-12-31T23:00:00Z") });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("a memo that is not the one the books imply fails", async () => {
  const r = await run({ memo: annualMemo({ year: 2026, hash: "0".repeat(64) }) });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("a memo the treasury did not sign fails", async () => {
  const r = await run({ signers: ["someone-else"] });
  assert.equal(r.verdict, VERDICT.FAILED);
});

test("another year's books, or books that do not hash to their digest, fail", async () => {
  const other = await run({ report: { year: 2027, payload: annualPayload({ year: 2027, metrics: METRICS }), receipt: { hash: HASH, tx: "tx:y" } } });
  assert.equal(other.verdict, VERDICT.FAILED);
  const edited = await run({
    report: {
      year: 2026,
      payload: annualPayload({ year: 2026, metrics: { ...METRICS, holderClaims: { ...METRICS.holderClaims, totalValueUsd: "9999.99" } } }),
      receipt: { hash: HASH, tx: "tx:year" },
      expectedSigner: TREASURY,
    },
  });
  assert.equal(edited.verdict, VERDICT.FAILED);
});

test("a closed year not stamped yet has no anchor", async () => {
  const r = await run({ report: { year: 2026, payload: annualPayload({ year: 2026, metrics: METRICS }), receipt: null } });
  assert.equal(r.verdict, VERDICT.NO_ANCHOR);
});
