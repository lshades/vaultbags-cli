// The three verifications.
//
// Each returns a list of checks and a verdict. The rule they all follow: a
// verdict of "verified" requires at least one check that did NOT come from
// vaultbags.app. Recomputing over data the operator handed you proves the
// response is internally consistent, which a dishonest operator can fake
// perfectly by returning a self-consistent fabrication. The anchor read from
// Solana is what makes the check independent, so the anchor is part of the
// verdict, never a footnote beside it.
//
// When there is no anchor, the tool says exactly that instead of stretching the
// word "verified" to cover it.

import {
  sha256,
  canonicalStringify,
  hashLeaf,
  foldProof,
  buildRoot,
  decisionPayload,
  strategyPayload,
  monthlyPayload,
  annualPayload,
  claimsMemo,
  decisionMemo,
  strategyMemo,
  monthlyMemo,
  annualMemo,
} from "./canonical.js";
import {
  apiGet,
  apiGetTerms,
  getTransaction,
  getSignatureStatuses,
  getMintPrograms,
  getOwnerBalances,
  formatUnits,
  programInstructions,
  redact,
} from "./io.js";
import { decodeReceipt, verifyReceiptSignature, checkReceiptClaims, checkDelivery } from "./receipt.js";
import { TREASURY, DAMM_V2_PROGRAM, PQ_FINGERPRINT } from "./pinned.js";
import { pinnedKeyConsistent, pqVerifierAvailable, memoOfPqMessage, memoNamesRecord, verifyPqSignature, verifyWithKey } from "./pq.js";
import { sameDayWindow, afterDayWindow, afterMonthWindow, afterYearWindow, landedInWindow } from "./anchorWindow.js";

export const VERDICT = {
  VERIFIED: "verified",
  FAILED: "failed",
  NO_ANCHOR: "no-anchor",
  UNRESOLVED: "unresolved",
  // What public data supports was checked and held; something else was outside
  // what public data can prove. Deliberately not "verified": stretching that
  // word to cover an unproven remainder is how a verifier stops meaning
  // anything.
  PARTIAL: "partial",
};

// Exit codes, one rule for every verify command:
//   0  verified against the chain
//   1  failed: the chain, or the records themselves, contradict the claim
//   2  usage error, or a refused argument (decided before any verdict exists)
//   3  not settled either way: not anchored yet, partly verified, or a read
//      that could not be completed
// Only 0 means verified. Not-yet-anchored and partly-verified used to exit 0
// too, which let a script that trusts the exit code treat "nothing on-chain to
// check against" as a pass, the exact confusion the verdict words exist to
// prevent.
export function exitCodeFor(verdict) {
  if (verdict === VERDICT.VERIFIED) return 0;
  if (verdict === VERDICT.FAILED) return 1;
  return 3;
}

const check = (label, state, detail) => ({ label, state, detail: detail || null });

// How much work a remote answer is allowed to ask of your machine.
//
// Every one of these commands is handed a list by the side being checked and
// then does a piece of work per entry: a balance read per wallet, a status
// lookup per signature, a round trip per transaction, a hash per leaf. That is
// the right shape for a verifier, and it means the list decides the workload.
// While the endpoint is honest the lists are small: about a dozen wallets, a
// few hundred signatures. As an open-ended promise it is something else, since
// a compromised endpoint could answer with a hundred thousand entries and turn
// a verification into a long, quiet hammering of whichever node you pointed
// this at, on your bandwidth and your rate limit.
//
// So each list has a ceiling, an order of magnitude above anything real, and
// what happens at the ceiling is the part that matters: the list is NOT trimmed
// to fit. A partial pass prints exactly like a full one, and the entry left out
// is the one a forger would pick. It stops and says the answer was bigger than
// it will read, which is the only response that stays true.
const LIMITS = {
  wallets: 200, // one balance read per wallet, per token program
  signatures: 5000, // status lookups, sent 200 at a time
  txReads: 500, // one round trip each, so the tightest of them
  leaves: 100000, // hashed in memory rather than fetched, but still not endless
  jwksKeys: 20, // an issuer rotating keys publishes two or three, not hundreds
  pqSignatures: 8, // one per published key; a rotation leaves two, not dozens
};

const tooLarge = (what, n, cap) => ({
  verdict: VERDICT.UNRESOLVED,
  checks: [
    check(
      `the answer names ${n} ${what}, more than this command will read (${cap})`,
      "unresolved",
      "it is not checked in part: a partial pass over an answer that size would report as though it covered all of it"
    ),
  ],
});

// "0.00292100" -> "0.002921", and "1.000" -> "1". Display only.
const trimZeros = (s) => (s.includes(".") ? s.replace(/(\.\d*?)0+$/, "$1").replace(/\.$/, "") : s);

// Shared: read the anchoring transaction from Solana and decide from it alone.
//
// Three things, none of them taken from the API: the transaction succeeded, the
// treasury signed it (pinned in src/pinned.js, because a memo is free text any
// wallet can write and the accused does not get to name the author), and it
// carries exactly the memo the record implies, rebuilt here from what was
// recomputed. The API may say which signer it expects; if that disagrees with
// the pinned one, the API is contradicting the tool, and that is a failure.
// And it landed at the time (src/anchorWindow): the right memo stamped later is
// a backfill, which is exactly what an anchor exists to rule out.
async function checkAnchor(checks, { receiptTx, expectedMemo, apiSigner, window }) {
  let tx;
  try {
    tx = await getTransaction(receiptTx);
  } catch (e) {
    checks.push(check("anchor read from Solana", "unresolved", e.message));
    return VERDICT.UNRESOLVED;
  }
  if (!tx) {
    checks.push(
      check("anchor read from Solana", "unresolved", "this RPC does not have that transaction; try another with VB_RPC")
    );
    return VERDICT.UNRESOLVED;
  }
  if (tx.failed) {
    checks.push(check("anchor transaction succeeded", "fail", "it reverted on-chain"));
    return VERDICT.FAILED;
  }

  if (apiSigner && apiSigner !== TREASURY) {
    checks.push(check("the API names the treasury this tool pins", "fail", `it names ${apiSigner}`));
    return VERDICT.FAILED;
  }
  const signerOk = tx.signers.includes(TREASURY);
  checks.push(
    check(
      "signed by the treasury (pinned in this tool, not read from the API)",
      signerOk ? "ok" : "fail",
      signerOk ? TREASURY : `signed by ${tx.signers.join(", ") || "nobody readable"}`
    )
  );
  if (!signerOk) return VERDICT.FAILED;

  const memoOk = tx.memos.includes(expectedMemo);
  checks.push(
    check(
      "the on-chain memo is exactly the one recomputed here",
      memoOk ? "ok" : "fail",
      memoOk ? expectedMemo : `expected ${expectedMemo}; the chain carries ${tx.memos.join(" | ") || "no memo"}`
    )
  );
  if (!memoOk) return VERDICT.FAILED;

  const landed = landedInWindow(tx.blockTime, window);
  checks.push(check("stamped at the time, not backfilled later", landed.state, landed.detail));
  return landed.state === "ok" ? VERDICT.VERIFIED : landed.state === "fail" ? VERDICT.FAILED : VERDICT.UNRESOLVED;
}

// Hashing a published record throws on a malformed amount. That is the record
// failing to be what it claims, so it is reported as a failed check instead of
// ending the command with a stack trace.
function tryHash(fn) {
  try {
    return { ok: true, value: fn() };
  } catch (e) {
    return { ok: false, reason: e?.message || String(e) };
  }
}

// ---------------------------------------------------------------------------

export async function verifyClaim(tx, opts) {
  const checks = [];
  const claim = await apiGet(`/api/proof/claim/${encodeURIComponent(tx)}`, opts);
  if (claim?.error || claim?.found === false) {
    return { verdict: VERDICT.FAILED, checks: [check("claim is on record", "fail", claim?.error || claim?.note)] };
  }

  // The record must be the one asked about. A proof for some OTHER payout folds
  // to the same root just as well, so without this an endpoint could answer any
  // signature with any valid claim and every check below would pass.
  const leafTx = claim?.leaf?.tx;
  const sameClaim = typeof leafTx === "string" && leafTx === tx;
  checks.push(
    check(
      "the record returned is the claim asked about",
      sameClaim ? "ok" : "fail",
      sameClaim ? null : `it describes ${leafTx ? redact(leafTx) : "no transaction"}`
    )
  );
  if (!sameClaim) return { verdict: VERDICT.FAILED, checks };

  const leafHash = tryHash(() => hashLeaf(claim.leaf));
  const folded = leafHash.ok ? tryHash(() => foldProof(claim.leaf, claim.proof)) : leafHash;
  if (!folded.ok) {
    checks.push(check("your claim's record is well-formed", "fail", folded.reason));
    return { verdict: VERDICT.FAILED, checks };
  }
  const proofOk = folded.value === claim.root;
  checks.push(check("your claim's proof folds to the day's root", proofOk ? "ok" : "fail", proofOk ? null : folded.value));

  // Rebuilding the whole day from the published set is what catches a claim
  // that was quietly dropped from the tree rather than altered inside it.
  const day = await apiGet(`/api/proof/claims/${encodeURIComponent(claim.period)}`, opts);
  const dayLeaves = day.leaves || [];
  if (dayLeaves.length > LIMITS.leaves) return tooLarge("claims", dayLeaves.length, LIMITS.leaves);
  if (day?.period !== claim.period) {
    checks.push(check("the day's claims are the day the claim names", "fail", `asked for ${claim.period}, got ${day?.period}`));
    return { verdict: VERDICT.FAILED, checks };
  }
  const rebuiltRes = tryHash(() => buildRoot(dayLeaves));
  if (!rebuiltRes.ok) {
    checks.push(check("the day's published claims are well-formed", "fail", rebuiltRes.reason));
    return { verdict: VERDICT.FAILED, checks };
  }
  const rebuilt = rebuiltRes.value;
  const rootOk = rebuilt != null && rebuilt === claim.root;
  checks.push(
    check(
      `the whole day's root, rebuilt here from ${dayLeaves.length === 1 ? "its only claim" : `all ${dayLeaves.length} claims`}`,
      rootOk ? "ok" : "fail",
      rootOk ? null : rebuilt
    )
  );
  // Asked directly rather than inferred from the two checks above, so the line
  // a reader looks for is there to find.
  const inDay = dayLeaves.some((l) => tryHash(() => hashLeaf(l)).value === leafHash.value);
  checks.push(check("your claim is one of that day's published claims", inDay ? "ok" : "fail"));
  const recordsOk = proofOk && rootOk && inDay;

  if (!claim.stamped || !claim.receiptTx) {
    checks.push(check("anchor on-chain", "pending", "this day is not stamped yet; it stamps on the next daily cycle"));
    return { verdict: recordsOk ? VERDICT.NO_ANCHOR : VERDICT.FAILED, checks, extra: { period: claim.period, leaf: claim.leaf } };
  }

  // The memo carries the day, the number of claims and the root, all three
  // rebuilt here: the right root stamped under another day or count is a
  // different statement.
  const anchor = await checkAnchor(checks, {
    receiptTx: claim.receiptTx,
    expectedMemo: claimsMemo({ period: claim.period, count: dayLeaves.length, root: rebuilt }),
    apiSigner: claim.expectedSigner || null,
    window: afterDayWindow(claim.period),
  });
  const verdict = recordsOk ? anchor : VERDICT.FAILED;
  return { verdict, checks, extra: { period: claim.period, receiptTx: claim.receiptTx, leaf: claim.leaf } };
}

export async function verifyAllocation(date, opts) {
  const checks = [];
  const d = await apiGet(`/api/proof/decision/${encodeURIComponent(date)}`, opts);
  if (d?.error) {
    return { verdict: VERDICT.FAILED, checks: [check("decision is on record", "fail", d.error)] };
  }
  // Another day's decision is just as well anchored, so an answer for the
  // wrong day would pass every check below.
  if (d?.date !== date) {
    return {
      verdict: VERDICT.FAILED,
      checks: [check("the decision returned is for the day asked about", "fail", `asked for ${date}, got ${d?.date}`)],
    };
  }

  const localHash = sha256(canonicalStringify(decisionPayload(d)));
  if (!d.stamped) {
    checks.push(check("decision is on record", "ok", `${d.date}: gold ${d.weights.gold}% / SPYx ${d.weights.spyx}% / USDY ${d.weights.usdy}%`));
    checks.push(check("anchor on-chain", "pending", "this day predates on-chain stamping, so there is nothing independent to check"));
    return { verdict: VERDICT.NO_ANCHOR, checks, extra: { date: d.date, localHash } };
  }

  const selfOk = localHash === d.storedHash;
  checks.push(
    check("the published decision hashes to the published digest", selfOk ? "ok" : "fail", selfOk ? null : localHash)
  );

  const memo = decisionMemo({ date: d.date, weights: d.weights, hash: localHash });
  const anchor = await checkAnchor(checks, {
    receiptTx: d.receiptTx,
    expectedMemo: memo,
    apiSigner: d.expectedSigner,
    window: sameDayWindow(d.date),
  });
  return {
    verdict: selfOk ? anchor : VERDICT.FAILED,
    checks,
    extra: { date: d.date, weights: d.weights, receiptTx: d.receiptTx, memo },
  };
}

// One vault strategy's daily pick against its own on-chain receipt. Same
// discipline as verifyAllocation: the payload is rebuilt here from the named
// stored fields (raw signed selection, per-mint weights and convictions),
// hashed by the published rules, and the memo is read from Solana. `id` is a
// preset name (classic, growth, hard-money, income) or the 64-hex strategy key.
export async function verifyStrategy(id, date, opts) {
  const checks = [];
  const d = await apiGet(
    `/api/proof/strategy/${encodeURIComponent(date)}/${encodeURIComponent(id)}`,
    opts
  );
  if (d?.error) {
    return { verdict: VERDICT.FAILED, checks: [check("strategy decision is on record", "fail", d.error)] };
  }
  // The day and the strategy must be the ones asked about: another strategy's
  // pick, or another day's, is just as well anchored.
  const byKey = /^[0-9a-f]{64}$/.test(id);
  const sameStrategy = byKey ? d?.strategyKey === id : d?.presetId === id;
  if (d?.date !== date || !sameStrategy) {
    return {
      verdict: VERDICT.FAILED,
      checks: [
        check(
          "the decision returned is for the strategy and day asked about",
          "fail",
          `asked for ${id} on ${date}, got ${(byKey ? d?.strategyKey : d?.presetId) ?? "none"} on ${d?.date}`
        ),
      ],
    };
  }

  const localHash = sha256(canonicalStringify(strategyPayload(d)));
  const label = d.presetId ? d.presetId : `${(d.strategyKey || "").slice(0, 12)}…`;
  const weightsLine = Object.entries(d.weights || {})
    .map(([mint, pct]) => `${mint.slice(0, 4)}… ${pct}%`)
    .join(" / ");
  if (!d.stamped) {
    checks.push(check("strategy decision is on record", "ok", `${d.date} ${label}: ${weightsLine}`));
    checks.push(
      check("anchor on-chain", "pending", "this decision is not stamped yet, so there is nothing independent to check")
    );
    return { verdict: VERDICT.NO_ANCHOR, checks, extra: { date: d.date, strategyKey: d.strategyKey, localHash } };
  }

  const selfOk = localHash === d.storedHash;
  checks.push(
    check("the published decision hashes to the published digest", selfOk ? "ok" : "fail", selfOk ? null : localHash)
  );

  const memo = strategyMemo({ date: d.date, strategyKey: d.strategyKey, hash: localHash });
  const anchor = await checkAnchor(checks, {
    receiptTx: d.receiptTx,
    expectedMemo: memo,
    apiSigner: d.expectedSigner,
    window: sameDayWindow(d.date),
  });
  return {
    verdict: selfOk ? anchor : VERDICT.FAILED,
    checks,
    extra: { date: d.date, strategyKey: d.strategyKey, presetId: d.presetId || null, receiptTx: d.receiptTx, memo },
  };
}

// Does the vault actually hold what it says it holds?
//
// The other verifications check hashes. This one checks balances: it adds up
// every reserve wallet on Solana and compares the sum with the published total.
//
// Getting the SET of wallets right is the whole difficulty. The headline spans
// every project running on the protocol, not only $VAULT, so checking $VAULT's
// wallets alone finds a shortfall that is not one. A first version did exactly
// that and reported a healthy vault as FAILED, which is the worst thing a
// verification tool can do. The full set is public: the reserve pools and
// supporting wallets come from the proof endpoint, and every project's claim,
// lock and LP wallets come from the projects directory.

// Tolerance for reads taken at different instants: a claim or a distribution can
// land between the API read and the chain read. Small on purpose, so a real
// shortfall stays a shortfall.
const RESERVE_TOLERANCE = 0.01; // 1%

// Every wallet that can hold reserve assets, taken from the custody map that
// the proof endpoint already publishes.
//
// One source, and it has to be this one. An earlier version supplemented it
// from the public projects directory, which lists only projects that have been
// active RECENTLY and hides the quiet ones. The headline total counts every
// integrated project, so checking it against a set that had the quiet ones
// removed left a residual that could never be explained, and the flagship check
// reported UNRESOLVED on a vault that was perfectly fine. The custody map draws
// from the same set as the total it is being compared against, which is the
// only way the two can ever reconcile.
function reserveWallets(proof) {
  const custody = proof?.custody;
  if (!custody) return { wallets: [], complete: false };

  const seen = new Set();
  const out = [];
  const add = (address, role) => {
    if (!address || seen.has(address)) return;
    seen.add(address);
    out.push({ address, role });
  };

  for (const p of custody.vault?.reservePools || []) add(p.address, p.role || "reserve");
  for (const p of custody.vault?.supporting || []) add(p.address, p.role || "supporting");
  // Independent tokens whose creators integrated the protocol. Their holdings
  // are part of the published total, so they are part of what gets checked.
  for (const project of custody.external || []) {
    for (const w of project.wallets || []) add(w.address, `${project.ticker || "project"}:${w.role || "wallet"}`);
  }

  return { wallets: out, complete: true };
}

export async function verifyReserves(opts) {
  const checks = [];
  const d = await apiGet("/api/agent/proof-of-reserves", opts);
  const reserves = d?.reserves || [];
  const { wallets, complete } = reserveWallets(d);

  if (!reserves.length || !wallets.length) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [check("reserves are published", "unresolved", "nothing to verify in the response")],
    };
  }

  if (wallets.length > LIMITS.wallets) return tooLarge("reserve wallets", wallets.length, LIMITS.wallets);
  checks.push(
    check(
      `${wallets.length} reserve wallets across the protocol, read directly from Solana`,
      complete ? "ok" : "unresolved",
      complete ? null : "the custody map was missing, so this wallet set may be incomplete"
    )
  );

  let unresolved = !complete;
  let failed = false;

  // Read each wallet once per token program instead of once per asset. The
  // public endpoint throttles this call per method, and the wallet-by-asset
  // version asked often enough to throttle itself, which surfaced as a healthy
  // vault reporting balances it "could not read".
  const mints = reserves.map((r) => r.mint);
  const programs = await getMintPrograms(mints);
  const onChainByMint = new Map();
  const unreadMints = new Set();
  let anyThrottled = false;

  if (!programs) {
    // Without knowing which program owns each mint there is nothing honest to
    // report: guessing one would read zero for everything under the other.
    for (const m of mints) unreadMints.add(m);
  } else {
    for (const w of wallets) {
      for (const programId of new Set(programs.values())) {
        const { totals, throttled } = await getOwnerBalances(w.address, programId);
        if (!totals) {
          // Only the assets this read covered are unknown. The rest stay
          // answerable, so one refused request does not blank the report.
          if (throttled) anyThrottled = true;
          for (const m of mints) if (programs.get(m) === programId) unreadMints.add(m);
          continue;
        }
        for (const m of mints) {
          if (programs.get(m) !== programId) continue;
          const held = totals.get(m);
          if (!held) continue;
          const prev = onChainByMint.get(m);
          onChainByMint.set(m, {
            raw: (prev?.raw ?? 0n) + held.raw,
            display:
              (prev && prev.display === null) || held.display === null ? null : (prev?.display ?? 0n) + held.display,
            decimals: prev?.decimals ?? held.decimals,
          });
        }
      }
    }
  }

  for (const r of reserves) {
    if (unreadMints.has(r.mint)) {
      unresolved = true;
      // Being rate limited is a fact about the endpoint, not about the vault,
      // and saying which one it was is the difference between "wait a moment"
      // and "something is wrong here".
      checks.push(
        check(
          `${r.name}: balance could not be read from this RPC`,
          "unresolved",
          anyThrottled ? "the endpoint is rate limiting; wait a moment or set VB_RPC to your own" : null
        )
      );
      continue;
    }
    // Shown as the exact amount the chain holds, and compared as a number.
    // The comparison is a tolerance test, so a float is fine there; the printed
    // figure is what a reader will check by hand, so it is not.
    //
    // Stored units on both sides (see getOwnerBalances). Where a wallet would
    // display more, because the token applies a growing multiplier over what it
    // stores, that is said, so the reader who opens a wallet and sees a larger
    // figure knows why rather than suspecting one of the two numbers.
    const held = onChainByMint.get(r.mint);
    const shown = held ? formatUnits(held.raw, held.decimals ?? r.decimals) : "0";
    const onChain = Number(shown);
    const displayNote =
      held && held.display != null && held.display !== held.raw
        ? `stored units; a wallet displays ${formatUnits(held.display, held.decimals ?? r.decimals)} for the same holding, because this token applies a multiplier over what it stores`
        : null;

    const published = Number(r.balance) || 0;
    const gap = onChain - published;
    // Trimmed to the asset's own precision. A difference reported as
    // 0.002921410000000013 invites the reader to chase digits that only exist
    // because two floats were subtracted.
    const gapShown = trimZeros(Math.abs(gap).toFixed(held?.decimals ?? r.decimals ?? 9));
    const within = published === 0 ? onChain === 0 : Math.abs(gap) / published <= RESERVE_TOLERANCE;

    if (within || gap > 0) {
      // At or above the headline: nothing is being overstated, which is the
      // claim that matters. Holding more is not an alarm; assets arrive
      // continuously and a headline is a moment in time.
      //
      // When the two numbers differ, say why this still passed. A verification
      // tool that prints two different figures and calls them ok is asking the
      // reader to work out the rule for themselves, and a reader who cannot see
      // the rule cannot tell a tolerated gap from an unnoticed one. Identical
      // figures need no explanation and get none.
      const matches = gapShown === "0";
      const note = matches
        ? null
        : gap > 0
          ? `holding ${gapShown} more than the headline`
          : `short by ${gapShown}, inside the ${(RESERVE_TOLERANCE * 100).toFixed(0)}% tolerance`;
      const detail = [note, displayNote].filter(Boolean).join("; ") || null;
      checks.push(check(`${r.name}: ${shown} on-chain against ${published} published`, "ok", detail));
      continue;
    }

    // Short of the headline, against the full published wallet set. There is no
    // longer a category of holder that public data cannot reach, so this is a
    // finding rather than a caveat.
    failed = true;
    checks.push(
      check(
        `${r.name}: ${shown} on-chain against ${published} published`,
        "fail",
        [`short by ${gapShown}, past the ${(RESERVE_TOLERANCE * 100).toFixed(0)}% tolerance`, displayNote]
          .filter(Boolean)
          .join("; ")
      )
    );
  }

  // The moment the published figures describe. Comparing two chain reads without
  // it is comparing two unnamed instants, which is how a few seconds of drift
  // and a real gap end up looking the same. With it, a difference has somewhere
  // to come from.
  if (Number.isFinite(Number(d.slot))) {
    checks.push(
      check(
        `published figures read at slot ${d.slot}${Number.isFinite(Number(d.accountsRead)) ? ` across ${d.accountsRead} accounts` : ""}`,
        "ok",
        "this reading is later, so small differences above are the chain moving on"
      )
    );
  }

  if (failed) return { verdict: VERDICT.FAILED, checks };
  if (unresolved) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks,
      hint: anyThrottled || unreadMints.size
        ? "The endpoint would not answer every read. Wait a moment, or point VB_RPC at your own."
        : "The custody map did not arrive in full, so the wallet set checked may be incomplete.",
    };
  }
  return { verdict: VERDICT.VERIFIED, checks };
}

// `period` is a month (its first day, YYYY-MM-01) or a calendar year (YYYY).
export async function verifyReport(period, opts, now = new Date()) {
  if (/^\d{4}$/.test(period)) return verifyYearReport(Number(period), opts, now);
  const checks = [];
  const r = await apiGet(`/api/reports/${encodeURIComponent(period)}`, opts);
  if (r?.error) {
    return { verdict: VERDICT.FAILED, checks: [check("report is on record", "fail", r.error)] };
  }
  // Another month's books are just as well anchored.
  if (r?.period !== period) {
    return {
      verdict: VERDICT.FAILED,
      checks: [check("the report returned is for the month asked about", "fail", `asked for ${period}, got ${r?.period}`)],
    };
  }

  // Rebuilt from the named fields rather than hashing the object as received,
  // so a payload padded with an extra key gains nothing. The metrics are taken
  // out of the published payload and the envelope is rebuilt around them here.
  const monthPeriod = period;
  const localHash = sha256(
    canonicalStringify(monthlyPayload({ period: monthPeriod, metrics: r.payload?.metrics ?? null }))
  );
  const storedHash = r.receipt?.hash ?? null;
  const receiptTx = r.receipt?.tx ?? null;

  if (!storedHash || !receiptTx) {
    checks.push(check("books are closed for that month", "ok", monthPeriod));
    checks.push(check("anchor on-chain", "pending", "this month is not stamped yet"));
    return { verdict: VERDICT.NO_ANCHOR, checks, extra: { period: monthPeriod, localHash } };
  }

  const selfOk = localHash === storedHash;
  checks.push(check("the published books hash to the published digest", selfOk ? "ok" : "fail", selfOk ? null : localHash));

  const memo = monthlyMemo({ period: monthPeriod, hash: localHash });
  const anchor = await checkAnchor(checks, {
    receiptTx,
    expectedMemo: memo,
    apiSigner: r.expectedSigner ?? null,
    window: afterMonthWindow(monthPeriod),
  });
  return { verdict: selfOk ? anchor : VERDICT.FAILED, checks, extra: { period: monthPeriod, memo } };
}


// A closed calendar year, held to the same rules as a month: the books are
// rebuilt here from the published metrics, hashed, and the hash must be in a
// memo the treasury signed after the year was over. A year that is not over
// yet has no books to check, which is said as such and asks nothing remote.
async function verifyYearReport(year, opts, now) {
  const checks = [];
  if (now.getTime() < Date.UTC(year + 1, 0, 1)) {
    checks.push(check("books are closed for that year", "pending", `${year} is not over yet; its books close on ${year + 1}-01-01 and are stamped after`));
    return { verdict: VERDICT.NO_ANCHOR, checks, extra: { year } };
  }
  const r = await apiGet(`/api/reports/annual/${year}`, opts);
  if (r?.error) {
    return { verdict: VERDICT.FAILED, checks: [check("report is on record", "fail", r.error)] };
  }
  // Another year's books are just as well anchored.
  if (r?.year !== year) {
    return {
      verdict: VERDICT.FAILED,
      checks: [check("the report returned is for the year asked about", "fail", `asked for ${year}, got ${r?.year}`)],
    };
  }
  // Rebuilt from the named fields, like a month: a payload padded with an
  // extra key gains nothing.
  const localHash = sha256(canonicalStringify(annualPayload({ year, metrics: r.payload?.metrics ?? null })));
  const storedHash = r.receipt?.hash ?? null;
  const receiptTx = r.receipt?.tx ?? null;
  if (!storedHash || !receiptTx) {
    checks.push(check("books are closed for that year", "ok", String(year)));
    checks.push(check("anchor on-chain", "pending", "this year is not stamped yet"));
    return { verdict: VERDICT.NO_ANCHOR, checks, extra: { year, localHash } };
  }
  const selfOk = localHash === storedHash;
  checks.push(check("the published books hash to the published digest", selfOk ? "ok" : "fail", selfOk ? null : localHash));
  const memo = annualMemo({ year, hash: localHash });
  const anchor = await checkAnchor(checks, {
    receiptTx,
    expectedMemo: memo,
    apiSigner: r.expectedSigner ?? null,
    window: afterYearWindow(year),
  });
  return { verdict: selfOk ? anchor : VERDICT.FAILED, checks, extra: { year, memo } };
}

// Did a day's payouts actually land? Asked of YOUR node, not of the protocol.
//
// `verify claim` proves one payout is inside the day's anchored root, and
// `verify allocation` proves a decision matches its receipt. Neither asks the
// question a holder actually cares about: did the transfer go through. A payout
// can sit in a perfectly valid Merkle tree and still name a transaction the
// chain rejected, and no proof in this tool would notice.
//
// So this takes the day's published claim set, pulls the signature out of each
// record, and asks the chain for the status of every one. The protocol reports
// its own count at /api/agent/payout-integrity; this deliberately does not use
// it, because a verifier that accepts the answer it was sent has verified
// nothing. Point VB_RPC at your own node and not one byte of the verdict comes
// from us.
//
// A signature the node does not carry is UNRESOLVED, never a failure. Nodes
// prune history, and reporting "your payout failed" because a node forgot it
// would be the worst kind of false alarm this tool could raise.
export async function verifyPayouts(period, opts) {
  const checks = [];

  let day;
  if (period) {
    day = await apiGet(`/api/proof/claims/${encodeURIComponent(period)}`, opts);
  } else {
    const idx = await apiGet("/api/proof/claims", opts);
    const latest = (idx?.roots || [])[0];
    if (!latest?.period) {
      return {
        verdict: VERDICT.UNRESOLVED,
        checks: [check("a published day exists", "unresolved", "no periods are published yet")],
      };
    }
    day = await apiGet(`/api/proof/claims/${encodeURIComponent(latest.period)}`, opts);
  }

  const leaves = day?.leaves || [];
  const signatures = leaves.map((l) => l?.tx).filter((t) => typeof t === "string" && t.length > 0);

  if (leaves.length > LIMITS.signatures) return tooLarge("payouts", leaves.length, LIMITS.signatures);

  if (!leaves.length) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [check(`day ${day?.period || period}: payouts to check`, "unresolved", "no payouts are published for that day")],
    };
  }
  if (signatures.length !== leaves.length) {
    checks.push(
      check(
        `${leaves.length - signatures.length} of ${leaves.length} records carry no transaction`,
        "unresolved",
        "a record with no signature cannot be checked against anything"
      )
    );
  }

  let statuses;
  try {
    statuses = await getSignatureStatuses(signatures);
  } catch (err) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [check("the chain answered", "unresolved", err?.message || String(err))],
    };
  }

  const failed = statuses.filter((st) => st.known && st.failed).length;
  const unknown = statuses.filter((st) => !st.known).length;
  const landed = statuses.length - failed - unknown;

  checks.push(
    check(
      `day ${day.period}: ${landed} of ${signatures.length} payouts confirmed by the chain`,
      failed > 0 ? "fail" : unknown > 0 ? "unresolved" : "ok",
      failed > 0 ? `${failed} recorded as paid but rejected on-chain` : null
    )
  );
  if (unknown > 0) {
    checks.push(
      check(
        `${unknown} not carried by this node`,
        "unresolved",
        "the node has pruned them from its history; this says nothing about the payout"
      )
    );
  }

  const incomplete = signatures.length !== leaves.length;
  const verdict =
    failed > 0
      ? VERDICT.FAILED
      : unknown > 0 || incomplete
        ? VERDICT.UNRESOLVED
        : VERDICT.VERIFIED;

  return { verdict, checks };
}

// The protocol's own liquidity, checked against the chain.
//
// The claim being tested is the one that matters most to anyone deciding
// whether to touch a token: that the liquidity cannot be pulled. Three separate
// things are asked of the chain, and none of them is taken from the API:
//
//   1. every deposit the record names really happened and was accepted
//   2. every lock the record names really RAN, by reading the instruction the
//      transaction executed rather than settling for its existence
//   3. those transactions are signed by the wallet the record says built it
//
// What is NOT proven here is stated rather than glossed: whether the position
// holds withdrawable liquidity RIGHT NOW is a live account read that needs the
// pool program's account layout, which this tool does not carry. That figure is
// reported as the API's, labelled as such, and the verdict is PARTIAL when the
// rest holds. A verifier that quietly folded someone else's assertion into its
// own verdict would be worth less than no verifier.
//
// Lock instructions are read in full, not sampled: a sampled check would let
// exactly the unchecked one be the fabricated one. And a lock counts only when
// the pool program itself logged it (src/io.js programInstructions): the name
// is plain text any program or memo can print, so matching it anywhere in the
// logs would accept a transaction that merely said the words.
const LOCK_INSTRUCTION = "PermanentLockPosition";


export async function verifyLiquidity(opts) {
  const checks = [];

  let record;
  try {
    record = await apiGet("/api/liquidity", opts);
  } catch (err) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [check("the liquidity record could be read", "unresolved", err?.message || String(err))],
    };
  }

  if (!record?.available) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [
        check(
          "a complete liquidity record is published",
          "unresolved",
          "the record is rebuilt from the chain and could not be assembled right now; no partial version is served"
        ),
      ],
    };
  }

  const deposits = Array.isArray(record.deposits) ? record.deposits : [];
  const wallet = typeof record.wallet === "string" ? record.wallet : null;

  if (!deposits.length) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [check("deposits to check", "unresolved", "the record names none")],
    };
  }

  // A record that walked only part of the wallet's history describes part of the
  // story, and a total over part of a history reads as a total.
  if (record.complete === false) {
    checks.push(
      check(
        "the record covers the whole history",
        "unresolved",
        "the walk behind it hit its page ceiling, so what follows is a floor rather than a total"
      )
    );
  }

  const addSigs = deposits.map((d) => d?.addTx).filter((t) => typeof t === "string" && t);
  const lockSigs = [...new Set(deposits.map((d) => d?.lockTx).filter((t) => typeof t === "string" && t))];

  const totalSigs = addSigs.length + lockSigs.length;
  if (totalSigs > LIMITS.signatures) return tooLarge("transactions", totalSigs, LIMITS.signatures);
  if (lockSigs.length > LIMITS.txReads) return tooLarge("locks to read", lockSigs.length, LIMITS.txReads);

  let statuses;
  try {
    statuses = await getSignatureStatuses([...addSigs, ...lockSigs]);
  } catch (err) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [check("the chain answered", "unresolved", err?.message || String(err))],
    };
  }

  const failed = statuses.filter((st) => st.known && st.failed).length;
  const unknown = statuses.filter((st) => !st.known).length;
  const landed = statuses.length - failed - unknown;

  checks.push(
    check(
      `${landed} of ${statuses.length} liquidity transactions confirmed by the chain`,
      failed > 0 ? "fail" : unknown > 0 ? "unresolved" : "ok",
      failed > 0 ? `${failed} named by the record but rejected on-chain` : null
    )
  );
  if (unknown > 0) {
    checks.push(
      check(
        `${unknown} not carried by this node`,
        "unresolved",
        "the node has pruned them from its history; this says nothing about the deposit"
      )
    );
  }

  // Existing is not the same as having run. Read what each lock transaction
  // actually executed.
  let locksRan = 0;
  let locksNotRun = 0;
  let lockSignerOk = true;
  let lockReadFailed = 0;
  for (const sig of lockSigs) {
    let tx;
    try {
      tx = await getTransaction(sig);
    } catch {
      lockReadFailed += 1;
      continue;
    }
    if (!tx) {
      lockReadFailed += 1;
      continue;
    }
    const ran = programInstructions(tx.logs, DAMM_V2_PROGRAM);
    if (ran.names.includes(LOCK_INSTRUCTION)) locksRan += 1;
    else if (!ran.readable) lockReadFailed += 1; // a cut log is "could not tell", not "did not run"
    else locksNotRun += 1;
    if (wallet && !(tx.signers || []).includes(wallet)) lockSignerOk = false;
  }

  if (lockSigs.length) {
    // One lock proven not to have run is a failure even when another could not
    // be read: the unreadable one cannot make the proven one true.
    const detail = [
      locksNotRun > 0 ? `${locksNotRun} ran without the pool program making the position permanent` : null,
      lockReadFailed > 0 ? `${lockReadFailed} could not be read from this node` : null,
    ].filter(Boolean);
    checks.push(
      check(
        `${locksRan} of ${lockSigs.length} lock transactions had the pool program run ${LOCK_INSTRUCTION}`,
        locksRan === lockSigs.length ? "ok" : locksNotRun > 0 ? "fail" : "unresolved",
        detail.length ? detail.join("; ") : null
      )
    );
    if (wallet) {
      checks.push(
        check(
          `every lock was signed by ${wallet.slice(0, 6)}...${wallet.slice(-4)}`,
          lockSignerOk ? "ok" : "fail",
          lockSignerOk ? null : "a lock the record attributes to that wallet was signed by someone else"
        )
      );
    }
  }

  // Reported, never folded into the verdict: this one is the API's word. The API
  // states when it read the position (positionReadAt), so that age is quoted
  // rather than implied; older deployments without the field say nothing.
  const allLocked = record?.lock?.allLocked;
  const unlocked = record?.lock?.unlockedLiquidity;
  const positionReadAt = typeof record?.positionReadAt === "string" ? record.positionReadAt : null;
  checks.push(
    check(
      allLocked === true
        ? "the position reports no withdrawable liquidity"
        : "the position's current lock state",
      "note",
      allLocked === true
        ? `unlocked liquidity ${unlocked ?? "0"}, as the API read it from the pool position${
            positionReadAt ? ` at ${positionReadAt}` : ""
          }; not re-derived here`
        : "not asserted by this run"
    )
  );

  const anythingUnresolved =
    unknown > 0 || lockReadFailed > 0 || record.complete === false || addSigs.length !== deposits.length;

  const verdict =
    failed > 0 || !lockSignerOk || locksNotRun > 0
      ? VERDICT.FAILED
      : anythingUnresolved
        ? VERDICT.UNRESOLVED
        : // Everything public data can prove held. What it cannot prove is named
          // above rather than counted as proven.
          VERDICT.PARTIAL;

  return { verdict, checks };
}

// The most recent stamped day of claims, verified end to end without needing a
// transaction signature in hand: rebuild the day's root from the published
// leaves, compare it with the stamped one, then check the anchor and who
// signed it. This is what lets `verify all` cover the claim ledger.
export async function verifyLatestDay(opts) {
  const checks = [];
  const idx = await apiGet("/api/proof/claims", opts);
  const latest = (idx?.roots || [])[0];
  if (!latest?.period) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [check("a stamped day exists", "unresolved", "no stamped periods are published yet")],
    };
  }

  return verifyDay(latest.period, opts, checks);
}

// One day's claims against the root the treasury stamped after that day: the
// root is rebuilt here from every published claim of the day.
export async function verifyDay(period, opts, checks = []) {
  const day = await apiGet(`/api/proof/claims/${encodeURIComponent(period)}`, opts);
  const dayLeaves = day.leaves || [];
  if (dayLeaves.length > LIMITS.leaves) return tooLarge("claims", dayLeaves.length, LIMITS.leaves);
  if (day?.period !== period) {
    checks.push(check("the day's claims are the day asked about", "fail", `asked for ${period}, got ${day?.period}`));
    return { verdict: VERDICT.FAILED, checks };
  }
  const rebuiltRes = tryHash(() => buildRoot(dayLeaves));
  if (!rebuiltRes.ok) {
    checks.push(check("the day's published claims are well-formed", "fail", rebuiltRes.reason));
    return { verdict: VERDICT.FAILED, checks };
  }
  const rebuilt = rebuiltRes.value;
  const rootOk = rebuilt != null && rebuilt === day.root;
  checks.push(
    check(
      `day ${day.period}: root rebuilt here from all ${dayLeaves.length} claims`,
      rootOk ? "ok" : "fail",
      rootOk ? null : `rebuilt ${rebuilt}`
    )
  );

  if (!day.stamped || !day.receiptTx) {
    checks.push(check("anchor on-chain", "pending", "this day is not stamped yet"));
    return { verdict: rootOk ? VERDICT.NO_ANCHOR : VERDICT.FAILED, checks, extra: { period: day.period } };
  }

  const memo = claimsMemo({ period: day.period, count: dayLeaves.length, root: rebuilt });
  const anchor = await checkAnchor(checks, {
    receiptTx: day.receiptTx,
    expectedMemo: memo,
    apiSigner: day.expectedSigner ?? null,
    window: afterDayWindow(day.period),
  });
  return { verdict: rootOk ? anchor : VERDICT.FAILED, checks, extra: { period: day.period, memo } };
}

// A record's post-quantum signature, and the record itself.
//
// Two things must hold for "verified". First, the signature: SLH-DSA-SHA2-128f
// by the key pinned in src/pinned.js (never the key the API names), over
// "vaultbags:pq:v1:" plus a memo that names exactly this record. Second, that
// memo is the record's stamp: the record's own verifier rebuilds the memo here
// from the published record and reads it off Solana, signed by the pinned
// treasury, landed at the time, and it must be the memo that was signed. So a
// verified answer says the record, its on-chain stamp and its post-quantum
// signature all cover the same text, and none of it was taken on trust.
//
// `testKey` ({ publicKey, fingerprint }) exists for the tests, which cannot
// sign with the pinned key, and `now` for a year's books, which are checked
// only once the year is over; the command passes neither.
export async function verifyPq(kind, id, opts, { testKey = null, now = new Date() } = {}) {
  const checks = [];
  const fingerprint = testKey ? testKey.fingerprint : PQ_FINGERPRINT;
  const signatureValid = (m, s) => (testKey ? verifyWithKey(testKey.publicKey, m, s) : verifyPqSignature(m, s));
  if (!pinnedKeyConsistent()) {
    checks.push(check("the pinned key is the one its fingerprint names", "fail", "this copy of the tool is damaged; reinstall it"));
    return { verdict: VERDICT.FAILED, checks };
  }
  if (!pqVerifierAvailable()) {
    checks.push(
      check("this Node verifies SLH-DSA", "unresolved", `Node ${process.version} cannot; SLH-DSA is in node:crypto from Node 24.8.0`)
    );
    return { verdict: VERDICT.UNRESOLVED, checks };
  }

  let r;
  try {
    r = await apiGet(`/api/pq/${kind}/${encodeURIComponent(id)}`, opts);
  } catch (e) {
    if (e?.status === 404) {
      checks.push(check("post-quantum signature", "pending", "not signed yet: records are signed after they are stamped on Solana"));
      return { verdict: VERDICT.NO_ANCHOR, checks, extra: { kind, id } };
    }
    throw e;
  }
  if (r?.kind !== kind || r?.id !== id) {
    checks.push(check("the signature returned is for the record asked about", "fail", `asked for ${kind} ${id}, got ${r?.kind} ${r?.id}`));
    return { verdict: VERDICT.FAILED, checks };
  }
  // The record carries one signature per published key (a rotation leaves the
  // old one beside the new). Only the one made by the pinned key counts; the
  // key is never taken from the response.
  if (!Array.isArray(r?.signatures)) {
    checks.push(check("the answer lists the record's signatures", "fail", "it carries no signatures list"));
    return { verdict: VERDICT.FAILED, checks };
  }
  if (r.signatures.length > LIMITS.pqSignatures) return tooLarge("signatures", r.signatures.length, LIMITS.pqSignatures);
  const mine = r.signatures.filter((s) => s?.key?.fingerprint === fingerprint);
  if (mine.length === 0) {
    const others = r.signatures.map((s) => `${String(s?.key?.fingerprint ?? "?").slice(0, 16)}...`);
    checks.push(
      check(
        "signed by the key this tool pins",
        "unresolved",
        `the record carries no signature by ${fingerprint.slice(0, 16)}...${others.length ? ` (it carries ${others.join(", ")})` : ""}; if VaultBags rotated its key, update this tool`
      )
    );
    return { verdict: VERDICT.UNRESOLVED, checks, extra: { kind, id } };
  }
  if (mine.length > 1) {
    checks.push(check("one signature by the pinned key", "fail", `the answer lists ${mine.length}; a record carries one per key`));
    return { verdict: VERDICT.FAILED, checks };
  }
  const { message, signature } = mine[0];
  const memo = typeof message === "string" ? memoOfPqMessage(message) : null;
  if (!memo || !memoNamesRecord(kind, id, memo)) {
    checks.push(check("the signed message is this record's stamp", "fail", "it names another record, or is not a stamp"));
    return { verdict: VERDICT.FAILED, checks };
  }
  const sigOk = typeof signature === "string" && signatureValid(message, signature);
  checks.push(
    check(
      "SLH-DSA-SHA2-128f signature valid under the pinned key",
      sigOk ? "ok" : "fail",
      sigOk ? `${fingerprint.slice(0, 16)}... over ${message}` : "the signature does not verify"
    )
  );
  if (!sigOk) return { verdict: VERDICT.FAILED, checks };

  const record =
    kind === "decision"
      ? await verifyAllocation(id, opts)
      : kind === "strategy"
        ? await verifyStrategy(id.slice(11), id.slice(0, 10), opts)
        : kind === "claims"
          ? await verifyDay(id, opts)
          : await verifyReport(id, opts, now);
  checks.push(...record.checks);
  if (record.verdict === VERDICT.FAILED) return { verdict: VERDICT.FAILED, checks, extra: { kind, id } };
  const rebuilt = record.extra?.memo ?? null;
  if (rebuilt == null) {
    checks.push(check("the signed memo is the one rebuilt here from the record", "unresolved", "the record's memo could not be rebuilt"));
    return { verdict: record.verdict === VERDICT.VERIFIED ? VERDICT.UNRESOLVED : record.verdict, checks, extra: { kind, id } };
  }
  const same = rebuilt === memo;
  checks.push(
    check("the signed memo is the one rebuilt here from the record", same ? "ok" : "fail", same ? null : `rebuilt ${rebuilt}`)
  );
  return { verdict: same ? record.verdict : VERDICT.FAILED, checks, extra: { kind, id, memo } };
}

// The first day of the previous UTC month: the most recent month whose books
// can already be closed. Computed in UTC on purpose, because the reports are.
export function latestClosedMonth(now = new Date()) {
  const y = now.getUTCFullYear();
  const m = now.getUTCMonth();
  const prev = new Date(Date.UTC(y, m - 1, 1));
  return prev.toISOString().slice(0, 10);
}

// The most recent calendar year whose books can be closed, or null before the
// first one (2026) is over.
export const FIRST_REPORT_YEAR = 2026;
export function latestClosedYear(now = new Date()) {
  const y = now.getUTCFullYear() - 1;
  return y >= FIRST_REPORT_YEAR ? y : null;
}

// A paid call's receipt, checked in the order that keeps each step honest.
//
// The signature proves who ISSUED the receipt, and the key it is checked
// against comes from the issuer, so on its own that step proves the token is
// consistent with vaultbags.app and nothing more. The chain proves the PAYMENT
// happened: that the transaction the receipt names ran, moved at least the
// stated amount of the stated asset to the stated wallet, and was signed by the
// stated payer. That second leg is what earns the word verified, so a receipt
// whose transaction this node cannot see comes back unresolved, not verified,
// for the same reason verify payouts does.
//
// One more comparison sits between the two: the wallet and asset the vault
// ADVERTISES for payment, read live from its 402 terms. A validly signed receipt
// naming some other wallet would be the issuer contradicting itself. When the
// terms cannot be read (the paid lane is off, or VB_BASE points elsewhere) the
// verdict is partial, and says which comparison it could not make.
//
// `delivered` optionally carries the saved response body and the question as
// sent, to check against what the receipt says the payment bought. Those
// comparisons are local and can only fail or pass; the chain is still read
// either way, so a mismatch is reported next to the state of the payment.
export async function verifyReceipt(jwt, opts, delivered = {}) {
  const checks = [];
  const decoded = decodeReceipt(jwt);
  if (!decoded.ok) {
    return { verdict: VERDICT.FAILED, checks: [check("the receipt is a well-formed signed token", "fail", decoded.reason)] };
  }
  const claims = decoded.claims;

  let jwks;
  try {
    jwks = await apiGet("/.well-known/jwks.json", opts);
  } catch (e) {
    return { verdict: VERDICT.UNRESOLVED, checks: [check("the issuer's public keys could be read", "unresolved", e.message)] };
  }
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  if (keys.length > LIMITS.jwksKeys) return tooLarge("keys", keys.length, LIMITS.jwksKeys);
  if (!keys.length) {
    return {
      verdict: VERDICT.UNRESOLVED,
      checks: [
        check(
          "the issuer publishes a signing key",
          "unresolved",
          "no key is published right now, so no receipt can be checked against one; the payment itself can still be read by its tx_hash"
        ),
      ],
    };
  }

  const sig = verifyReceiptSignature(decoded, keys);
  checks.push(check("signed by the issuer's published key", sig.ok ? "ok" : "fail", sig.ok ? `RS256, key ${sig.kid}` : sig.reason));
  if (!sig.ok) return { verdict: VERDICT.FAILED, checks };

  // A receipt past its expiry keeps being checked: its signature already held,
  // and the chain can still say whether the payment happened. It can never be
  // VERIFIED, because a lapsed receipt no longer stands as a live proof, so the
  // best it reaches is partly verified. Any other claim that does not hold is
  // a failure, as before.
  let claimsFailed = false;
  let expired = false;
  for (const c of checkReceiptClaims(claims)) {
    if (!c.ok && c.expired) {
      expired = true;
      checks.push(check(c.label, "unresolved", c.detail));
      continue;
    }
    checks.push(check(c.label, c.ok ? "ok" : "fail", c.detail));
    if (!c.ok) claimsFailed = true;
  }
  if (claimsFailed) return { verdict: VERDICT.FAILED, checks };

  // What the payment bought, against the text the caller holds.
  let deliveryFailed = false;
  let deliveryUnresolved = false;
  for (const c of checkDelivery(claims, delivered)) {
    checks.push(check(c.label, c.state, c.detail));
    if (c.state === "fail") deliveryFailed = true;
    if (c.state === "unresolved") deliveryUnresolved = true;
  }

  // The chain. Everything above came from the issuer; this does not.
  let tx;
  try {
    tx = await getTransaction(claims.tx_hash);
  } catch (e) {
    checks.push(check("the payment read from Solana", "unresolved", e.message));
    // A text that does not match the receipt is settled locally; an unread
    // chain does not soften that.
    return { verdict: deliveryFailed ? VERDICT.FAILED : VERDICT.UNRESOLVED, checks };
  }
  if (!tx) {
    checks.push(
      check("the payment read from Solana", "unresolved", "this RPC does not have that transaction; try another with VB_RPC")
    );
    return { verdict: deliveryFailed ? VERDICT.FAILED : VERDICT.UNRESOLVED, checks };
  }
  if (tx.failed) {
    checks.push(check("the payment it names succeeded on-chain", "fail", "it reverted; nothing was paid"));
    return { verdict: VERDICT.FAILED, checks };
  }
  checks.push(check("the payment it names succeeded on-chain", "ok", `slot ${tx.slot}`));

  const landed = tx.tokenDeltas.find((d) => d.owner === claims.pay_to && d.mint === claims.asset);
  const received = landed ? BigInt(landed.delta) : 0n;
  const owed = BigInt(claims.amount);
  const amountOk = received >= owed;
  const units = (raw) =>
    landed?.decimals != null ? `${formatUnits(raw.toString(), landed.decimals)} ${claims.currency}` : `${raw} atomic ${claims.currency}`;
  checks.push(
    check(
      "moved at least the stated amount of the stated asset to the stated wallet",
      amountOk ? "ok" : "fail",
      amountOk
        ? units(received)
        : landed
          ? `chain shows ${units(received)}, receipt says ${units(owed)}`
          : "no balance of that asset changed for that wallet in this transaction"
    )
  );

  let payerOk = null;
  if (claims.payer_wallet) {
    payerOk = tx.signers.includes(claims.payer_wallet);
    checks.push(
      check(
        "signed by the payer the receipt names",
        payerOk ? "ok" : "fail",
        payerOk ? claims.payer_wallet : `signed by ${tx.signers.join(", ") || "nobody readable"}`
      )
    );
  }

  let termsState = "unresolved";
  let termsDetail = null;
  try {
    const { status, json } = await apiGetTerms("/api/agent/ask", opts);
    const accepts = status === 402 && Array.isArray(json?.accepts) ? json.accepts : [];
    if (accepts.length) {
      const payTos = new Set(accepts.map((a) => a?.payTo).filter((v) => typeof v === "string"));
      const assets = new Set(accepts.map((a) => a?.asset).filter((v) => typeof v === "string"));
      const match = payTos.has(claims.pay_to) && assets.has(claims.asset);
      termsState = match ? "ok" : "fail";
      termsDetail = match
        ? null
        : `the vault currently advertises ${[...payTos].join(", ") || "no wallet"} for ${[...assets].join(", ") || "no asset"}`;
    } else {
      termsDetail = "the paid lane is not answering with its terms right now, so the destination was checked against the receipt alone";
    }
  } catch (e) {
    termsDetail = e.message;
  }
  checks.push(check("paid to the wallet the vault advertises for payment", termsState, termsDetail));

  const anyFail = !amountOk || payerOk === false || termsState === "fail" || deliveryFailed;
  const verdict = anyFail
    ? VERDICT.FAILED
    : termsState === "unresolved" || expired || deliveryUnresolved
      ? VERDICT.PARTIAL
      : VERDICT.VERIFIED;
  return { verdict, checks, extra: { tx: claims.tx_hash, resource: claims.resource, jti: claims.jti } };
}
