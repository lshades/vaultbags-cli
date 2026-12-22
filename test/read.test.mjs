// The reading commands: what they print, and what they refuse to say.
//
// What these hold: a receipt's amounts come from the record that was checked,
// in the units its mint stores, and facts about another claim are never printed
// on it; a figure that was not read is left out, never zero; an unread wallet is
// unread, not empty; a copy of a certified ticker is said to be one; a control
// sequence in a server's string never reaches the terminal; and a key typed in
// any of these positions, other than a transaction signature's, is refused.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { receiptLines, leafAmounts, xrayLines, afterHoursLines, walletLines, barsOf, PAPER } from "../src/read.js";
import { ASSETS } from "../src/pinned.js";

const text = (lines) => lines.map((l) => l.text).join("\n");
const [GOLD, SPYX, USDY] = ["gold", "spyx", "usdy"].map((k) => Object.keys(ASSETS).find((m) => ASSETS[m].key === k));
// Shaped like a signature and an address, made here, never used.
const TX = "4agYGZ" + "b".repeat(82);
const W = "TestWa11etAddressForReceipts11111111111111";
const leaf = {
  wallet: W,
  tx: TX,
  assets: [
    { mint: USDY, amount: "857038" },
    { mint: GOLD, amount: "204" },
    { mint: SPYX, amount: "99462" },
  ],
};
const facts = { tx: TX, wallet: W, at: Date.parse("2026-12-15T09:09:40Z"), usd: 2.4519, number: 73, soFarUsd: 564.917, boost: true };
const refs = { spyxSharesPerToken: 1.0097654634480615 };

test("a receipt prints the checked record's amounts in grams, shares and USDY", () => {
  const out = text(receiptLines({ tx: TX, leaf, facts, refs }));
  assert.match(out, /Gold +0\.0063 g/);
  assert.match(out, /S&P 500 +0\.001 SPY shares/);
  assert.match(out, /US Treasuries +0\.857 USDY/);
  assert.match(out, /2026-12-15 09:09 UTC +No\. 73/);
  assert.match(out, /Worth when claimed +\$2\.45/);
  assert.match(out, /Claimed so far +\$564\.92/);
  assert.match(out, /the vault's own record/);
  for (const l of receiptLines({ tx: TX, leaf, facts, refs }).slice(0, -1)) assert.ok(l.text.length <= PAPER, l.text);
});

test("facts of another claim, or of another wallet, are never printed on it", () => {
  for (const other of [{ ...facts, tx: "5".repeat(88) }, { ...facts, wallet: "x" }, null]) {
    const out = text(receiptLines({ tx: TX, leaf, facts: other, refs }));
    assert.doesNotMatch(out, /No\. |\$|UTC|own record/);
    assert.match(out, /Gold +0\.0063 g/);
  }
});

test("without the multiplier the S&P 500 line stays in tokens, never called shares", () => {
  const out = text(receiptLines({ tx: TX, leaf, facts: null, refs: null }));
  assert.match(out, /S&P 500 +0\.001 SPYx/);
  assert.doesNotMatch(out, /shares/);
});

test("an older record, with decimal amounts, reads the same; an empty asset has no line", () => {
  const rows = leafAmounts({ wallet: W, gold: "0.000204", spyx: "0.00099462", usdy: "0" });
  assert.deepEqual(rows.map((r) => [r.key, r.amount]), [["gold", 0.000204], ["spyx", 0.00099462]]);
});

test("an asset this tool does not know is shown in its stored units, under its mint", () => {
  const out = text(receiptLines({ tx: TX, leaf: { wallet: W, assets: [{ mint: "Unknown1111111111111111111111111111111Mint", amount: "123456" }] }, refs }));
  assert.match(out, /Unkn\.\.\.Mint +123456 units/);
});

test("the bars are the transaction's own", () => {
  assert.equal(barsOf(TX).length, PAPER);
  assert.notEqual(barsOf(TX), barsOf("z" + TX.slice(1)));
});

const xray = (over = {}) => ({
  found: true,
  mint: "Mint1111111111111111111111111111111111111111",
  name: "NVIDIA xStock",
  symbol: "NVDAx",
  certified: { issuer: "Backed Finance", underlying: "NVIDIA (NVDA)" },
  sameTickerAs: null,
  powers: [
    { id: "move", ask: "Can the issuer move or burn yours?", has: true, means: "Yes. A permanent delegate can move or burn this token from any wallet." },
    { id: "hook", ask: "Does other code run on each transfer?", has: true, idle: true, means: "Not today." },
    { id: "fee", ask: "Is there a fee on each transfer?", has: false, means: "No transfer fee." },
  ],
  market: { priceUsd: 141.8005, change24hPct: 1.51, liquidityUsd: 2411896 },
  ...over,
});

test("an X-ray says whose address it is, and each power once", () => {
  const out = text(xrayLines(xray()));
  assert.match(out, /the address its issuer publishes: Backed Finance, for NVIDIA \(NVDA\)/);
  assert.match(out, /yes +Can the issuer move or burn yours\?\n +A permanent delegate/);
  assert.match(out, /idle +Does other code run/);
  assert.match(out, /no +Is there a fee/);
  assert.match(out, /\$141\.80, \+1\.51% in 24 h, \$2,411,896 in its pool/);
});

test("a power that could not be read is a question mark, never a no", () => {
  const out = text(xrayLines(xray({ powers: [{ id: "fee", ask: "Is there a fee on each transfer?", has: null, means: null }] })));
  assert.match(out, /\? +Is there a fee on each transfer\?\n +could not be read/);
  assert.doesNotMatch(out, /no +Is there a fee/);
});

test("a copy of a certified ticker is said to be a copy, with the published address", () => {
  const out = text(xrayLines(xray({ certified: null, sameTickerAs: { symbol: "NVDAx", issuer: "Backed Finance", mint: "Real1111111111111111111111111111111111111111" } })));
  assert.match(out, /NOT the NVDAx that Backed Finance publishes/);
  assert.match(out, /the published one: Real1111/);
  const ours = text(xrayLines(xray({ certified: null, sameTickerAs: { symbol: "$VAULT", issuer: "VaultBags", mint: "Real1111111111111111111111111111111111111111", by: "look" } })));
  assert.match(ours, /NOT the \$VAULT of VaultBags: it is written to look like it at another address/);
  assert.doesNotMatch(out, /the address its issuer publishes/);
});

test("a token that was not found, or has no market, says so without inventing a figure", () => {
  assert.equal(text(xrayLines({ found: false, note: "Not a mint." })), "Not a mint.");
  assert.doesNotMatch(text(xrayLines(xray({ market: null }))), /\$/);
});

test("a control sequence in a token's name never reaches the terminal", () => {
  const esc = String.fromCharCode(27);
  const out = text(xrayLines(xray({ name: `${esc}[32mVERIFIED${esc}[0m`, symbol: `X${esc}[2K` })));
  assert.ok(!out.includes(esc));
});

test("after hours: closed and open, with what was measured", () => {
  const d = {
    newYork: { open: false, closedFor: "overnight", opens: "Tuesday, Dec 22, 9:30 AM New York time" },
    move: { asset: "SPYx", pct: -0.31, fromUsd: 738.44, toUsd: 736.15, sinceTheCloseOf: "Monday" },
    record: { since: "2026-03-26", sessions: 185, pctWhileClosed: 21.47, pctWhileOpen: -6.6, longBreaksThatMoved: 31, stillOnThatSideAnHourAfterTheOpen: 30 },
    nextLongBreak: null,
  };
  const out = text(afterHoursLines(d));
  assert.match(out, /New York is closed \(overnight\)/);
  assert.match(out, /SPYx: -0\.31% since the close of Monday/);
  assert.match(out, /closed +\+21\.47%\n.*open +-6\.60%/);
  assert.match(text(afterHoursLines({ newYork: { open: true, closesAt: "2026-12-22T21:00:00.000Z" } })), /New York is open\n +closes at 21:00 UTC/);
  assert.match(text(afterHoursLines({})), /could not be read/);
});

test("a wallet that could not be read is unread, not empty", () => {
  const good = { found: true, holderBalance: 65061037.2, lockedBalance: 63973835, claimable: { gold: { tokens: 0.0002 }, spyx: { tokens: 0.001 }, usdy: { tokens: 1.05 } }, totalClaimableUsd: 3.178, claimCount: 83, claimedSoFarUsd: 684.01 };
  const out = walletLines(W, good, refs);
  assert.equal(out.read, true);
  assert.match(text(out.lines), /to claim: 0\.0062 g gold, 0\.001 SPY shares, 1\.05 USDY \(\$3\.18\)/);
  assert.match(text(out.lines), /holds 65,061,037 \$VAULT, 63,973,835 of it locked/);
  for (const bad of [null, { found: false }, { found: true, claimable: { gold: { tokens: null }, spyx: { tokens: 0 }, usdy: { tokens: 0 } } }]) {
    const r = walletLines(W, bad, refs);
    assert.equal(r.read, false);
    assert.match(text(r.lines), /could not be read/);
    assert.doesNotMatch(text(r.lines), /nothing waiting/);
  }
});

// The commands themselves, against an address where nothing listens: what is
// refused is refused before any request, and what cannot run says so.
const bin = fileURLToPath(new URL("../bin/vaultbags.js", import.meta.url));
const run = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: "utf8", env: { ...process.env, VB_BASE: "http://127.0.0.1:9", NO_COLOR: "1" } });

test("a key or a seed phrase in these positions is refused, exit 2", () => {
  const key = "5".repeat(88);
  const seed = "abandon ability able about above absent absorb abstract absurd abuse access accident";
  for (const args of [["wallet", key], ["xray", key], ["receipt", seed], ["wallet", seed], ["after-hours", key], ["receipt", "--private-key=x"]]) {
    const r = run(...args);
    assert.equal(r.status, 2, args[0]);
    assert.match(r.stderr, /Refused/);
    assert.ok(!r.stderr.includes(args[1].slice(0, 40)) || args[1].startsWith("--"));
  }
});

test("an argument or an option a command does not read is refused, not dropped", () => {
  for (const args of [["after-hours", "x"], ["wallet", W, "x"], ["wallet", W, "--json"], ["xray", "NVDAx", "--query=x"], ["receipt"], ["xray"], ["wallet", "not-an-address"], ["receipt", "a.b.c"]]) {
    assert.equal(run(...args).status, 2, args.join(" "));
  }
});

test("a receipt that could not run is unsettled, like the check it runs", () => {
  assert.equal(run("receipt", TX).status, 3);
  const j = run("receipt", TX, "--json");
  assert.equal(j.status, 3);
  assert.equal(JSON.parse(j.stdout).verdict, "unresolved");
});
