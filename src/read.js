// What the reading commands print: a claim as a receipt, a token's X-ray, the
// hours New York is closed, and what an address has waiting. Pure: each takes
// what was read and returns lines, so the tests hold the words and the tool
// only adds color.
//
// A line is { text, tone } with tone one of: null, "bold", "dim", "good",
// "warn". Every string from outside passes through terminalSafe here, so no
// caller can forget it.

import { ASSETS } from "./pinned.js";
import { terminalSafe as t, formatUnits } from "./io.js";
import { claimableText } from "./statusline.js";

const line = (text = "", tone = null) => ({ text, tone });
const num = (x) => (x != null && x !== "" && Number.isFinite(Number(x)) ? Number(x) : null);
const GRAMS_PER_TROY_OUNCE = 31.1034768;

const usd = (n) => {
  const v = num(n);
  if (v == null) return "n/a";
  if (v > 0 && v < 0.005) return "<$0.01";
  const digits = v >= 1 ? 2 : 4;
  return `$${v.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: digits })}`;
};
const signed = (n, digits = 2) => {
  const v = num(n);
  if (v == null) return "n/a";
  const s = Math.abs(v).toFixed(digits);
  return Number(s) === 0 ? `${s}%` : `${v > 0 ? "+" : "-"}${s}%`;
};
const amount = (n) => {
  if (n > 0 && n < 0.0001) return "<0.0001";
  return n.toLocaleString("en-US", { maximumFractionDigits: n >= 100 ? 2 : n >= 1 ? 3 : 4 });
};

// --- a claim, as a receipt -------------------------------------------------

export const PAPER = 44;
const center = (s) => " ".repeat(Math.max(0, Math.floor((PAPER - s.length) / 2))) + s;
const spread = (a, b) => `${a}${" ".repeat(Math.max(1, PAPER - a.length - b.length))}${b}`;

// The bars are the transaction's own signature, one block per character, as
// tall as that character's place in the alphabet: no two receipts match.
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BLOCKS = [..."\u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588"];
export const barsOf = (tx) =>
  [...String(tx)].slice(0, PAPER).map((c) => BLOCKS[Math.floor((Math.max(0, B58.indexOf(c)) / B58.length) * BLOCKS.length)]).join("");

/** The raw amounts of a claim record, in either form a record has had. */
export function leafAmounts(leaf) {
  const raw = Array.isArray(leaf?.assets)
    ? leaf.assets.map((a) => [a?.mint, a?.amount])
    : Object.entries(ASSETS).map(([mint, a]) => [mint, leaf?.[a.key]]);
  const out = [];
  for (const [mint, value] of raw) {
    const known = typeof mint === "string" && Object.hasOwn(ASSETS, mint) ? ASSETS[mint] : null;
    // v1 records carry decimal amounts, v2 the mint's own integer units.
    const units = Array.isArray(leaf?.assets) ? (/^\d+$/.test(String(value ?? "")) ? BigInt(value) : null) : null;
    if (Array.isArray(leaf?.assets) ? units == null || units === 0n : !(num(value) > 0)) continue;
    out.push({
      name: known ? known.name : `${t(mint).slice(0, 4)}...${t(mint).slice(-4)}`,
      key: known?.key ?? null,
      symbol: known?.symbol ?? null,
      // Without the mint's decimals, an amount is only known in stored units.
      amount: units == null ? num(value) : known ? num(formatUnits(units, known.decimals)) : null,
      raw: units == null ? String(value) : units.toString(),
    });
  }
  const order = ["gold", "spyx", "usdy"];
  return out.sort((a, b) => (order.indexOf(a.key) + 4) % 4 - ((order.indexOf(b.key) + 4) % 4));
}

/**
 * The paper. `leaf` is the record that was checked; the date, the value and
 * the running count (`facts`) are the vault's word and are left off when they
 * were not read or name another claim.
 */
export function receiptLines({ tx, leaf, facts = null, refs = null }) {
  const f = facts && facts.tx === tx && facts.wallet === leaf?.wallet ? facts : null;
  const rule = line("-".repeat(PAPER), "dim");
  const out = [line(center("V A U L T B A G S"), "bold"), line(center("claim receipt"), "dim"), line("")];
  const at = num(f?.at);
  if (at != null) {
    const iso = new Date(at).toISOString();
    out.push(line(spread(`${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`, Number.isInteger(f.number) && f.number > 0 ? `No. ${f.number}` : "")));
  }
  out.push(rule);
  for (const r of leafAmounts(leaf)) {
    if (r.amount == null) out.push(line(spread(r.name, `${r.raw} units`)));
    else if (r.key === "gold") out.push(line(spread(r.name, `${amount(r.amount * GRAMS_PER_TROY_OUNCE)} g`)));
    else if (r.key === "spyx" && num(refs?.spyxSharesPerToken) > 0) out.push(line(spread(r.name, `${amount(r.amount * Number(refs.spyxSharesPerToken))} SPY shares`)));
    else out.push(line(spread(r.name, `${amount(r.amount)} ${r.symbol}`)));
  }
  if (f?.boost === true) out.push(line("lock boost included", "dim"));
  out.push(rule);
  if (num(f?.usd) != null) out.push(line(spread("Worth when claimed", usd(f.usd)), "bold"));
  if (Number.isInteger(f?.number) && f.number > 1 && num(f.soFarUsd) != null) out.push(line(spread("Claimed so far", usd(f.soFarUsd))));
  const w = t(leaf?.wallet);
  if (w) out.push(line(spread("Paid to", `${w.slice(0, 4)}...${w.slice(-4)}`)));
  out.push(line(""), line(barsOf(tx), "dim"), line(center(`${t(tx).slice(0, 8)}...${t(tx).slice(-8)}`), "dim"));
  if (f) out.push(line(""), line("The date, the number and the dollar values are the vault's own record.", "dim"));
  return out;
}

// --- a token's X-ray -------------------------------------------------------

export function xrayLines(d) {
  if (!d?.found) return [line(t(d?.note) || "That token could not be read.", "warn")];
  const out = [line(`${t(d.name) || "Unnamed token"}${d.symbol ? ` (${t(d.symbol)})` : ""}`, "bold"), line(`  ${t(d.mint)}`, "dim"), line("")];
  if (d.certified) {
    out.push(line(`  the address its issuer publishes: ${t(d.certified.issuer)}${d.certified.underlying ? `, for ${t(d.certified.underlying)}` : ""}`, "good"));
  } else if (d.sameTickerAs) {
    const { symbol, issuer, by } = d.sameTickerAs;
    const real = issuer === "VaultBags" ? "of VaultBags" : `that ${t(issuer) || "its issuer"} publishes`;
    out.push(line(`  NOT the ${t(symbol)} ${real}: it ${by === "look" ? "is written to look like it" : "carries that ticker"} at another address`, "warn"));
    if (d.sameTickerAs.mint) out.push(line(`  the published one: ${t(d.sameTickerAs.mint)}`, "dim"));
  } else {
    out.push(line("  not in the registry of real-world assets VaultBags keeps", "dim"));
  }
  out.push(line(""));
  for (const p of Array.isArray(d.powers) ? d.powers : []) {
    // "Yes" is what the issuer can do, not a fault found: the word says it, so
    // a plain terminal reads the same as a colored one.
    const answer = p.has === true ? (p.idle ? "idle" : "yes") : p.has === false ? "no" : "?";
    out.push(line(`  ${answer.padEnd(5)} ${t(p.ask)}`, answer === "yes" ? "warn" : null));
    // Unread is said, never taken for a no.
    if (answer === "?") out.push(line("        could not be read", "dim"));
    // The answer is already the first word of the line.
    if (p.has) out.push(line(`        ${t(p.means).replace(/^Yes\. /, "")}`, "dim"));
  }
  if (d.multiplier?.means) out.push(line(""), line(`  ${t(d.multiplier.means)}`));
  const m = d.market;
  if (m && num(m.priceUsd) != null) {
    const parts = [usd(m.priceUsd)];
    if (num(m.change24hPct) != null) parts.push(`${signed(m.change24hPct)} in 24 h`);
    if (num(m.liquidityUsd) != null) parts.push(`${usd(Math.round(m.liquidityUsd)).replace(/\.00$/, "")} in its pool`);
    out.push(line(""), line(`  ${parts.join(", ")}`));
  }
  out.push(line(""), line("  Read from the mint on Solana. What the issuer can do is not a verdict on the token.", "dim"));
  return out;
}

// --- after hours -----------------------------------------------------------

export function afterHoursLines(d) {
  if (!d?.newYork) return [line("The hours could not be read.", "warn")];
  const ny = d.newYork;
  const out = [line(ny.open ? "New York is open" : `New York is closed${ny.closedFor ? ` (${t(ny.closedFor)})` : ""}`, "bold")];
  if (!ny.open && ny.opens) out.push(line(`  opens ${t(ny.opens)}`, "dim"));
  const closes = ny.open ? Date.parse(ny.closesAt) : NaN;
  if (Number.isFinite(closes)) out.push(line(`  closes at ${new Date(closes).toISOString().slice(11, 16)} UTC`, "dim"));
  const m = d.move;
  if (m && num(m.pct) != null) {
    out.push(line(""), line(`  ${t(m.asset)}: ${signed(m.pct)} since the close of ${t(m.sinceTheCloseOf)}`));
    if (num(m.fromUsd) != null && num(m.toUsd) != null) out.push(line(`  ${usd(m.fromUsd)} to ${usd(m.toUsd)}`, "dim"));
    if (num(m.goldPctSameHours) != null) out.push(line(`  gold over the same hours: ${signed(m.goldPctSameHours)}`, "dim"));
  }
  const r = d.record;
  if (r && num(r.sessions) != null) {
    out.push(line(""), line(`  Since ${t(r.since)}, ${t(r.sessions)} sessions`, "bold"));
    out.push(line(`  while New York was closed   ${signed(r.pctWhileClosed)}`), line(`  while New York was open     ${signed(r.pctWhileOpen)}`));
    if (num(r.longBreaksThatMoved) > 0) {
      out.push(line(`  ${t(r.stillOnThatSideAnHourAfterTheOpen)} of ${t(r.longBreaksThatMoved)} weekends and holidays that moved were still on that side an hour after the open`, "dim"));
    }
  }
  const n = d.nextLongBreak;
  if (n?.from && n?.to) out.push(line(""), line(`  Next long break: ${t(n.hours)} hours${n.holiday ? ` over ${t(n.holiday)}` : ""}, ${t(n.from)} to ${t(n.to)}`));
  out.push(line(""), line("  Measured from the vault's own price record. It says nothing about the next open.", "dim"));
  return out;
}

// --- what an address has waiting -------------------------------------------

export function walletLines(wallet, d, refs) {
  const head = line(`${wallet.slice(0, 4)}...${wallet.slice(-4)}`, "bold");
  const c = d?.found === true ? d.claimable : null;
  const tokens = (k) => num(c?.[k]?.tokens);
  // A preview that cannot answer is unread, never an empty wallet.
  if (!c || ["gold", "spyx", "usdy"].some((k) => tokens(k) == null)) return { read: false, lines: [head, line("  could not be read just now; try again", "warn")] };
  const preview = { gold: tokens("gold"), spyx: tokens("spyx"), usdy: tokens("usdy"), totalUsd: num(d.totalClaimableUsd) };
  const out = [head, line(`  ${claimableText({ preview }, refs)}`)];
  const held = num(d.holderBalance);
  const locked = num(d.lockedBalance);
  if (held != null) out.push(line(`  holds ${amount(Math.floor(held))} $VAULT${locked > 0 ? `, ${amount(Math.floor(locked))} of it locked` : ""}`, "dim"));
  if (num(d.claimCount) > 0 && num(d.claimedSoFarUsd) != null) out.push(line(`  claimed so far ${usd(d.claimedSoFarUsd)} in ${t(d.claimCount)} claims`, "dim"));
  return { read: true, lines: out };
}
