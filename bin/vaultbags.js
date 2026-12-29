#!/usr/bin/env node
// vaultbags: read the VaultBags treasury, and check it against the chain.
//
// Every protocol ships a dashboard that asks you to believe it. This ships a
// command that lets you check it: `vaultbags verify claim <tx>` recomputes the
// accounting on your machine and reads the anchor off Solana itself, so the
// verdict never passes through anyone's servers.
//
// It never signs and never accepts a private key. See src/keyguard.js for why
// that refusal is active rather than merely absent.

import { readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { refuseSecretArgs, warnSecretEnv, strategyKeyCandidates, looksLikeSecretFile, REFUSAL_ADVICE } from "../src/keyguard.js";
import { decodeSavedFile } from "../src/savedFile.js";
import { verifyClaim, verifyAllocation, verifyStrategy, verifyReport, verifyReserves, verifyLatestDay, verifyPayouts,
  verifyLiquidity, verifyReceipt, verifyPq, latestClosedMonth, latestClosedYear, exitCodeFor, VERDICT } from "../src/verify.js";
import { isPqRecordId, PQ_KINDS } from "../src/pq.js";
import { apiGet, apiPost, base, rpc, HttpError, DEFAULT_BASE, DEFAULT_RPC, terminalLine, terminalSafe, siteStatus, mcpToolCount, getGenesis, getTransaction } from "../src/io.js";
import { examine, verdictOf } from "../src/doctor.js";
import { spawn } from "node:child_process";
import { isWalletAddress, cacheKey, statusLineText, dueParts, refreshCache } from "../src/statusline.js";
import { readCache, writeCache, isLocked, tryLock, releaseLock, ownDir } from "../src/statuslineCache.js";
import { receiptLines, xrayLines, afterHoursLines, walletLines } from "../src/read.js";

// Every value that came from the API or the chain passes through this before a
// person reads it (see terminalSafe): the colors are this tool's own, applied
// after, so what is printed can never carry a control sequence it was sent.
const t = terminalSafe;
const one = terminalLine;

const pkg = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "package.json"), "utf8")
);
const V = { version: pkg.version };

// A file the caller saved (a response body, a question), read locally and
// never sent anywhere. Bounded: the largest paid export is a few megabytes.
// Decoded by src/savedFile.js (UTF-8, or the UTF-16 PowerShell writes), and a
// file that is a key or a seed phrase is refused like one typed as an argument.
const MAX_SAVED_FILE_BYTES = 32 * 1024 * 1024;
function readSavedFile(path) {
  if (!path) return { ok: false, reason: "needs a file path, like --body=response.json" };
  let bytes;
  try {
    const st = statSync(path);
    if (!st.isFile()) return { ok: false, reason: "that path is not a file" };
    if (st.size > MAX_SAVED_FILE_BYTES) return { ok: false, reason: `larger than any response the vault serves (${MAX_SAVED_FILE_BYTES} bytes)` };
    bytes = readFileSync(path);
  } catch (e) {
    return { ok: false, reason: e?.code === "ENOENT" ? "no such file" : "could not be read" };
  }
  const decoded = decodeSavedFile(bytes);
  if (!decoded.ok) return decoded;
  if (looksLikeSecretFile(decoded.text)) {
    return { ok: false, secret: true, reason: "that file looks like a private key or a seed phrase. This tool never accepts one, and never signs anything." };
  }
  return decoded;
}

// `vaultbags tools | head` closes the pipe while this is still writing, and the
// default reaction to that is a crash report about a broken pipe, which looks
// like the tool failed when it did exactly what was asked. Piping into head,
// less or grep is normal use, so it exits quietly instead.
//
// Both streams, not just stdout: errors go to stderr, so a piped command that
// fails was still crashing on the way out until this covered it too. Nothing
// here forces an exit, for the reason explained at the bottom of this file.
for (const stream of [process.stdout, process.stderr]) {
  stream.on("error", (e) => {
    if (e?.code !== "EPIPE") throw e;
  });
}

// Colour only when a human is watching. Piping into jq or a log should get
// clean text, not escape codes.
const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const c = {
  dim: (s) => (tty ? `\x1b[2m${s}\x1b[0m` : s),
  green: (s) => (tty ? `\x1b[32m${s}\x1b[0m` : s),
  red: (s) => (tty ? `\x1b[31m${s}\x1b[0m` : s),
  yellow: (s) => (tty ? `\x1b[33m${s}\x1b[0m` : s),
  bold: (s) => (tty ? `\x1b[1m${s}\x1b[0m` : s),
};

const MARK = { ok: c.green("ok"), fail: c.red("FAIL"), pending: c.yellow("pending"), unresolved: c.yellow("unresolved") };

// Machine-readable form of a verdict. Exists so this can sit inside a monitor
// or a CI step: a human reads the lines, a script reads the exit code and this.
// The verdict string is the same token the code uses internally, so a consumer
// never has to parse prose to learn what happened.
function printJson(result) {
  console.log(
    JSON.stringify(
      {
        verdict: result.verdict,
        ok: result.verdict === VERDICT.VERIFIED,
        checks: result.checks.map((c) => ({ label: c.label, state: c.state, detail: c.detail })),
        // Whatever a human is told about an unsettled result, a script is told
        // too. Output modes that disagree about the facts are a trap.
        ...(result.hint ? { hint: result.hint } : {}),
        ...(result.extra ? { details: result.extra } : {}),
      },
      null,
      2
    )
  );
  // Exit codes mirror the human path exactly, so switching to --json never
  // changes whether a pipeline passes.
  return exitCodeFor(result.verdict);
}

function printChecks(result) {
  for (const ch of result.checks) {
    console.log(`  ${MARK[ch.state] || one(ch.state)}  ${one(ch.label)}`);
    if (ch.detail) console.log(`        ${c.dim(one(ch.detail))}`);
  }
  console.log("");
  switch (result.verdict) {
    case VERDICT.VERIFIED:
      console.log(c.green(c.bold("VERIFIED")) + " against the chain, not against our word.");
      break;
    case VERDICT.NO_ANCHOR:
      // Deliberately not called verified. The records agree with each other,
      // which is not the same as agreeing with Solana.
      console.log(
        c.yellow(c.bold("CONSISTENT, NOT YET ANCHORED")) +
          " the records agree with each other, but nothing is stamped on-chain to check them against yet."
      );
      break;
    case VERDICT.PARTIAL:
      console.log(
        c.yellow(c.bold("PARTLY VERIFIED")) +
          " everything public data can prove held. What it cannot reach is named above, not counted as a pass."
      );
      break;
    case VERDICT.UNRESOLVED:
      // Deliberately not a fixed sentence. This verdict covers everything from
      // a throttled endpoint to a figure public data cannot settle, and naming
      // the wrong one sends the reader to fix a problem they do not have. Each
      // check supplies its own reason; this only says what it means.
      console.log(
        c.yellow(c.bold("UNRESOLVED")) +
          " something above could not be settled either way, so it counts as neither pass nor fail."
      );
      if (result.hint) console.log(c.dim("  " + t(result.hint)));
      break;
    default:
      console.log(c.red(c.bold("VERIFICATION FAILED")));
  }
  return exitCodeFor(result.verdict);
}

const fmtUsd = (n) =>
  Number.isFinite(Number(n)) ? `$${Number(n).toLocaleString("en-US", { maximumFractionDigits: 2 })}` : "n/a";

// --- queries ---------------------------------------------------------------
// Only these are coupled to response shape. Everything else goes through `get`,
// so adding a tool to the agent exposes it here with no release.

async function cmdAllocation() {
  const d = await apiGet("/api/agent/todays-allocation", V);
  console.log(c.bold(`Today's buy, ${t(d.date || "today")}`));
  console.log(`  gold ${t(d.weights?.gold)}%   SPYx ${t(d.weights?.spyx)}%   USDY ${t(d.weights?.usdy)}%`);
  if (d.band) console.log(c.dim(`  band ${t(d.band.min)}-${t(d.band.max)}% per asset`));
  if (d.rationale) console.log(`\n  ${t(d.rationale)}`);
  if (d.receiptTx) console.log(c.dim(`\n  receipt ${t(d.receiptTx)}`));
  console.log(c.dim(`  verify it: vaultbags verify allocation ${t(d.date || "")}`.trimEnd()));
  return 0;
}

async function cmdTreasury() {
  const d = await apiGet("/api/agent/treasury-stats", V);
  console.log(c.bold("Treasury"));
  for (const a of d.assets || []) {
    const label = t(a.name || a.symbol || "").replace(/^\$/, "");
    console.log(`  ${label.padEnd(6)} ${fmtUsd(a.valueUsd).padStart(12)}  ${c.dim(t(a.balance ?? ""))}`);
  }
  if (d.totalValueUsd != null) console.log(`  ${"total".padEnd(6)} ${c.bold(fmtUsd(d.totalValueUsd).padStart(12))}`);
  if (d.totalPaidToHoldersUsd != null) console.log(c.dim(`\n  paid to holders ${fmtUsd(d.totalPaidToHoldersUsd)}`));
  if (d.cyclesCount != null) console.log(c.dim(`  cycles ${t(d.cyclesCount)}   holders ${t(d.holdersCount ?? "?")}`));
  return 0;
}

async function cmdReserves() {
  const d = await apiGet("/api/agent/proof-of-reserves", V);
  const reserves = d.reserves || [];
  console.log(c.bold(`Proof of Reserves  ${fmtUsd(d.totalReservesUsd)}`));
  for (const r of reserves) {
    const label = t(r.name || r.symbol || "").replace(/^\$/, "");
    console.log(`  ${label.padEnd(6)} ${fmtUsd(r.valueUsd).padStart(12)}  ${c.dim(t(r.mint || ""))}`);
  }
  console.log(c.dim("\n  Every mint and wallet here is public. Check any of them on Solscan yourself."));
  return 0;
}

async function cmdBrainVsFlat() {
  const d = await apiGet("/api/agent/brain-vs-flat", V);
  if (!d.available) {
    console.log("Not enough measured history yet.");
    return 0;
  }
  const pct = (v) => (Number.isFinite(v) ? `${(v * 100).toFixed(2)}%` : "n/a");
  const days = d.daysMeasured ?? d.nDays;
  console.log(c.bold(`The daily line vs an even split${days != null ? `, ${t(days)} days` : ""}`));
  console.log(`  brain ${pct(d.brainReturn)}   even ${pct(d.flatReturn)}   edge ${pct(d.edge)}`);
  if (d.hasVerdict === false && d.daysNeededForVerdict) {
    console.log(c.dim(`  Still accumulating; a verdict is held until ${t(d.daysNeededForVerdict)} days.`));
  }
  console.log(c.dim("  Reported win or lose."));
  return 0;
}

// Lines from src/read.js, with this tool's own color.
const TONE = { bold: c.bold, dim: c.dim, good: c.green, warn: c.yellow };
const printLines = (lines) => {
  for (const l of lines) console.log(l.tone ? TONE[l.tone](l.text) : l.text);
};
const optional = (p) => p.catch(() => null);

// A claim, printed as a receipt and stamped by the chain. The amounts are the
// ones in the record that was checked, never a separate answer; the date, the
// value and the count are the vault's word and are said to be.
async function cmdReceipt(tx, json) {
  const [result, facts, refs] = await Promise.all([
    verifyClaim(tx, V),
    optional(apiGet(`/api/claim/receipt?tx=${encodeURIComponent(tx)}`, V)),
    optional(apiGet("/api/rwa-refs", V)),
  ]);
  if (json) return printJson(result);
  const leaf = result.extra?.leaf;
  if (!leaf) return printChecks(result);
  console.log("");
  printLines(receiptLines({ tx, leaf, facts: facts?.claim, refs: facts?.refs ?? refs }));
  console.log("");
  return printChecks(result);
}

async function cmdXray(query) {
  const d = await apiGet(`/api/agent/xray?query=${encodeURIComponent(query)}`, V);
  printLines(xrayLines(d));
  return d?.found ? 0 : 1;
}

async function cmdAfterHours() {
  const d = await apiGet("/api/agent/after-hours", V);
  printLines(afterHoursLines(d));
  return d?.newYork ? 0 : 1;
}

async function cmdWallet(address) {
  const [d, refs] = await Promise.all([
    apiGet(`/api/claim/preview?wallet=${encodeURIComponent(address)}`, V),
    optional(apiGet("/api/rwa-refs", V)),
  ]);
  const out = walletLines(address, d, refs);
  printLines(out.lines);
  return out.read ? 0 : 1;
}

async function cmdAsk(question) {
  const { status, json } = await apiPost("/api/agent/ask", { question }, V);
  if (status === 402) {
    console.log(c.yellow("The free allowance for today is used up."));
    console.log(c.dim("  This tool does not pay: it never handles keys. Ask again tomorrow, or use the site."));
    return 1;
  }
  console.log(json?.answer ? t(json.answer) : "(no answer)");
  if (json?.lane) console.log(c.dim(`\n  lane: ${t(json.lane)}`));
  return 0;
}

// --- status line -----------------------------------------------------------
// One line from the local cache, at once (src/statusline.js). When the cache is
// old, a detached copy of this command refreshes it in the background and the
// next run shows the new figures: Claude Code cancels a status line that is
// still running when the next update arrives, so this one never waits.

// A key or a seed phrase where the status line expected an address: said on
// the one line a status bar shows (the full refusal is several lines, which a
// bar would print row by row), with the two things that matter: what to give
// instead, and that what was given is burned.
function statuslineRefusal() {
  console.log("VaultBags | refused: that looks like a private key or seed phrase, not an address. Give a public address (--wallet= or VB_WALLET); if it was real, move the funds to a new wallet");
  return 2;
}

async function cmdStatusline(wallet, refresh) {
  const key = cacheKey(base(), wallet);
  if (refresh) {
    const token = tryLock(key);
    if (!token) return 0;
    try {
      // Read under the lock: a refresh that finished a moment ago may already
      // have done what this one was started for.
      const cache = readCache(key);
      const due = dueParts(cache, { wallet, nowMs: Date.now() });
      if (due.vault || due.wallet) writeCache(key, await refreshCache(cache, { wallet, nowMs: Date.now(), get: (path) => apiGet(path, V) }));
    } finally {
      releaseLock(key, token);
    }
    return 0;
  }
  // With no folder only this user can open, there is nowhere to keep what a
  // refresh reads: said once, rather than "reading..." for good.
  if (!ownDir()) {
    console.log("VaultBags | cache unavailable: no folder only this user can open (temp or ~/.cache)");
    return 0;
  }
  const cache = readCache(key);
  console.log(statusLineText(cache, { wallet, nowMs: Date.now() }));
  const due = dueParts(cache, { wallet, nowMs: Date.now() });
  if ((due.vault || due.wallet) && !isLocked(key)) {
    // The wallet goes to the refresh in its environment, never on its command
    // line, which any account on the machine can list.
    const args = [fileURLToPath(import.meta.url), "statusline", "--refresh"];
    const env = { ...process.env };
    if (wallet) env.VB_WALLET = wallet;
    else delete env.VB_WALLET;
    // A refresh that cannot start (no node to run, no process to spare) only
    // means the next line is printed from the same cache: never a crash here.
    const child = spawn(process.execPath, args, { detached: true, stdio: "ignore", windowsHide: true, env });
    child.on("error", () => {});
    child.unref();
  }
  return 0;
}

// --- discovery -------------------------------------------------------------

// An operation the spec says can answer 402 is a paid resource. The spec is
// the source of that fact, so a new paid product is labelled here with no
// release, exactly as a new free tool is listed with none.
const isPaidOp = (op) => Boolean(op?.responses && Object.keys(op.responses).includes("402"));

// What each command needs, asked once: this computer, the site and Solana.
async function cmdDoctor(json) {
  const lines = await examine({
    nodeVersion: process.version,
    now: () => Date.now(),
    base: base(),
    rpcUrl: rpc(),
    defaults: { base: DEFAULT_BASE, rpc: DEFAULT_RPC },
    site: () => siteStatus(V),
    decision: () => apiGet(`/api/proof/decision/${new Date().toISOString().slice(0, 10)}`, V),
    mcpTools: () => mcpToolCount(V),
    genesis: getGenesis,
    transaction: getTransaction,
    cacheDir: ownDir,
    wallet: (process.env.VB_WALLET || "").trim(),
    isWallet: (w) => isWalletAddress(w) && !refuseSecretArgs([w]).refuse,
  });
  const verdict = verdictOf(lines);
  if (json) {
    console.log(JSON.stringify({ ok: verdict === "ok", version: pkg.version, checks: lines }, null, 2));
    return verdict === "ok" ? 0 : 1;
  }
  const mark = { ok: c.green("ok     "), note: c.yellow("note   "), problem: c.red("problem") };
  console.log(`vaultbags ${pkg.version}\n`);
  for (const l of lines) {
    console.log(`  ${mark[l.state]}  ${one(l.label)}`);
    if (l.detail) console.log(`           ${c.dim(one(l.detail))}`);
    if (l.fix) console.log(`           ${one(l.fix)}`);
  }
  const bad = lines.filter((l) => l.state === "problem").length;
  console.log("\n" + (bad ? c.yellow(`${bad} thing${bad === 1 ? "" : "s"} to fix above.`) : c.green("Everything this tool needs is working.")));
  return bad ? 1 : 0;
}

async function cmdTools() {
  const spec = await apiGet("/api/openapi", V);
  const paths = Object.keys(spec?.paths || {}).filter((p) => p.startsWith("/api/agent/"));
  console.log(c.bold(`${paths.length} tools, read live from the spec`));
  let paid = 0;
  for (const p of paths) {
    const op = spec.paths[p].get || spec.paths[p].post || {};
    const name = t(p.replace("/api/agent/", ""));
    const tag = isPaidOp(op) ? c.yellow(" paid") : "";
    if (tag) paid++;
    console.log(`  ${name.padEnd(24)} ${c.dim(t(op.summary || "").slice(0, 70))}${tag}`);
  }
  console.log(c.dim("\n  Any of them: vaultbags get <tool> [--param=value]"));
  if (paid) console.log(c.dim("  Paid ones answer with their terms; this tool never pays, it never handles keys."));
  return 0;
}

async function cmdGet(tool, params) {
  const qs = new URLSearchParams(params).toString();
  let data;
  try {
    data = await apiGet(`/api/agent/${encodeURIComponent(tool)}${qs ? `?${qs}` : ""}`, V);
  } catch (err) {
    // A paid resource called bare answers 402 with its terms. That is the
    // resource working as designed, not a failure, and telling someone to
    // upgrade would send them chasing a bug that does not exist.
    if (err instanceof HttpError && err.status === 402) {
      console.log(c.yellow(`${tool} is a paid resource.`));
      console.log(c.dim("  It answers with its payment terms; this tool does not pay, it never handles keys."));
      console.log(c.dim(`  Read the terms: curl -s ${base()}/api/agent/${encodeURIComponent(tool)}`));
      return 1;
    }
    throw err;
  }
  console.log(JSON.stringify(data, null, 2));
  return 0;
}

// verify all: every ledger check in one run, for a cron job or a doubter (the
// latest closed year joins the five once the first year, 2026, is over).
//
// Each section renders exactly as its standalone command would, so the output
// teaches the individual commands. The combined verdict is the WORST of them:
// one failed check fails the run, one unresolved read keeps it from claiming
// success. A summary that averaged instead would be a summary that hid things.
async function cmdVerifyAll(render) {
  const closedYear = latestClosedYear();
  const sections = [
    ["today's decision", () => verifyAllocation(new Date().toISOString().slice(0, 10), V)],
    ["latest claims day", () => verifyLatestDay(V)],
    // Distinct from the line above on purpose. That one proves the day's
    // records are the ones anchored on-chain; this one proves the transfers
    // those records name actually went through. A payout can sit in a perfectly
    // valid tree and still name a transaction the chain rejected.
    ["latest day's payouts landed", () => verifyPayouts(null, V)],
    [`monthly report ${latestClosedMonth()}`, () => verifyReport(latestClosedMonth(), V)],
    ...(closedYear ? [[`annual report ${closedYear}`, () => verifyReport(String(closedYear), V)]] : []),
    ["reserves", () => verifyReserves(V)],
  ];

  const results = [];
  for (const [name, run] of sections) {
    let result;
    try {
      result = await run();
    } catch (err) {
      // One section erroring must not stop the others: the whole point of
      // `all` is a complete picture, including which parts could not answer.
      result = {
        verdict: VERDICT.UNRESOLVED,
        checks: [{ label: "could not run", state: "unresolved", detail: err?.message || String(err) }],
      };
    }
    results.push({ name, result });
  }

  const worst = worstVerdict(results.map((r) => r.result.verdict));
  if (render === printJson) {
    console.log(
      JSON.stringify(
        {
          verdict: worst,
          ok: worst === VERDICT.VERIFIED,
          sections: results.map(({ name, result }) => ({
            name,
            verdict: result.verdict,
            checks: result.checks,
            ...(result.hint ? { hint: result.hint } : {}),
          })),
        },
        null,
        2
      )
    );
    return exitCodeFor(worst);
  }

  for (const { name, result } of results) {
    console.log(c.bold(`
${name}`));
    printChecks(result);
  }
  // Same codes as the single commands, for the worst section: one failure
  // fails the run, and anything short of verified keeps it from passing.
  return exitCodeFor(worst);
}

const VERDICT_RANK = [VERDICT.VERIFIED, VERDICT.NO_ANCHOR, VERDICT.PARTIAL, VERDICT.UNRESOLVED, VERDICT.FAILED];
function worstVerdict(verdicts) {
  let worst = VERDICT.VERIFIED;
  for (const v of verdicts) {
    if (VERDICT_RANK.indexOf(v) > VERDICT_RANK.indexOf(worst)) worst = v;
  }
  return worst;
}

// --- entry -----------------------------------------------------------------

function usage() {
  console.log(`vaultbags ${pkg.version}

  Read the VaultBags treasury, and check it against the chain.

${c.bold("Verify")} (recomputed here, anchor read from Solana)
  verify claim <tx>              a holder payout, against the day's on-chain root
  verify allocation [date]       what the agent chose to buy, against its receipt
  verify strategy <id> [date]    one vault strategy's daily pick, against its receipt
                                 (id: classic, growth, hard-money, income, or a 64-hex key)
  verify report <YYYY-MM-01>     a month's closed books, against their receipt
  verify report <YYYY>           a calendar year's closed books, against their receipt
  verify reserves                what the vault says it holds, against the chain
  verify payouts [date]          a day's payouts actually landed, asked of the chain
  verify liquidity               the protocol's own liquidity was added and locked on-chain
  verify pq <kind> <id>          a record's post-quantum signature, then the record and its stamp
                                 (kind: decision, strategy, claims, monthly, annual;
                                  id: 2026-12-09, 2026-12-09:<64-hex key>, 2026-11-01, 2026;
                                  needs Node 24.8 or later)
  verify receipt <jwt>           a paid call's signed receipt, then the payment it names, on-chain
    [--body=<file>]              and that the saved response is what it delivered
    [--question=<file>]          and that the question in the file is the one it answered
                                 (an answer checked without its question is partly verified)
  verify all                     every ledger check in one run, worst verdict wins
                                 (not liquidity: its verdict is partly-verified by design)

  --json                         any verify command, as machine-readable output

  Exit codes: 0 verified, 1 failed, 2 usage or refused argument,
              3 not settled (not anchored yet, partly verified, or unresolved).
  Only 0 means verified.

${c.bold("Read")}
  allocation                     today's buy proportions and why
  treasury                       balances and value
  reserves                       the wallets holding them
  brain-vs-flat                  the daily line vs an even split, win or lose
  receipt <tx>                   a holder's claim as a printed receipt, stamped by the chain
                                 (runs verify claim; same exit codes, and --json)
  wallet <address>               what an address has waiting to claim, in grams and shares
  xray <mint or ticker>          a token's issuer: is this the published address, and what
                                 can the issuer do to it (move, freeze, pause, tax, print)
  after-hours                    the S&P 500 while New York is closed, measured
  ask "<question>"               the agent's free lane

${c.bold("Status line")}
  statusline [--wallet=<address>]
                                 one line: what the wallet has to claim in real units,
                                 the vault, today's buy, the agent's next run. For
                                 Claude Code's statusLine or a shell prompt: prints from
                                 a local cache at once and refreshes it in the
                                 background. VB_WALLET works in place of --wallet.

${c.bold("Everything else")}
  tools                          list what the agent exposes, live
  get <tool> [--k=v]             call any of them, raw JSON
  doctor                         is everything this tool needs working here: your Node, your
                                 clock, vaultbags.app, Solana, and how to fix what is not
                                 (--json too)

${c.bold("Environment")}
  VB_RPC     Solana RPC for the anchor reads (default ${DEFAULT_RPC})
             Point it at your own node if you would rather not trust that one.
  VB_BASE    API base (default https://vaultbags.app)
  NO_COLOR   plain output

  This tool never signs and never accepts a private key.`);
}

// How many arguments each verify command reads after its name.
const VERIFY_ARGUMENTS = {
  claim: 1,
  allocation: 1,
  strategy: 2,
  reserves: 0,
  liquidity: 0,
  payouts: 1,
  receipt: 1,
  all: 0,
  report: 1,
  pq: 2,
};

// An option or an argument a command would otherwise drop without a word.
// Only the option's name is echoed back, and only how many arguments.
function onlyReads(name, argv, max, options = []) {
  const rest = argv.slice(1);
  const unknown = rest.find((a) => a.startsWith("-") && !options.includes(a));
  if (unknown) return `${name}: unknown option ${t(unknown.split("=")[0])}`;
  const extra = rest.filter((a) => !a.startsWith("-")).length - max;
  return extra > 0 ? `${name} reads ${max === 0 ? "no argument" : "one argument"}; ${extra} more ${extra === 1 ? "was" : "were"} given` : null;
}

async function main() {
  const argv = process.argv.slice(2);

  // Flags are removed before positional arguments are read, so `verify
  // allocation --json` does not mistake the flag for the date. Options are
  // parsed separately below; nothing here needs a value that starts with a dash.
  const words = argv.filter((a) => !a.startsWith("-"));
  const cmd = argv[0];
  const sub = words[1];
  const arg = words[2];
  // A claim signature is legitimately long base58; it is the argument of the
  // core command and must not be mistaken for a secret.
  //
  // A receipt is exempt only when it has the SHAPE of one: three base64url
  // parts joined by dots. The guard tests whole arguments, so the dots already
  // keep a token from matching a key pattern today; naming the shape here pins
  // that a receipt stays accepted even if the guard ever learns to scan inside
  // an argument (its 342-character signature part often contains a base58 run
  // as long as a key). No key has dots, so a key pasted where the receipt goes
  // is still refused.
  const JWT_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
  const signatureArgs =
    cmd === "receipt" && sub
      ? [sub]
      : cmd === "verify" && arg && (sub === "claim" || (sub === "receipt" && JWT_SHAPE.test(arg)))
        ? [arg]
        : [];
  // A strategy key has a private key's shape (see strategyKeyCandidates). It is
  // exempt only when the public list of strategies names it, and that list is
  // read first with a request that carries nothing that was typed, so a private
  // key pasted in this position is refused and never sent. Without the list
  // (offline, or the API is down) nothing is exempted and the preset name,
  // which never looks like a key, still works.
  const strategyArgs = strategyKeyCandidates(argv);
  let publishedStrategies = null;
  if (strategyArgs.length) {
    try {
      const list = await apiGet("/api/agent/strategies", V);
      publishedStrategies = new Set((list?.strategies || []).map((s) => s?.key).filter((k) => typeof k === "string"));
    } catch {
      publishedStrategies = null;
    }
  }
  const knownStrategyArgs = publishedStrategies ? strategyArgs.filter((k) => publishedStrategies.has(k)) : [];
  // The refusal runs before anything else, including help, so a mistyped paste
  // is caught by the first thing that reads it.
  const refusal = refuseSecretArgs(argv, { signatureArgs: [...signatureArgs, ...knownStrategyArgs] });
  if (refusal.refuse && cmd === "statusline") return statuslineRefusal();
  if (refusal.refuse) {
    console.error(c.red(c.bold("Refused.")) + " " + refusal.reason);
    for (const line of REFUSAL_ADVICE) console.error(c.dim("  " + line));
    if (strategyArgs.length > knownStrategyArgs.length) {
      console.error(
        c.dim(
          publishedStrategies
            ? "  If you meant a strategy key: it is not one the vault publishes (vaultbags get strategies lists them). A preset name (classic, growth, hard-money, income) always works."
            : "  If you meant a strategy key: the list of strategies could not be read to confirm it. Use the preset name, or try again."
        )
      );
    }
    return 2;
  }

  // A key in the environment is mentioned, not obeyed and not fatal. It was
  // almost certainly put there by another project, and refusing to run a
  // read-only command over it would break the tool for the people most likely
  // to use it while protecting nobody.
  // Not on the status line, which runs on every event of a session: the same
  // warning would repeat under the bar all day.
  const envWarning = cmd === "statusline" ? { warn: false } : warnSecretEnv(process.env);
  if (envWarning.warn) console.error(c.yellow(envWarning.reason));

  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    usage();
    return 0;
  }
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(pkg.version);
    return 0;
  }

  const params = {};
  for (const a of argv) {
    const m = a.match(/^--([A-Za-z0-9_]+)=(.*)$/);
    if (m) params[m[1]] = m[2];
  }

  switch (cmd) {
    case "verify": {
      // An option this command does not know is refused, never ignored: a
      // mistyped --body would otherwise leave the body unchecked and the
      // verdict silent about it. Only the option's name is echoed back.
      for (const a of argv) {
        if (!a.startsWith("-") || a === "--json" || a.startsWith("--json=")) continue;
        if (sub === "receipt" && /^--(body|question)(=|$)/.test(a)) continue;
        return usageError(`verify ${t(sub || "")}: unknown option ${t(a.split("=")[0])}`);
      }
      // Nor is an argument it does not read: a second token, or a file name
      // typed without its option, would otherwise be dropped and the verdict
      // silent about it. Only how many is said, never what they were.
      const reads = VERIFY_ARGUMENTS[sub];
      if (reads !== undefined && words.length - 2 > reads) {
        const extra = words.length - 2 - reads;
        return usageError(
          `verify ${sub} reads ${reads === 0 ? "no argument" : reads === 1 ? "one argument" : `${reads} arguments`}; ${extra} more ${extra === 1 ? "was" : "were"} given and would have been ignored`
        );
      }
      const render = params.json !== undefined || argv.includes("--json") ? printJson : printChecks;
      if (sub === "claim") {
        if (!arg) return usageError("verify claim needs a transaction signature");
        return render(await verifyClaim(arg, V));
      }
      if (sub === "allocation") {
        const date = arg || new Date().toISOString().slice(0, 10);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return usageError("the date must look like 2026-07-27");
        return render(await verifyAllocation(date, V));
      }
      if (sub === "strategy") {
        if (!arg || !/^([a-z][a-z-]{0,31}|[0-9a-f]{64})$/.test(arg)) {
          return usageError("verify strategy needs a preset (classic, growth, hard-money, income) or a 64-hex key");
        }
        const date = words[3] || new Date().toISOString().slice(0, 10);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return usageError("the date must look like 2026-07-27");
        return render(await verifyStrategy(arg, date, V));
      }
      if (sub === "reserves") {
        return render(await verifyReserves(V));
      }
      if (sub === "liquidity") {
        return render(await verifyLiquidity(V));
      }
      if (sub === "payouts") {
        if (arg && !/^\d{4}-\d{2}-\d{2}$/.test(arg)) return usageError("the date must look like 2026-07-27");
        return render(await verifyPayouts(arg || null, V));
      }
      if (sub === "receipt") {
        if (!arg) return usageError("verify receipt needs the token from a paid call's X-X402-Receipt header");
        if (argv.includes("--body") || argv.includes("--question")) {
          return usageError("give the file with an equals sign: --body=response.json --question=question.txt");
        }
        const delivered = {};
        for (const [flag, field] of [["body", "bodyText"], ["question", "questionText"]]) {
          if (params[flag] === undefined) continue;
          const read = readSavedFile(params[flag]);
          if (read.secret) {
            console.error(c.red(c.bold("Refused.")) + ` --${flag}: ` + read.reason);
            for (const line of REFUSAL_ADVICE) console.error(c.dim("  " + line));
            return 2;
          }
          if (!read.ok) return usageError(`--${flag}: ${read.reason}`);
          delivered[field] = read.text;
        }
        return render(await verifyReceipt(arg, V, delivered));
      }
      if (sub === "all") {
        return cmdVerifyAll(render);
      }
      if (sub === "report") {
        if (!arg || !/^\d{4}(-\d{2}-01)?$/.test(arg)) {
          return usageError("verify report needs a month, like 2026-06-01, or a year, like 2026");
        }
        return render(await verifyReport(arg, V));
      }
      if (sub === "pq") {
        const id = words[3] || "";
        if (!PQ_KINDS.includes(arg || "") || !isPqRecordId(arg, id)) {
          return usageError(
            "verify pq needs a kind and an id: decision 2026-12-09, strategy 2026-12-09:<64-hex key>, claims 2026-12-08, monthly 2026-11-01, annual 2026"
          );
        }
        return render(await verifyPq(arg, id, V));
      }
      return usageError(`unknown: verify ${sub || ""}`.trim());
    }
    case "allocation":
      return cmdAllocation();
    case "treasury":
      return cmdTreasury();
    case "reserves":
      return cmdReserves();
    case "brain-vs-flat":
      return cmdBrainVsFlat();
    case "receipt": {
      const extra = onlyReads("receipt", argv, 1, ["--json"]);
      if (extra) return usageError(extra);
      if (!sub) return usageError("receipt needs a claim's transaction signature");
      if (JWT_SHAPE.test(sub)) return usageError("that is a paid call's receipt; check it with: vaultbags verify receipt <jwt>");
      return cmdReceipt(sub, argv.includes("--json"));
    }
    case "xray": {
      const extra = onlyReads("xray", argv, 1);
      if (extra) return usageError(extra);
      if (!sub) return usageError("xray needs a token's mint address or a certified ticker, like NVDAx");
      return cmdXray(sub);
    }
    case "after-hours": {
      const extra = onlyReads("after-hours", argv, 0);
      if (extra) return usageError(extra);
      return cmdAfterHours();
    }
    case "wallet": {
      const extra = onlyReads("wallet", argv, 1);
      if (extra) return usageError(extra);
      if (!isWalletAddress(sub || "")) return usageError("wallet needs a public Solana address, never a key");
      return cmdWallet(sub);
    }
    case "ask": {
      const q = argv.slice(1).filter((a) => !a.startsWith("--")).join(" ").trim();
      if (!q) return usageError('ask needs a question, in quotes');
      return cmdAsk(q);
    }
    case "statusline": {
      // Only its own options, and no positional argument: anything else would
      // be ignored without a word, which is the rule this tool refuses. The
      // problem is said on the one line a status bar shows, not as the full
      // help, which a bar would print row by row.
      const lineError = (msg) => {
        console.log(`VaultBags | ${msg}`);
        return 2;
      };
      for (const a of argv.slice(1)) {
        if (a === "--refresh" || /^--wallet=/.test(a)) continue;
        return lineError(a.startsWith("-") ? `statusline: unknown option ${t(a.split("=")[0])}` : "statusline takes no argument; give the wallet as --wallet=<address>");
      }
      const wallet = (params.wallet ?? process.env.VB_WALLET ?? "").trim();
      // VB_WALLET is read here and nowhere else, so it is judged like an
      // argument: a key or a seed phrase put there is refused, never sent.
      if (params.wallet == null && wallet && refuseSecretArgs([wallet]).refuse) return statuslineRefusal();
      if (wallet && !isWalletAddress(wallet)) return lineError("the wallet (--wallet= or VB_WALLET) must be a public Solana address, never a key");
      return cmdStatusline(wallet || null, argv.includes("--refresh"));
    }
    case "doctor": {
      const extra = onlyReads("doctor", argv, 0, ["--json"]);
      if (extra) return usageError(extra);
      return cmdDoctor(argv.includes("--json"));
    }
    case "tools":
      return cmdTools();
    case "get": {
      if (!sub) return usageError("get needs a tool name; run `vaultbags tools` to list them");
      return cmdGet(sub, params);
    }
    default:
      return usageError(`unknown command: ${cmd}`);
  }
}

function usageError(msg) {
  console.error(`${msg}\n`);
  usage();
  return 2;
}

// The exit code is set, and then the process is left to end on its own.
//
// Calling process.exit() here looked harmless and was not: on Windows, exiting
// while an HTTP connection is still pooled aborts the runtime with a libuv
// assertion, so every failed command ended in a crash report that had nothing
// to do with the failure it was reporting. Measured rather than assumed: the
// natural exit costs about a second, which was the entire reason for forcing
// it. Nothing is gained by hurrying, and correctness is lost.
function finish(code) {
  process.exitCode = code;
}

// A verify command that could not finish has settled nothing: an endpoint that
// did not answer is not evidence against the vault, so it exits 3 like any
// other unsettled verdict, never 1, which a script would read as "the chain
// contradicts the claim". Other commands keep 1 for a failure.
const failureCode = () => (process.argv[2] === "verify" || process.argv[2] === "receipt" ? 3 : 1);

main()
  .then((code) => finish(code ?? 0))
  .catch((err) => {
    const message = err instanceof HttpError && err.status === 429 ? "rate limited; wait a moment and try again" : err?.message || String(err);
    // --json promises machine-readable output in every case, a failure
    // included, so a script never has to parse prose. A verify command that
    // could not run is unresolved, exactly as `verify all` reports a section
    // that errored; the exit code is the same one the human path gives.
    if (process.argv.some((a) => a === "--json" || a.startsWith("--json="))) {
      const status = err instanceof HttpError ? err.status : undefined;
      const out =
        process.argv[2] === "verify" || process.argv[2] === "receipt"
          ? { verdict: VERDICT.UNRESOLVED, ok: false, checks: [{ label: "could not run", state: "unresolved", detail: message }] }
          : { ok: false, error: message, ...(status ? { status } : {}) };
      console.log(JSON.stringify(out, null, 2));
      finish(failureCode());
      return;
    }
    if (err instanceof HttpError && err.status === 429) {
      console.error(c.yellow("Rate limited.") + " Wait a moment and try again.");
      finish(failureCode());
      return;
    }
    console.error(c.red("Error:") + " " + t(message));
    // Only a response this version cannot read is a reason to upgrade. A 404
    // (no record for that date or transaction) or a refused request is an
    // answer, and sending someone to reinstall over it points the wrong way.
    if (err instanceof TypeError) {
      console.error(c.dim("  This looks like a response-shape problem; upgrade: npm i -g vaultbags-cli@latest"));
    } else if (err instanceof HttpError && err.status === 404) {
      console.error(c.dim("  Nothing is on record for that; check the date, transaction or name."));
    }
    finish(failureCode());
  });
