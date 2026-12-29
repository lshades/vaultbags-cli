// doctor: each thing a command needs, asked once. What these hold: something
// that could not be asked is never reported as working, a node on another
// network or without history is a problem, the site naming another signer is a
// problem, and no node URL (which may carry a key) is ever printed.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { examine, verdictOf, nodeLine, clockLine, signerLine, hostOf, MAINNET_GENESIS } from "../src/doctor.js";
import { TREASURY } from "../src/pinned.js";

const NOW = Date.parse("2026-12-29T19:10:00Z");
const defaults = { base: "https://vaultbags.app", rpc: "https://api.mainnet-beta.solana.com" };
const io = (over = {}) => ({
  nodeVersion: "v24.24.0",
  now: () => NOW,
  base: defaults.base,
  rpcUrl: defaults.rpc,
  defaults,
  site: async () => ({ ms: 80, dateMs: NOW, status: { parts: [{ key: "agent", verdict: "running", lastAt: "2026-12-29T19:00:47Z" }] } }),
  decision: async () => ({ receiptTx: "tx", expectedSigner: TREASURY }),
  mcpTools: async () => 53,
  genesis: async () => MAINNET_GENESIS,
  transaction: async () => ({ slot: 1 }),
  cacheDir: () => "/somewhere",
  wallet: "",
  isWallet: () => true,
  ...over,
});
const fails = () => { throw new Error("could not be reached"); };
const states = (lines) => lines.map((l) => l.state);
const find = (lines, re) => lines.find((l) => re.test(l.label));

test("everything working is all ok", async () => {
  const lines = await examine(io());
  assert.deepEqual([...new Set(states(lines))], ["ok"]);
  assert.equal(verdictOf(lines), "ok");
  assert.match(find(lines, /agent/).detail, /last round 9 minutes ago/);
});

test("what could not be asked is never ok", async () => {
  const site = await examine(io({ site: fails, decision: fails }));
  assert.equal(find(site, /^vaultbags\.app/).state, "problem");
  assert.equal(find(site, /the vault's agent/), undefined, "nothing is said about an agent nobody asked");
  assert.equal(verdictOf(site), "problem");
  assert.equal(find(await examine(io({ genesis: fails })), /Solana/).state, "problem");
  assert.equal(find(await examine(io({ transaction: fails })), /Solana/).state, "problem");
  assert.equal(find(await examine(io({ transaction: async () => null })), /Solana/).state, "problem");
  assert.equal(find(await examine(io({ mcpTools: fails })), /assistants/).state, "note");
  assert.equal(find(await examine(io({ site: async () => ({ ms: 1, dateMs: NOW, status: null }) })), /the vault's agent/).state, "problem");
});

test("another network, another signer and a wrong clock are problems", async () => {
  assert.match(find(await examine(io({ genesis: async () => "devnet" })), /Solana/).detail, /another network/);
  assert.equal(signerLine("someone else").state, "problem");
  assert.equal(signerLine(null).state, "note");
  assert.equal(clockLine(NOW, NOW + 60_000).state, "ok");
  assert.match(clockLine(NOW, NOW - 3 * 3600_000).detail, /3 hours behind/);
  assert.equal(clockLine(NaN, NOW).state, "note");
});

test("Node: too old is a problem, old for post-quantum is a note", () => {
  assert.equal(nodeLine("v16.20.0").state, "problem");
  assert.equal(nodeLine("v22.14.0").state, "note");
  assert.equal(nodeLine("v24.7.0").state, "note");
  assert.equal(nodeLine("v24.8.0").state, "ok");
  assert.equal(nodeLine("v26.0.0").state, "ok");
});

test("a node's URL is named by its host only", async () => {
  const lines = await examine(io({ rpcUrl: "https://node.example/v2/secret-key-in-the-path?api-key=another", genesis: fails }));
  const said = JSON.stringify(lines);
  assert.match(said, /node\.example \(VB_RPC\)/);
  assert.doesNotMatch(said, /secret-key|another"|api-key/);
  assert.equal(hostOf("not a url"), "not a URL");
});

test("a VB_WALLET that is not an address is a problem, and is not printed", async () => {
  const lines = await examine(io({ wallet: "something-private", isWallet: () => false }));
  assert.equal(find(lines, /VB_WALLET/).state, "problem");
  assert.doesNotMatch(JSON.stringify(lines), /something-private/);
});

test("the command: unreachable ends in 1, an unknown option in 2", () => {
  const bin = fileURLToPath(new URL("../bin/vaultbags.js", import.meta.url));
  const run = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: "utf8", env: { ...process.env, VB_BASE: "http://127.0.0.1:9", VB_RPC: "http://127.0.0.1:9/key", NO_COLOR: "1" } });
  const r = run("doctor", "--json");
  assert.equal(r.status, 1);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, false);
  assert.doesNotMatch(r.stdout, /9\/key/);
  assert.equal(run("doctor", "--fix").status, 2);
});
