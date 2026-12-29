// `vaultbags doctor`: is everything this tool needs working, on this machine?
//
// A verdict rests on two reads (vaultbags.app and Solana) and on this computer:
// its Node, its clock (the daily checks ask for today's date), and the folder
// the status line keeps its figures in. When one of them is off, a command fails
// far from the cause. This asks each of them once and says what to do.
//
// Three states: ok, a note (something to know, nothing is broken) and a problem
// (some command will not work until it is fixed). What could not be asked is a
// problem that says so, never an ok.
//
// It prints no address, no key and no full RPC URL: a private node's URL often
// carries its key, so only the host is shown.

import { TREASURY } from "./pinned.js";

// Solana mainnet's genesis hash, whose first 32 characters are its CAIP-2 name.
// An RPC on another network answers every question politely and finds nothing.
export const MAINNET_GENESIS = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
export const PQ_NODE = [24, 8];
export const MIN_NODE = [18, 0];
export const MAX_SKEW_MS = 2 * 60 * 1000;

const line = (state, label, detail = null, fix = null) => ({ state, label, detail, fix });
export const hostOf = (url) => {
  try {
    return new URL(url).host || "not a URL";
  } catch {
    return "not a URL";
  }
};
const atLeast = (version, [major, minor]) => {
  const [a, b] = String(version).replace(/^v/, "").split(".").map(Number);
  return a > major || (a === major && b >= minor);
};
const span = (ms) => {
  const m = Math.round(Math.abs(ms) / 60000);
  return m < 120 ? `${m} minute${m === 1 ? "" : "s"}` : `${Math.round(m / 60)} hours`;
};

export function nodeLine(version) {
  if (!atLeast(version, MIN_NODE)) return line("problem", `Node ${version}`, "this tool needs Node 18 or newer", "install the current Node from nodejs.org");
  if (!atLeast(version, PQ_NODE)) return line("note", `Node ${version}`, "everything works except verify pq, which needs Node 24.8 or newer");
  return line("ok", `Node ${version}`);
}

export function clockLine(serverMs, localMs) {
  if (!Number.isFinite(serverMs)) return line("note", "this computer's clock", "could not be compared: the server did not say its time");
  const skew = localMs - serverMs;
  if (Math.abs(skew) <= MAX_SKEW_MS) return line("ok", "this computer's clock");
  return line("problem", "this computer's clock", `${span(skew)} ${skew > 0 ? "ahead" : "behind"}, so "today" can be another day here`, "turn on automatic time in the system settings");
}

/** What the site says about the agent: `status` is /api/status, already read. */
export function agentLine(status, nowMs) {
  const agent = Array.isArray(status?.parts) ? status.parts.find((p) => p?.key === "agent") : null;
  if (!agent) return line("problem", "the vault's agent", "its status could not be read", "try again in a minute");
  const at = Date.parse(agent.lastAt || "");
  const when = Number.isFinite(at) ? `last round ${nowMs - at < 60000 ? "just now" : `${span(nowMs - at)} ago`}` : null;
  return agent.verdict === "running" ? line("ok", "the vault's agent", when) : line("note", "the vault's agent", `reported as ${agent.verdict || "unknown"}${when ? `, ${when}` : ""}`);
}

export function signerLine(expected) {
  if (!expected) return line("note", "the wallet that signs the records", "the site did not name one just now");
  if (expected === TREASURY) return line("ok", "the wallet that signs the records", "the site names the one pinned in this tool");
  return line("problem", "the wallet that signs the records", "the site names another wallet than the one pinned in this tool", "do not trust a record it signed; check github.com/lshades/vaultbags-cli for a new version");
}

/**
 * Asks everything once. `io` is what it reads through, so a test can answer
 * instead of the network: { nodeVersion, now, base, rpcUrl, site, mcpTools,
 * genesis, transaction, cacheDir, wallet, isWallet }.
 */
export async function examine(io) {
  const attempt = async (fn) => {
    try {
      return { value: await fn() };
    } catch (e) {
      return { error: e?.message || String(e) };
    }
  };
  const [site, decision, tools, genesis] = await Promise.all([
    attempt(() => io.site()),
    attempt(() => io.decision()),
    attempt(() => io.mcpTools()),
    attempt(() => io.genesis()),
  ]);
  const out = [nodeLine(io.nodeVersion)];
  const custom = (url, usual) => (url === usual.url ? "" : ` (${usual.name})`);

  if (site.error) out.push(line("problem", hostOf(io.base), site.error, io.base === io.defaults.base ? "check the connection, or a proxy in the way" : "VB_BASE points here; unset it to use vaultbags.app"));
  else {
    out.push(line("ok", `${hostOf(io.base)}${custom(io.base, { url: io.defaults.base, name: "VB_BASE" })}`, `answered in ${site.value.ms} ms`));
    out.push(clockLine(site.value.dateMs, io.now()));
    out.push(agentLine(site.value.status, io.now()));
    out.push(decision.error ? line("note", "the wallet that signs the records", `today's decision could not be read: ${decision.error}`) : signerLine(decision.value?.expectedSigner));
  }

  const rpcName = `Solana, through ${hostOf(io.rpcUrl)}${custom(io.rpcUrl, { url: io.defaults.rpc, name: "VB_RPC" })}`;
  const own = io.rpcUrl !== io.defaults.rpc;
  if (genesis.error) out.push(line("problem", rpcName, genesis.error, own ? "VB_RPC points here; check the URL, or unset it" : "the public node may be busy: wait a minute, or set VB_RPC to a node of yours"));
  else if (genesis.value !== MAINNET_GENESIS) out.push(line("problem", rpcName, "it serves another network, not Solana mainnet", "set VB_RPC to a mainnet node, or unset it"));
  else {
    // The check every verdict ends in: can this node still read an anchor?
    const tx = decision.value?.receiptTx;
    const read = tx ? await attempt(() => io.transaction(tx)) : null;
    if (!read) out.push(line("ok", rpcName, "on mainnet; no stamp of today to read yet"));
    else if (read.error) out.push(line("problem", rpcName, `on mainnet, but today's stamp could not be read: ${read.error}`, "wait a minute and try again"));
    else if (!read.value) out.push(line("problem", rpcName, "on mainnet, but it does not have today's stamp", "use a node that keeps transaction history"));
    else out.push(line("ok", rpcName, "on mainnet, and it reads today's stamp"));
  }

  out.push(
    tools.error ? line("note", "the connection for AI assistants", tools.error)
      : tools.value > 0 ? line("ok", "the connection for AI assistants", `${tools.value} tools; add it with: claude mcp add --transport http vaultbags ${io.base}/api/mcp`)
        : line("note", "the connection for AI assistants", "it answered without tools")
  );
  out.push(io.cacheDir() ? line("ok", "the status line's folder") : line("note", "the status line's folder", "it cannot keep its figures here, so the status line stays empty"));
  if (io.wallet) out.push(io.isWallet(io.wallet) ? line("ok", "VB_WALLET", "a public address") : line("problem", "VB_WALLET", "it is not a public Solana address", "set it to an address, never to a key"));
  return out;
}

export const verdictOf = (lines) => (lines.some((l) => l.state === "problem") ? "problem" : "ok");
