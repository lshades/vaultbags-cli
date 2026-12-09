// Post-quantum signed records: what `verify pq` checks before it asks the
// record's own verifier. Node's crypto only, no IO; unit-tested by
// test/pq.test.mjs.
//
// Every record VaultBags stamps on Solana (a daily decision, a strategy's daily
// decision, a day of claims, a month's or a year's books) is also signed with
// SLH-DSA-SHA2-128f (FIPS 205), NIST's hash-based signature standard, based
// on SPHINCS+. The signed message is "vaultbags:pq:v1:" followed by the
// memo the treasury stamped. The key is pinned in src/pinned.js, never read
// from the API.
//
// node:crypto signs and verifies SLH-DSA from Node 24.8.0. On an older Node
// the check cannot run, and says so instead of passing.

import crypto from "node:crypto";
import { PQ_PUBLIC_KEY, PQ_FINGERPRINT } from "./pinned.js";

export const PQ_PREFIX = "vaultbags:pq:v1:";
export const PQ_KINDS = ["decision", "strategy", "claims", "monthly", "annual"];
export const PQ_SIGNATURE_BYTES = 17088;
// DER SubjectPublicKeyInfo of id-slh-dsa-sha2-128f (2.16.840.1.101.3.4.3.21)
// up to the 32 raw key bytes.
const SPKI_PREFIX = Buffer.from("3030300b0609608648016503040315032100", "hex");

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const realDay = (s) => {
  if (typeof s !== "string" || !DAY.test(s)) return false;
  const t = Date.parse(`${s}T00:00:00.000Z`);
  return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === s;
};

// The id of a record of each kind.
export function isPqRecordId(kind, id) {
  if (typeof id !== "string") return false;
  switch (kind) {
    case "decision":
    case "claims":
      return realDay(id);
    case "strategy": {
      const [day, key, extra] = id.split(":");
      return extra === undefined && realDay(day || "") && /^[0-9a-f]{64}$/.test(key || "");
    }
    case "monthly":
      return realDay(id) && id.endsWith("-01");
    case "annual":
      return /^\d{4}$/.test(id) && Number(id) >= 2026;
    default:
      return false;
  }
}

export const memoOfPqMessage = (message) =>
  typeof message === "string" && message.startsWith(PQ_PREFIX) ? message.slice(PQ_PREFIX.length) : null;

// Whether a memo is the stamp of exactly this record: its kind's tag and the
// record's id, in the shape the treasury writes.
export function memoNamesRecord(kind, id, memo) {
  if (!isPqRecordId(kind, id) || typeof memo !== "string") return false;
  const h = "[0-9a-f]{64}";
  const [day, key] = id.split(":");
  const shapes = {
    decision: `^vaultbags:alloc:v1:${id}:g[0-9]+s[0-9]+u[0-9]+:${h}$`,
    strategy: `^vaultbags:strategy:v1:${day}:${key}:${h}$`,
    claims: `^vaultbags:claims:v1:${id}:[0-9]+:${h}$`,
    monthly: `^vaultbags:monthly:v1:${id}:${h}$`,
    annual: `^vaultbags:annual:v1:${id}:${h}$`,
  };
  return new RegExp(shapes[kind]).test(memo);
}

const keyFromRaw = (raw) =>
  crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: "der", type: "spki" });

// The pinned key is the one its pinned fingerprint names.
export function pinnedKeyConsistent() {
  const raw = Buffer.from(PQ_PUBLIC_KEY, "base64");
  return raw.length === 32 && crypto.createHash("sha256").update(raw).digest("hex") === PQ_FINGERPRINT;
}

// Whether this Node reads and verifies SLH-DSA keys.
export function pqVerifierAvailable() {
  try {
    return keyFromRaw(Buffer.from(PQ_PUBLIC_KEY, "base64")).asymmetricKeyType === "slh-dsa-sha2-128f";
  } catch {
    return false;
  }
}

// A signature over `message` by the 32-byte key `rawBase64`: true or false.
export function verifyWithKey(rawBase64, message, signatureBase64) {
  const raw = Buffer.from(String(rawBase64 ?? ""), "base64");
  const sig = Buffer.from(String(signatureBase64 ?? ""), "base64");
  if (raw.length !== 32 || sig.length !== PQ_SIGNATURE_BYTES || typeof message !== "string") return false;
  try {
    return crypto.verify(null, Buffer.from(message, "utf8"), keyFromRaw(raw), sig);
  } catch {
    return false;
  }
}

// A signature by the pinned key.
export const verifyPqSignature = (message, signatureBase64) => verifyWithKey(PQ_PUBLIC_KEY, message, signatureBase64);
