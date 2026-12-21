// The identities a verdict depends on, pinned in this file rather than read
// from vaultbags.app.
//
// An anchor is a memo, and a memo is free text any wallet can write. What makes
// one an anchor is WHO signed it. If the tool asked the API which wallet that
// should be, a dishonest endpoint could name a wallet of its own, stamp a memo
// from it, and the tool would check the stamp against the signer the accused
// chose. So the signer is fixed here, where changing it takes a release anyone
// can read.
//
// The same reasoning covers the liquidity lock. "The lock ran" is read from the
// program's own log line, and that line only means something when the program
// emitting it is the pool program. Any program can print any text.
//
// Both were copied by code, not by hand, when pinned: the treasury from the
// public verification scripts vaultbags.app serves (where it was checked against
// the site's published treasury and against the signer of a real anchor), and
// the pool program from Meteora's own SDK (checked against a real lock
// transaction of the protocol's position, whose logs name it).

// Signs every decision, claims-day, monthly and strategy anchor.
export const TREASURY = "Bd7PmDUuvpGjFvHmoi59YCLGvjsShXrsopebg8kjaDWG";

// Meteora DAMM v2: the pool program that holds the protocol's locked position.
export const DAMM_V2_PROGRAM = "cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG";

// The post-quantum key that signs stamped records (SLH-DSA-SHA2-128f,
// FIPS 205): its 32 raw bytes in base64 and their sha256. Copied by code from
// lib/pqKeys.js in the VaultBags repository, the one owner, whose build fails
// if this copy ever disagrees with it.
export const PQ_PUBLIC_KEY = "1GG/Qxs0JFMztS11sp7vF0hhWtrX5MHDhtUZuPZOmSs=";
export const PQ_FINGERPRINT = "750937b3c8d9d35b75b185154456adb2798aab48d34a934fff8326b7731daa15";

// The three assets a claim pays, by mint, with the decimals each mint stores its
// amounts in. A receipt is printed from the claim record's raw units, so the
// name beside an amount never comes from a response. Copied by code from
// lib/constants.js in the VaultBags repository; the decimals are the mints' own,
// read from Solana.
export const ASSETS = {
  "GoLDppdjB1vDTPSGxyMJFqdnj134yH6Prg9eqsGDiw6A": { key: "gold", name: "Gold", symbol: "GOLD", decimals: 6 },
  "XsoCS1TfEyfFhfvj8EtZ528L3CaKBDBRqRapnBbDF2W": { key: "spyx", name: "S&P 500", symbol: "SPYx", decimals: 8 },
  "A1KLoBrKBde8Ty9qtNQUtq3C2ortoC3u7twggz7sEto6": { key: "usdy", name: "US Treasuries", symbol: "USDY", decimals: 6 },
};
