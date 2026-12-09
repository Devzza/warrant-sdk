/**
 * index.mjs — the four verbs and the third state.
 *
 *   sign(grant, principalKey)        → a signed grant
 *   verify(grant, request, now, opt) → VALID | NO MATCH, with the reason
 *   revoke(grant)                    → a nullifier, publishable anywhere
 *   isRevoked(grant, store)          → true | false | UNKNOWN
 *
 * Everything is a plain value. No network, no wallet, no registry. The trust is
 * the principal's signature.
 *
 * Not quantum-safe: secp256k1 has a date. The grant names its algorithm (alg) so
 * it can migrate. Not retroactive: revocation stops the next use. It does not
 * undo the past use.
 */
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const VALID = "VALID";
export const NO_MATCH = "NO MATCH";
export const UNKNOWN = "UNKNOWN";

export { MemoryStore } from "./store.mjs";
export { split, combine } from "./shamir.mjs";

/** the algorithms this SDK can actually verify. a name here is a promise. */
const ALGS = { secp256k1 };

/** the fields that are covered by the signature. principal is inside, not beside. */
const SIGNED_FIELDS = [
  "principal",
  "agentKey",
  "scope",
  "ceiling",
  "unit",
  "expiresAt",
  "nonce",
  "alg",
];

const enc = new TextEncoder();
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const fromHex = (s) =>
  Uint8Array.from(Buffer.from(String(s).replace(/^0x/, ""), "hex"));

/** canonical body: fixed field order, no whitespace, one representation per value. */
function canonical(grant) {
  const out = {};
  for (const f of SIGNED_FIELDS) out[f] = grant[f] ?? null;
  return JSON.stringify(out);
}

function digest(grant) {
  return sha256(enc.encode(canonical(grant)));
}

export function generateKey() {
  const privateKey = secp256k1.utils.randomSecretKey();
  const publicKey = "0x" + hex(secp256k1.getPublicKey(privateKey, true));
  return { privateKey, publicKey };
}

/**
 * sign(grant, principalKey) → the grant with a `signature` field.
 * throws if alg is unknown, or if the principal is not the key's own public key.
 *
 * The signature is 64 bytes (r,s). The signer's public key travels in `principal`,
 * so a verifier proves authorship with verify()+recover-time checking of `principal`
 * — the principal field is itself covered by the digest, so it cannot be swapped.
 */
export function sign(grant, principalKey) {
  if (!ALGS[grant.alg]) throw new Error(`unknown algorithm: ${grant.alg}`);
  const priv = principalKey instanceof Uint8Array ? principalKey : fromHex(principalKey);
  const pub = "0x" + hex(secp256k1.getPublicKey(priv, true));
  if (String(grant.principal).toLowerCase() !== pub.toLowerCase()) {
    throw new Error("principal in the grant does not match the signing key");
  }
  const sig = secp256k1.sign(digest(grant), priv, { prehash: false });
  return { ...grant, signature: "0x" + hex(sig) };
}

/**
 * the nullifier of a grant: one per nonce, a hash, so it can be published without
 * revealing the receipt. revoke() and verify() agree on it.
 */
export function nullifierOf(grant) {
  return "0x" + hex(sha256(enc.encode("warrant/nullifier/v1\n" + grant.nonce)));
}

/** revoke(grant) → a nullifier string, publishable anywhere. */
export function revoke(grant) {
  return nullifierOf(grant);
}

/** isRevoked(grant, store) → true | false | UNKNOWN (store unreachable or absent). */
export function isRevoked(grant, store) {
  if (!store) return UNKNOWN;
  try {
    const nf = nullifierOf(grant);
    if (typeof store.has === "function") return store.has(nf) ? true : false;
    return UNKNOWN;
  } catch {
    return UNKNOWN;
  }
}

const sameKey = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();

/**
 * verify(grant, request, now, { store, record, singleUse }) → { status, reason, nullifier, revocation }
 *
 * request = { agentKey, scope, amount, unit }. `now` is a Date or epoch ms.
 * checks run in a fixed order so the reason is the first thing that failed.
 */
export function verify(grant, request, now, opts = {}) {
  const at = now instanceof Date ? now.getTime() : Number(now);
  const nf = nullifierOf(grant);
  const fail = (reason) => ({ status: NO_MATCH, reason, nullifier: nf, revocation: UNKNOWN });

  // 8 — the algorithm is checked first: an unknown alg is never a silent pass.
  const alg = ALGS[grant.alg];
  if (!alg) return fail("unknown algorithm");

  // signature: valid for the public key that carried the grant at sign time
  let sigOk = false;
  try {
    const sig = fromHex(grant.signature);
    if (sig.length !== 64) return fail("bad signature");
    sigOk = alg.verify(sig, digest(grant), fromHex(grant.principal), { prehash: false });
  } catch {
    sigOk = false;
  }
  if (!sigOk) return fail("bad signature");

  // 3 — the agent acting must be the one named in the grant
  if (!sameKey(request.agentKey, grant.agentKey)) return fail("agent key does not match");

  // scope is compared, never parsed
  if (request.scope !== grant.scope) return fail("scope does not match");

  // ceiling: amount and unit
  if (request.unit !== grant.unit) return fail("unit does not match");
  if (typeof request.amount !== "number" || request.amount > grant.ceiling) {
    return fail("over ceiling");
  }

  // 4 — expiry
  if (at >= grant.expiresAt) return fail("expired");

  // 5 / 5b — revocation, with UNKNOWN as an honest third state
  const revocation = isRevoked(grant, opts.store);
  if (revocation === true) return fail("revoked");

  // 9 — single use: exactly one caller claims the nonce, before the spend is recorded
  if (opts.singleUse) {
    if (!opts.store || typeof opts.store.claim !== "function") {
      return fail("no store to claim the nonce");
    }
    if (!opts.store.claim(grant.nonce)) return fail("nonce already used");
  }

  // 6 — record the spend. recording happens on VALID and never rolls back.
  if (opts.record && opts.store && typeof opts.store.record === "function") {
    opts.store.record(grant.nonce, request.amount);
  }

  return { status: VALID, reason: null, nullifier: nf, revocation };
}
