import test from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { split, combine } from "../src/shamir.mjs";
import {
  sign,
  verify,
  revoke,
  isRevoked,
  generateKey,
  MemoryStore,
  UNKNOWN,
  VALID,
  NO_MATCH,
} from "../src/index.mjs";

const T0 = Date.parse("2026-12-08T10:00:00.000Z");

function freshKey() {
  return generateKey();
}

/** a grant body for a principal key (not yet signed). */
function body(pub, over = {}) {
  return {
    principal: pub,
    agentKey: "0x" + "11".repeat(33),
    scope: "translate:en-es",
    ceiling: 500,
    unit: "usdc-cents",
    expiresAt: T0 + 86_400_000,
    nonce: "nonce-1",
    alg: "secp256k1",
    ...over,
  };
}

function signed(over = {}) {
  const k = freshKey();
  const grant = body(k.publicKey, over);
  return { grant: sign(grant, k.privateKey), key: k };
}

const req = (grant, over = {}) => ({
  agentKey: grant.agentKey,
  scope: grant.scope,
  amount: grant.ceiling,
  unit: grant.unit,
  ...over,
});

/* ---------------------------------------------------------------- 1 */
test("1  a well-formed, in-scope, under-ceiling, unexpired grant → VALID", () => {
  const { grant } = signed();
  const r = verify(grant, req(grant), T0);
  assert.equal(r.status, VALID);
  assert.equal(r.reason, null);
});

/* ---------------------------------------------------------------- 2 */
test("2  the ceiling changed in the grant → NO MATCH", () => {
  const { grant } = signed();
  const r = verify({ ...grant, ceiling: 50_000 }, req(grant), T0);
  assert.equal(r.status, NO_MATCH);
  assert.equal(r.reason, "bad signature");
});

/* ---------------------------------------------------------------- 3 */
test("3  another agentKey with the same scope → NO MATCH", () => {
  const { grant } = signed();
  const r = verify(grant, req(grant, { agentKey: "0x" + "22".repeat(33) }), T0);
  assert.equal(r.status, NO_MATCH);
  assert.equal(r.reason, "agent key does not match");
});

/* ---------------------------------------------------------------- 4 */
test("4  now > expiresAt → NO MATCH", () => {
  const { grant } = signed();
  const r = verify(grant, req(grant), grant.expiresAt + 1);
  assert.equal(r.status, NO_MATCH);
  assert.equal(r.reason, "expired");
});

/* ---------------------------------------------------------------- 5 */
test("5  after revoke, isRevoked → true, verify → NO MATCH (nullifier in store)", () => {
  const { grant } = signed();
  const store = new MemoryStore();
  const nf = revoke(grant);
  assert.equal(verify(grant, req(grant), T0, { store }).nullifier, nf);

  store.add(nf);
  assert.equal(isRevoked(grant, store), true);
  const r = verify(grant, req(grant), T0, { store });
  assert.equal(r.status, NO_MATCH);
  assert.equal(r.reason, "revoked");
});

/* ---------------------------------------------------------------- 5b */
test("5b  isRevoked with no store → UNKNOWN; verify passes on the other checks", () => {
  const { grant } = signed();
  assert.equal(isRevoked(grant, null), UNKNOWN);
  const r = verify(grant, req(grant), T0);
  assert.equal(r.status, VALID);
  assert.equal(r.revocation, UNKNOWN);
});

/* ---------------------------------------------------------------- 6 */
test("6  the spend made before revoke is still recorded and provable (not undone)", () => {
  const { grant } = signed();
  const store = new MemoryStore();
  const first = verify(grant, req(grant, { amount: 100 }), T0, { store, record: true });
  assert.equal(first.status, VALID);
  assert.equal(store.spent(grant.nonce), 100);

  store.add(revoke(grant));
  const after = verify(grant, req(grant, { amount: 100 }), T0, { store, record: true });
  assert.equal(after.status, NO_MATCH);
  assert.equal(after.reason, "revoked");
  assert.equal(store.spent(grant.nonce), 100);
});

/* ---------------------------------------------------------------- 7 */
test("7  2-of-3 shares reconstruct and sign → VALID; 1 share does not", () => {
  const secret = freshKey().privateKey;
  const shares = split(secret, 3, 2);
  const recovered = combine(shares.slice(0, 2));
  assert.deepEqual(recovered, secret);

  const grant = body("0x" + Buffer.from(secp256k1.getPublicKey(secret, true)).toString("hex"));
  const signed2of3 = sign(grant, recovered);
  assert.equal(verify(signed2of3, req(grant), T0).status, VALID);

  // one share is not the key: any reconstruction from it alone is not the principal's
  let alien = null;
  try {
    alien = sign(grant, shares[0].slice(1));
  } catch (e) {
    alien = e; // signing with a non-key must throw, not pretend
  }
  if (alien instanceof Error) {
    assert.match(alien.message, /principal in the grant does not match/);
  } else {
    assert.equal(verify(alien, req(grant), T0).status, NO_MATCH);
    assert.equal(verify(alien, req(grant), T0).reason, "bad signature");
  }
});

/* ---------------------------------------------------------------- 8 */
test("8  alg replaced with an unknown value → NO MATCH, 'unknown algorithm'", () => {
  const { grant } = signed();
  const r = verify({ ...grant, alg: "dilithium9" }, req(grant), T0);
  assert.equal(r.status, NO_MATCH);
  assert.equal(r.reason, "unknown algorithm");

  // a grant signed under an unknown alg must never silently pass either
  const k = freshKey();
  const g2 = body(k.publicKey, { alg: "emos-signs" });
  assert.throws(() => sign(g2, k.privateKey), /unknown algorithm/);
  const handSigned = { ...g2, signature: "0x" + "ab".repeat(64) };
  assert.equal(verify(handSigned, req(handSigned), T0).reason, "unknown algorithm");
});

/* ---------------------------------------------------------------- 9 */
test("9  two verifiers in parallel record the same nonce → exactly one wins", async () => {
  const { grant } = signed();
  const store = new MemoryStore();
  const request = req(grant, { amount: 500 });
  const run = () => verify(grant, request, T0, { store, record: true, singleUse: true });

  const results = await Promise.all([
    new Promise((r) => setImmediate(() => r(run()))),
    new Promise((r) => setImmediate(() => r(run()))),
  ]);

  const wins = results.filter((r) => r.status === VALID);
  const losses = results.filter((r) => r.status === NO_MATCH);
  assert.equal(wins.length, 1);
  assert.equal(losses.length, 1);
  assert.equal(losses[0].reason, "nonce already used");
});
