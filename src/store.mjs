/**
 * store.mjs — where a seller keeps what it has seen: nullifiers and spends.
 *
 * The SDK does not choose a database. It chooses three operations (`has`, `add`,
 * `spent`) and ships one in-memory implementation so the tests are real. A seller
 * plugs in its own store (SQLite, Postgres, a file) by matching this shape.
 *
 * `MemoryStore.claim()` is synchronous on purpose: the Node event loop is one
 * thread, so two verifiers racing on the same nonce both hit the same map in
 * order. One gets `true`, the other `false`. That is test 9 — and it is about the
 * seller, not the SDK. An integrator with real parallelism guarantees the same
 * with a unique index on `nonce`, not with a lock here.
 */
export class MemoryStore {
  #nullifiers = new Set();
  #spends = new Map();
  #used = new Set();

  add(nullifier) {
    this.#nullifiers.add(nullifier);
  }

  has(nullifier) {
    return this.#nullifiers.has(nullifier);
  }

  record(nonce, amount) {
    this.#spends.set(nonce, (this.#spends.get(nonce) ?? 0) + amount);
  }

  spent(nonce) {
    return this.#spends.get(nonce) ?? 0;
  }

  /** returns true if this caller claimed the nonce, false if it was already used. */
  claim(nonce) {
    if (this.#used.has(nonce)) return false;
    this.#used.add(nonce);
    return true;
  }
}
