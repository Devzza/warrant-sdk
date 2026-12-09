/**
 * nullifier-store.mjs — where the revocation endpoint keeps what has been revoked.
 *
 * THE DECISION (centre, 2026-12-09): the key is the NONCE/nullifier — the act that
 * is revoked. A grantId is only a grouping over the nonces that belong to it.
 * `revoke` is idempotent per nullifier, not per grant.
 *
 *   POST /revoke            records ONE act (one nullifier).
 *   GET  /status/:grantId   revoked:true if ANY of its nonces is revoked, with
 *                           since = the OLDEST revoked nonce ("when it stopped
 *                           being valid"), not the last.
 *
 * The store is an interface, not a database. Operations:
 *
 *   revoke(grantId, nullifier) → { revoked, since, changed, nullifier }  idempotent
 *   status(grantId)            → { grantId, revoked, since, nullifier }
 *   all()                      → every nonce record (for persistence/inspection)
 *
 * `createFileStore` is the prototype: in-memory + a JSON file rewritten on every
 * change, so a local restart does not lose a revocation. Persistence saves NONCES,
 * never grants; on load, the grant view is rebuilt from the nonce index.
 *
 * multi-chain by VALUE: a nullifier is a key. There is no chain knowledge here.
 * Each chain's nonce of the same grant is a different act, stored as a different
 * entry under the same grantId grouping.
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync } from "node:fs";
import { dirname } from "node:path";

export function createFileStore(file) {
  /**
   * keyed by nullifier. value: { nullifier, grantId, since }.
   * @type {Map<string, {nullifier:string, grantId:string, since:string}>}
   */
  const byNullifier = new Map();

  // load — the file holds nonces, not grants
  if (existsSync(file)) {
    let raw;
    try {
      raw = JSON.parse(readFileSync(file, "utf8"));
    } catch {
      raw = { entries: [] };
    }
    for (const e of raw.entries ?? []) {
      if (e && typeof e.nullifier === "string" && typeof e.grantId === "string") {
        byNullifier.set(e.nullifier, e);
      }
    }
  }

  function persist() {
    mkdirSync(dirname(file), { recursive: true });
    const body = JSON.stringify(
      { schema: "warrant/revocations/v1", entries: [...byNullifier.values()] },
      null,
      2,
    );
    const tmp = `${file}.tmp`;
    writeFileSync(tmp, body);
    renameSync(tmp, file);
  }

  /** all records of one grant, oldest first. */
  function forGrant(grantId) {
    const rows = [];
    for (const e of byNullifier.values()) if (e.grantId === grantId) rows.push(e);
    rows.sort((a, b) => (a.since < b.since ? -1 : a.since > b.since ? 1 : 0));
    return rows;
  }

  return {
    /** idempotent per nullifier: revoking the same nonce twice returns the FIRST since. */
    revoke(grantId, nullifier) {
      const existing = byNullifier.get(nullifier);
      if (existing) {
        return { revoked: true, changed: false, since: existing.since, nullifier };
      }
      const entry = { nullifier, grantId, since: new Date().toISOString() };
      byNullifier.set(nullifier, entry);
      persist();
      return { revoked: true, changed: true, since: entry.since, nullifier };
    },

    /** aggregated view: revoked if ANY nonce of the grant is revoked. */
    status(grantId) {
      const rows = forGrant(grantId);
      if (!rows.length) return { grantId, revoked: false, since: null, nullifier: null };
      const oldest = rows[0]; // "when it stopped being valid"
      return { grantId, revoked: true, since: oldest.since, nullifier: oldest.nullifier };
    },

    all() {
      return [...byNullifier.values()];
    },
  };
}
