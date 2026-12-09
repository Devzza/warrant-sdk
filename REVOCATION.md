# The revocation endpoint — the layer that is licenced

> The SDK (AGPL, free) proves a grant can be **verified**. This endpoint proves a grant can be
> **revoked** — operated and paid for. The licence is the revocation layer, not the repo.

**THE LINE:** *the SDK proves a grant can be verified. this proves a grant can be revoked — and
that is the act with consequence an operator pays for.*

## Run it (local only)

```
node bin/revocation.mjs --port 8787 --store .warrant/nullifiers.json
```

One process, one port. No auth (prototype). No wallet, no chain calls, no deployment.

## The three endpoints

| method | path | body | response |
|---|---|---|---|
| POST | `/revoke` | `{ "grantId": "g-1", "nonce": "n-1" }` | `{ grantId, revoked, since, nullifier }` |
| GET | `/status/:grantId` | — | `{ grantId, revoked, since, nullifier }` |
| GET | `/health` | — | `{ ok, version }` |

### The JSON, stable

```
POST /revoke  → 200
{ "grantId": "g-1", "revoked": true,
  "since": "2026-12-09T09:26:07.076Z",
  "nullifier": "0xa19fea5b…c86e1" }

GET /status/g-1 → 200
{ "grantId": "g-1", "revoked": true,
  "since": "2026-12-09T09:26:07.076Z",
  "nullifier": "0xa19fea5b…c86e1" }

GET /status/never-seen → 200
{ "grantId": "never-seen", "revoked": false, "since": null, "nullifier": null }

GET /health → 200
{ "ok": true, "version": "0.1.0" }
```

## How the store is keyed — the decision

**The key is the nonce / nullifier: the act that is revoked.** A `grantId` is only a grouping
over the nonces that belong to it.

- `POST /revoke` records **one act**. Idempotent **per nullifier**: the same nonce twice returns
  `200` with the *first* `since`.
- `GET /status/:grantId` is `revoked:true` if **any** of its nonces is revoked, with
  `since` = the **oldest** revoked nonce — "when it stopped being valid", not the last.
- Persistence saves **nonces**, never grants. On restart, the grant view is rebuilt from the nonce
  index.
- **Multi-chain by value:** each chain's nonce of the same grant is a different act — a different
  entry under the same `grantId`. The store holds no chain knowledge.

Why aggregated by grant: a grant is not one act, it is an authorisation that emits many acts. A
seller asks about the grant; the answer is "has any act under it been revoked, and since when".
Revoking is per act; answering is per grant.

## The store interface (swappable)

The endpoint never learns which store it got. A production operator implements:

```
revoke(grantId, nullifier) → { revoked, changed, since, nullifier }   // idempotent per nullifier
status(grantId)            → { grantId, revoked, since, nullifier }   // aggregated, oldest since
all()                      → every nonce record
```

`createFileStore` in `src/nullifier-store.mjs` is the prototype: in-memory plus a JSON file,
rewritten atomically on every change.

## SLA — documented, not operated

This is a prototype. There is no uptime guarantee behind it. The document describes what an
operated instance promises; the instance does not yet exist.

```
availability     target 99.9% monthly on the operated instance (not this prototype)
latency          p99 < 100 ms for GET /status on a warm index
consistency      POST /revoke is durable before 200 (write-ahead to the store, then respond)
durability       a revocation survives restart (proved by test, local file)
read-your-write  GET /status reflects a POST /revoke immediately after it returns
replication      operator's choice; the interface is the contract, not the backend
backups          operator's choice; the nullifier set is append-only, never shrinks
```

The SLA is what the licence covers: **the running of it**. Nothing here is deployed.

## Boundaries (hard)

- Not a wallet. Not a network. Not a payment rail. Holds no key, moves no money.
- No auth yet — prototype to validate.
- One process, one port. Local tests only.
- AGPL, and the two README sentences stay: **not quantum-safe** (the grant names its `alg` so it
  can migrate) · **not retroactive** (revocation stops the next use; it does not undo the past
  use — a spend made before revoke stands, and the SDK proves it).

## Tests

```
node --test test/revocation.test.mjs    → 7 pass
node --test test/warrant.test.mjs       → 10 pass   (the SDK, untouched)
```

The revocation tests:

```
GET /health → { ok:true, version }
POST /revoke { grantId, nonce } → 200; GET /status → revoked:true with since
double revoke → 200, not error; since is unchanged          (idempotent per nullifier)
GET /status/:unknown → revoked:false, since:null
POST /revoke with no nonce → 400, and the body explains
revoke → restart → /status still revoked                     (file persistence via nonces)
same grantId, two different nonces → both revoke, by value   (multi-chain by value)
```
