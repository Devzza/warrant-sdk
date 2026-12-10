# Warrant

A **grant** is an authorisation a principal gives an agent: *this agent may do this much,
of this kind, until this date*. The principal signs it on their own device. The agent
carries it. A seller verifies it **offline** — signature, scope, ceiling, expiry — and
records that its nonce was used. A revoked grant is announced by publishing its
**nullifier**. No network is joined, no wallet is registered, no issuer approves.

The trust is the principal's signature.

```
grant = { principal, agentKey, scope, ceiling, unit, expiresAt, nonce, alg, signature? }
```

## Quickstart

```bash
git clone https://github.com/Devzza/warrant-sdk && cd warrant-sdk
npm install
npm test                                      # 17/17
npx warrant keygen                    > key.json
npx warrant sign grant.json key.json  > signed.json
npx warrant verify signed.json request.json    # VALID | NO MATCH
```

From code (Node ≥ 20):

```js
import { sign, verify, revoke } from 'warrant-sdk';   // npm install github:Devzza/warrant-sdk
```

## Verbs

```js
sign(grant, principalKey)              → a signed grant
verify(grant, request, now, opts?)     → VALID | NO MATCH, with the reason
revoke(grant)                          → a nullifier, publishable anywhere
isRevoked(grant, store)                → true | false | UNKNOWN
```

`UNKNOWN` is a state, not an error. A seller with no nullifier store can say *"I trusted
only the expiry"* — and that is honest.

## From the command line

```
warrant keygen                                  > key.json
warrant sign grant.json key.json                > signed.json
warrant verify signed.json request.json [now]   → VALID | NO MATCH (reason)
warrant revoke signed.json                      → 0x<nullifier>
```

## Tests

```
npm test
```

The test file is the specification. Each test name is one sentence of what the SDK does.

## Two sentences that stay

**Not quantum-safe:** secp256k1 has a date. The grant names its algorithm (`alg`) so it
can migrate. **Not retroactive:** revocation stops the next use. It does not undo the
past use.

## What it is not

It does not prove that the agent *is* someone. It proves that a specific principal
authorised a specific act, bounded and finite. It holds no keys, moves no money, joins
no network.

Licence: AGPL-3.0-or-later.
