#!/usr/bin/env node
/**
 * warrant — the SDK, from the command line.
 *
 *   warrant keygen                          → { privateKey, publicKey } on stdout (json)
 *   warrant sign    <grant.json> <key.json>  → the signed grant on stdout
 *   warrant verify  <grant.json> <request.json> [now]  → VALID | NO MATCH <reason>
 *   warrant revoke  <grant.json>             → the nullifier
 *
 * A grant is a JSON file; a key is what `keygen` emitted. No hidden state.
 */
import { readFileSync } from "node:fs";
import { sign, verify, revoke, generateKey } from "../src/index.mjs";

const [, , cmd, ...args] = process.argv;
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));

function keyFrom(o) {
  // accept the emitted json, or a bare private key in hex
  if (typeof o === "string") return o;
  return o.privateKey;
}

switch (cmd) {
  case "keygen": {
    const k = generateKey();
    process.stdout.write(JSON.stringify({ privateKey: "0x" + Buffer.from(k.privateKey).toString("hex"), publicKey: k.publicKey }, null, 2) + "\n");
    break;
  }
  case "sign": {
    const grant = readJson(args[0]);
    const key = keyFrom(readJson(args[1]));
    process.stdout.write(JSON.stringify(sign(grant, key), null, 2) + "\n");
    break;
  }
  case "verify": {
    const grant = readJson(args[0]);
    const request = readJson(args[1]);
    const now = args[2] ? Number(args[2]) : Date.now();
    const r = verify(grant, request, now);
    console.log(r.status + (r.reason ? ` (${r.reason})` : ""));
    process.exitCode = r.status === "VALID" ? 0 : 1;
    break;
  }
  case "revoke": {
    console.log(revoke(readJson(args[0])));
    break;
  }
  default:
    console.error("usage: warrant keygen | sign <grant> <key> | verify <grant> <request> [now] | revoke <grant>");
    process.exitCode = 1;
}
