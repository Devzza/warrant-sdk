#!/usr/bin/env node
/**
 * bin/revocation.mjs — run the revocation endpoint locally.
 *
 *   node bin/revocation.mjs [--port 8787] [--host 127.0.0.1] [--store .warrant/nullifiers.json]
 *
 * One process, one port. No auth (prototype). No wallet, no chain calls.
 */
import { resolve } from "node:path";
import { createFileStore } from "../src/nullifier-store.mjs";
import { startRevocationServer } from "../src/revocation.mjs";

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 ? process.argv[i + 1] : def;
};

const port = Number(arg("port", "8787"));
const host = arg("host", "127.0.0.1");
const file = resolve(arg("store", ".warrant/nullifiers.json"));
const version = "0.1.0";

const server = await startRevocationServer({ store: createFileStore(file), version, port, host });
const { address, port: p } = server.address();
console.log(`Warrant revocation endpoint`);
console.log(`  listening  http://${host}:${p}`);
console.log(`  store      ${file}`);
console.log(`  version    ${version}`);
console.log(`  POST /revoke  { grantId, nonce }`);
console.log(`  GET  /status/:grantId`);
console.log(`  GET  /health`);
