import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startRevocationServer } from "../src/revocation.mjs";
import { createFileStore } from "../src/nullifier-store.mjs";
import { nullifierOf } from "../src/index.mjs";

/** spin a server on an ephemeral port, return { url, close }. */
async function serve(store) {
  const server = await startRevocationServer({ store, version: "test" });
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => server.close(r)) };
}

const grant = (nonce) => ({ nonce });

async function post(url, path, body) {
  const res = await fetch(url + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
}

async function get(url, path) {
  const res = await fetch(url + path);
  return { status: res.status, json: await res.json() };
}

/* ---------------------------------------------------------------- health */
test("GET /health → { ok:true, version }", async () => {
  const s = await serve(createFileStore(join(mkdtempSync(join(tmpdir(), "w-")), "n.json")));
  const r = await get(s.url, "/health");
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { ok: true, version: "test" });
  await s.close();
});

/* ---------------------------------------------------------- revoke → status */
test("POST /revoke { grantId, nonce } → 200; GET /status → revoked:true with since", async () => {
  const s = await serve(createFileStore(join(mkdtempSync(join(tmpdir(), "w-")), "n.json")));
  const r = await post(s.url, "/revoke", { grantId: "g1", nonce: grant("n-1").nonce });
  assert.equal(r.status, 200);
  assert.equal(r.json.revoked, true);
  assert.equal(r.json.grantId, "g1");
  assert.equal(r.json.nullifier, nullifierOf({ nonce: "n-1" }));
  assert.match(r.json.since, /^\d{4}-\d{2}-\d{2}T/);

  const st = await get(s.url, "/status/g1");
  assert.equal(st.status, 200);
  assert.equal(st.json.revoked, true);
  assert.equal(st.json.since, r.json.since);
  await s.close();
});

/* ------------------------------------------------------------ idempotent */
test("double revoke → 200, not error; since is unchanged", async () => {
  const s = await serve(createFileStore(join(mkdtempSync(join(tmpdir(), "w-")), "n.json")));
  const a = await post(s.url, "/revoke", { grantId: "g2", nonce: "n-2" });
  const b = await post(s.url, "/revoke", { grantId: "g2", nonce: "n-2" });
  assert.equal(a.status, 200);
  assert.equal(b.status, 200);
  assert.equal(b.json.since, a.json.since);
  assert.equal(b.json.revoked, true);
  await s.close();
});

/* -------------------------------------------------------------- unknown */
test("GET /status/:unknown → revoked:false, since:null", async () => {
  const s = await serve(createFileStore(join(mkdtempSync(join(tmpdir(), "w-")), "n.json")));
  const r = await get(s.url, "/status/never-seen");
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { grantId: "never-seen", revoked: false, since: null, nullifier: null });
  await s.close();
});

/* -------------------------------------------------------------- invalid */
test("POST /revoke with no nonce → 400, and the body explains", async () => {
  const s = await serve(createFileStore(join(mkdtempSync(join(tmpdir(), "w-")), "n.json")));
  const r = await post(s.url, "/revoke", { grantId: "g3" });
  assert.equal(r.status, 400);
  assert.equal(r.json.error, "nonce required");
  await s.close();
});

/* ------------------------------------------------------ file persistence */
test("revoke → restart → /status still revoked (file persistence)", async () => {
  const file = join(mkdtempSync(join(tmpdir(), "w-")), "nullifiers.json");

  const s1 = await serve(createFileStore(file));
  const r = await post(s1.url, "/revoke", { grantId: "g4", nonce: "n-4" });
  assert.equal(r.status, 200);
  await s1.close();

  // a new process-equivalent: fresh server, store loaded from the same file
  const s2 = await serve(createFileStore(file));
  const st = await get(s2.url, "/status/g4");
  assert.equal(st.json.revoked, true);
  assert.equal(st.json.since, r.json.since);
  await s2.close();
  rmSync(file, { force: true });
});

/* -------------------------------------------------------- multi-chain by value */
test("same grantId, two different nonces → both revoke, by value, no chain knowledge", async () => {
  const s = await serve(createFileStore(join(mkdtempSync(join(tmpdir(), "w-")), "n.json")));
  const a = await post(s.url, "/revoke", { grantId: "g5", nonce: "n-5-base" });
  const b = await post(s.url, "/revoke", { grantId: "g5", nonce: "n-5-arb" });
  assert.notEqual(a.json.nullifier, b.json.nullifier);
  const st = await get(s.url, "/status/g5");
  assert.equal(st.json.revoked, true);
  await s.close();
});
