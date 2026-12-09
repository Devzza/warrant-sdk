/**
 * revocation.mjs — the revocation endpoint: the licen-ciable layer.
 *
 *   POST /revoke             { grantId, nonce } → records the nullifier. idempotent.
 *   GET  /status/:grantId    → { grantId, revoked, since, nullifier }
 *   GET  /health             → { ok, version }
 *
 * One process, one port. No auth yet (prototype). No wallet, no chain calls, no
 * deployment. It holds no key and moves no money: it records that a nonce was
 * revoked, and answers whether it was.
 *
 * THE LINE: the SDK proves a grant can be verified. This proves a grant can be
 * revoked — and that is the act with consequence an operator pays for.
 *
 * The nullifier here is derived from the nonce using the SAME function the SDK
 * uses (nullifierOf), so a seller verifying offline can compute the nullifier and
 * ask this service about it. The service never needs the grant itself.
 */
import { createServer } from "node:http";
import { nullifierOf } from "./index.mjs";

const MAX_BODY = 8 * 1024;

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("invalid json"));
      }
    });
    req.on("error", reject);
  });
}

function send(res, status, json) {
  const body = JSON.stringify(json);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  });
  res.end(body);
}

/**
 * @param {{store: ReturnType<import("./nullifier-store.mjs").createFileStore>, version?: string}} opts
 * @returns {Promise<import("node:http").Server>} the server, already listening
 */
export function startRevocationServer({ store, version = "0.1.0", port = 0, host = "127.0.0.1" }) {
  if (!store) throw new Error("a nullifier store is required");

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://local");
    const path = url.pathname;

    try {
      if (req.method === "GET" && path === "/health") {
        return send(res, 200, { ok: true, version });
      }

      if (req.method === "POST" && path === "/revoke") {
        const body = await readJson(req);
        const { grantId, nonce } = body ?? {};
        if (typeof nonce !== "string" || !nonce) return send(res, 400, { error: "nonce required" });
        if (typeof grantId !== "string" || !grantId) return send(res, 400, { error: "grantId required" });

        const nullifier = nullifierOf({ nonce });
        const r = store.revoke(grantId, nullifier);
        return send(res, 200, { grantId, revoked: true, since: r.since, nullifier });      }

      if (req.method === "GET" && path.startsWith("/status/")) {
        const grantId = decodeURIComponent(path.slice("/status/".length));
        if (!grantId) return send(res, 400, { error: "grantId required" });
        const s = store.status(grantId);
        return send(res, 200, {
          grantId,
          revoked: s.revoked === true,
          since: s.revoked ? s.since : null,
          nullifier: s.revoked ? s.nullifier : null,
        });
      }

      return send(res, 404, { error: "not found" });
    } catch (e) {
      const status = e.message === "invalid json" ? 400 : 500;
      return send(res, status, { error: e.message });
    }
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve(server));
  });
}
