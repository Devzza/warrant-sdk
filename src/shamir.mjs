/**
 * shamir.mjs — secret sharing, k-of-n, over GF(256).
 *
 * Copied in shape from DAVIS's tools (split/combine), not imported: Warrant keeps
 * its own copy so it stands alone. A share is `[index, ...bytes]`, index in 1..n.
 * Reconstruction needs k shares; k-1 shares carry no information about the secret.
 *
 * The field is the AES one (x^8 + x^4 + x^3 + x + 1) and multiplication is real
 * carry-less polynomial multiplication reduced mod that polynomial — not a log
 * table, which is easy to get subtly wrong and silent when wrong.
 */
const mul = (a, b) => {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
};

/** a**-1 in GF(256): a^(254). */
const inv = (a) => {
  if (a === 0) throw new Error("0 has no inverse");
  let r = 1;
  let base = a;
  let e = 254;
  while (e) {
    if (e & 1) r = mul(r, base);
    base = mul(base, base);
    e >>= 1;
  }
  return r;
};

function randomByte() {
  return globalThis.crypto.getRandomValues(new Uint8Array(1))[0];
}

/** split(secret: Uint8Array, n, k) → n shares, each [index, ...secretBytes]. */
export function split(secret, n, k) {
  if (!(k >= 2 && n >= k && n <= 255)) throw new Error("need 2 <= k <= n <= 255");
  const shares = [];
  for (let i = 1; i <= n; i++) {
    shares.push(Uint8Array.from([i, ...new Uint8Array(secret.length)]));
  }
  for (let b = 0; b < secret.length; b++) {
    const coeffs = [secret[b]];
    for (let j = 1; j < k; j++) coeffs.push(randomByte());
    for (let i = 1; i <= n; i++) {
      let y = 0;
      for (let j = k - 1; j >= 0; j--) y = mul(y, i) ^ coeffs[j];
      shares[i - 1][1 + b] = y;
    }
  }
  return shares;
}

/** combine(shares) → Uint8Array the same length as the secret. Throws if too few. */
export function combine(shares) {
  const arr = shares.map((s) => (s instanceof Uint8Array ? s : Uint8Array.from(s)));
  if (arr.length < 2) throw new Error("need at least 2 shares: one share is not authority");
  const len = arr[0].length - 1;
  for (const s of arr) if (s.length - 1 !== len) throw new Error("shares differ in length");
  const out = new Uint8Array(len);
  for (let b = 0; b < len; b++) {
    let acc = 0;
    for (let i = 0; i < arr.length; i++) {
      const xi = arr[i][0];
      let num = 1;
      let den = 1;
      for (let j = 0; j < arr.length; j++) {
        if (i === j) continue;
        const xj = arr[j][0];
        num = mul(num, xj);
        den = mul(den, xi ^ xj);
      }
      acc ^= mul(arr[i][1 + b], mul(num, inv(den)));
    }
    out[b] = acc;
  }
  return out;
}
