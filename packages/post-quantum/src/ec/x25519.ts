// X25519 Diffie-Hellman (RFC 7748), Curve25519 in Montgomery form — owned
// pure-TypeScript implementation, the exact twin of the Dart package's
// lib/src/x25519.dart (verified against the NIST ACVP XECDH vectors including
// the low-order negatives, and byte-differential-checked against
// @noble/curves, the reference backend this package used previously).
//
// Behavior:
//  - the peer u-coordinate's most significant bit is masked and
//    non-canonical encodings are reduced mod p;
//  - the five known low-order u-coordinates are rejected BEFORE the ladder
//    runs (libsodium's blocklist), and an all-zero result is rejected after
//    it — both throw instead of returning a useless shared secret;
//  - `keygen` returns the RAW seed bytes as the secret key (clamping happens
//    inside the ladder), which is what the X-Wing hybrid relies on.
//
// NOT constant-time: JS BigInt leaks timing. This is documented in
// SECURITY.md; X-Wing's shared secrets are then hashed, but the scalar is
// still worth protecting — do not use where timing side channels apply.

import { abytes, copyBytes, randomBytes } from '../utils.js';

const KEY_LEN = 32;

const P = 2n ** 255n - 19n;
const LOW_ORDER_1 = P - 1n;
// Order-8 points on the curve / quadratic twist (libsodium blocklist).
const LOW_ORDER_4 = BigInt(
  '325606250916557431795983626356110631294008115727848805560023387167927233504'
);
const LOW_ORDER_5 = BigInt(
  '39382357235489614581723060781553021112529911719440698176882885853963445705823'
);

const modP = (a: bigint): bigint => {
  const r = a % P;
  return r >= 0n ? r : r + P;
};

/** Little-endian unsigned integer from `bytes[start]`..`bytes[end]`. */
function bytesToNumberLE(bytes: Uint8Array, start = 0, end = bytes.length): bigint {
  let r = 0n;
  for (let i = end - 1; i >= start; i--) r = (r << 8n) | BigInt(bytes[i]!);
  return r;
}

function numberToBytesLE(n: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = n;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** RFC 7748 §5: clamp a copy of the scalar byte string. */
function clampScalar(scalar: Uint8Array): Uint8Array {
  const k = copyBytes(scalar);
  k[0] = k[0]! & 248;
  k[31] = (k[31]! & 127) | 64;
  return k;
}

/** RFC 7748 §5 Montgomery ladder: returns x_2 / z_2 as a field element. */
function ladder(u: bigint, k: bigint): bigint {
  const x1 = u;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = u;
  let z3 = 1n;
  let swap = 0;
  for (let t = 254; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & 1n ? 1 : 0;
    swap ^= kt;
    if (swap === 1) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const a = modP(x2 + z2);
    const aa = modP(a * a);
    const b = modP(x2 - z2);
    const bb = modP(b * b);
    const e = modP(aa - bb);
    const c = modP(x3 + z3);
    const d = modP(x3 - z3);
    const da = modP(d * a);
    const cb = modP(c * b);
    const dacb = modP(da + cb);
    const daCb = modP(da - cb);
    x3 = modP(dacb * dacb);
    z3 = modP(x1 * modP(daCb * daCb));
    x2 = modP(aa * bb);
    z2 = modP(e * modP(aa + modP(121665n * e)));
  }
  if ((k & 1n) === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }
  const z2Inv = z2 === 0n ? 0n : modPow(z2, P - 2n, P);
  return modP(x2 * z2Inv);
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function decodeU(u: Uint8Array): bigint {
  abytes(u, KEY_LEN, 'uCoordinate');
  const uu = copyBytes(u);
  uu[31] = uu[31]! & 127; // X25519 masks the most significant bit
  return modP(bytesToNumberLE(uu));
}

function decodeScalar(scalar: Uint8Array): bigint {
  abytes(scalar, KEY_LEN, 'scalar');
  return bytesToNumberLE(clampScalar(scalar));
}

function throwInvalid(): never {
  throw new Error('invalid private or public key received');
}

export const x25519 = {
  /**
   * RFC 7748 scalar multiplication against an arbitrary u-coordinate.
   * Throws on low-order peer points and all-zero results.
   */
  scalarMult(scalar: Uint8Array, u: Uint8Array): Uint8Array {
    const pointU = decodeU(u);
    if (
      pointU === 0n ||
      pointU === 1n ||
      pointU === LOW_ORDER_1 ||
      pointU === LOW_ORDER_4 ||
      pointU === LOW_ORDER_5
    ) {
      throwInvalid();
    }
    const pu = ladder(pointU, decodeScalar(scalar));
    if (pu === 0n) throwInvalid();
    return numberToBytesLE(pu, KEY_LEN);
  },

  /**
   * Public key for a secret key: scalar multiplication by the base point
   * u=9. Secret key bytes are used raw (clamped internally).
   */
  getPublicKey(secretKey: Uint8Array): Uint8Array {
    const gu = new Uint8Array(KEY_LEN);
    gu[0] = 9;
    return x25519.scalarMult(secretKey, gu);
  },

  /**
   * Diffie-Hellman shared secret. Throws on low-order public keys and
   * all-zero results (unlike ML-KEM's implicit rejection — callers of the
   * X-Wing hybrid should let this propagate, matching the spec).
   */
  getSharedSecret(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
    return x25519.scalarMult(secretKey, publicKey);
  },

  /**
   * Generates a keypair. `seed` (32 bytes) is used verbatim as the secret
   * key (no clamping at rest); omit it to draw from the platform CSPRNG.
   */
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
    const sk = seed ?? randomBytes(KEY_LEN);
    abytes(sk, KEY_LEN, 'seed');
    return { publicKey: x25519.getPublicKey(sk), secretKey: copyBytes(sk) };
  },
};
