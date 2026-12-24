// NIST P-256 / P-384 short Weierstrass curves (SP 800-186, SEC 1) — owned
// pure-TypeScript implementation, the exact twin of the Dart package's
// lib/src/ec/nist.dart. The CG hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems)
// use these curves as "nominal groups": uncompressed SEC 1 point encodings,
// big-endian scalars, and X-coordinate-only shared secrets.
//
// Behavior:
//  - points are decoded/encoded in UNCOMPRESSED SEC 1 form (0x04 || x || y);
//    compressed encodings are rejected (the CG drafts never produce them);
//  - decoded points are range-checked and verified on-curve; a degenerate
//    all-zero shared secret or an out-of-range scalar throws;
//  - `keygen` derives the scalar by REJECTION SAMPLING over fixed-size
//    big-endian windows of the seed (CG RandomScalar): windows equal to 0 or
//    >= curve order are skipped; exhausting the seed throws;
//  - `getSharedSecret` returns the X coordinate of the shared point only
//    (CG ElementToSharedSecret), NOT x || y.
//
// NOT constant-time: JS BigInt leaks timing. This is documented in
// SECURITY.md; hybrid shared secrets are hashed afterwards, but the scalar
// is still worth protecting — do not use where timing side channels apply.

import { abytes, bytesToNumberBE, copyBytes, randomBytes } from '../utils.js';

// Curve parameters (verified against the Wycheproof ECDH vectors and a
// node:crypto differential in the test suite — do not edit by hand).
const CURVES = {
  'P-256': {
    fieldBytes: 32,
    seedBytes: 128, // rejection-sampling byte budget (CG Nseed)
    p: BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff'),
    n: BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
    b: BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b'),
    Gx: BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'),
    Gy: BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'),
  },
  'P-384': {
    fieldBytes: 48,
    seedBytes: 48,
    p: BigInt(
      '0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff'
    ),
    n: BigInt(
      '0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'
    ),
    b: BigInt(
      '0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef'
    ),
    Gx: BigInt(
      '0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7'
    ),
    Gy: BigInt(
      '0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f'
    ),
  },
} as const;

/** a = -3 short Weierstrass point in Jacobian coordinates (Z = 0 is infinity). */
type Jacobian = { x: bigint; y: bigint; z: bigint };

const INFINITY: Jacobian = { x: 1n, y: 1n, z: 0n };

function fieldMod(a: bigint, p: bigint): bigint {
  const r = a % p;
  return r >= 0n ? r : r + p;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = fieldMod(base, mod);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

/** Jacobian point doubling for a = -3 (SEC 1 / classic formulas). */
function jacobianDouble(pt: Jacobian, p: bigint): Jacobian {
  if (pt.z === 0n || pt.y === 0n) return INFINITY;
  const delta = fieldMod(pt.z * pt.z, p);
  const gamma = fieldMod(pt.y * pt.y, p);
  const beta = fieldMod(pt.x * gamma, p);
  const alpha = fieldMod(3n * (pt.x - delta) * (pt.x + delta), p);
  const beta8 = fieldMod(8n * (gamma * gamma), p);
  const x3 = fieldMod(alpha * alpha - 8n * beta, p);
  const z3 = fieldMod((pt.y + pt.z) * (pt.y + pt.z) - gamma - delta, p);
  const y3 = fieldMod(alpha * (4n * beta - x3) - beta8, p);
  return { x: x3, y: y3, z: z3 };
}

/** General Jacobian addition. */
function jacobianAdd(a: Jacobian, b: Jacobian, p: bigint): Jacobian {
  if (a.z === 0n) return b;
  if (b.z === 0n) return a;
  const z1z1 = fieldMod(a.z * a.z, p);
  const z2z2 = fieldMod(b.z * b.z, p);
  const u1 = fieldMod(a.x * z2z2, p);
  const u2 = fieldMod(b.x * z1z1, p);
  const s1 = fieldMod(a.y * b.z * z2z2, p);
  const s2 = fieldMod(b.y * a.z * z1z1, p);
  const h = fieldMod(u2 - u1, p);
  const r = fieldMod(s2 - s1, p);
  if (h === 0n) {
    return r === 0n ? jacobianDouble(a, p) : INFINITY;
  }
  const hh = fieldMod(h * h, p);
  const hhh = fieldMod(h * hh, p);
  const u1hh = fieldMod(u1 * hh, p);
  const x3 = fieldMod(r * r - hhh - 2n * u1hh, p);
  const y3 = fieldMod(r * (u1hh - x3) - s1 * hhh, p);
  const z3 = fieldMod(a.z * b.z * h, p);
  return { x: x3, y: y3, z: z3 };
}

function jacobianToAffine(pt: Jacobian, p: bigint): { x: bigint; y: bigint } {
  if (pt.z === 0n) throw new Error('point at infinity');
  const zInv = modPow(pt.z, p - 2n, p);
  const zInv2 = fieldMod(zInv * zInv, p);
  const zInv3 = fieldMod(zInv2 * zInv, p);
  return { x: fieldMod(pt.x * zInv2, p), y: fieldMod(pt.y * zInv3, p) };
}

function createCurve(name: keyof typeof CURVES) {
  const c = CURVES[name];
  const p = c.p;
  const n = c.n;
  const { fieldBytes, seedBytes } = c;
  const modP = (a: bigint): bigint => fieldMod(a, p);

  const generator: Jacobian = { x: c.Gx, y: c.Gy, z: 1n };

  function scalarMult(pt: Jacobian, scalar: bigint): Jacobian {
    // Classic MSB-first double-and-add: double the accumulator, then add the
    // point on a set bit. The group order's bit length bounds every valid
    // scalar (validateScalar rejects s >= n before we get here).
    let acc = INFINITY;
    for (let t = n.toString(2).length - 1; t >= 0; t--) {
      acc = jacobianDouble(acc, p);
      if ((scalar >> BigInt(t)) & 1n) acc = jacobianAdd(acc, pt, p);
    }
    return acc;
  }

  function validateScalar(scalar: bigint): bigint {
    if (scalar <= 0n || scalar >= n) throwInvalid();
    return scalar;
  }

  /** Uncompressed SEC 1 encode. */
  function encodePoint(x: bigint, y: bigint): Uint8Array {
    const out = new Uint8Array(1 + 2 * fieldBytes);
    out[0] = 0x04;
    writeBE(out, x, 1, fieldBytes);
    writeBE(out, y, 1 + fieldBytes, fieldBytes);
    return out;
  }

  function decodePoint(bytes: Uint8Array): { x: bigint; y: bigint } {
    abytes(bytes, 1 + 2 * fieldBytes, 'point');
    if (bytes[0] !== 0x04) throwInvalid();
    const x = bytesToNumberBE(bytes.subarray(1, 1 + fieldBytes));
    const y = bytesToNumberBE(bytes.subarray(1 + fieldBytes));
    if (x >= p || y >= p) throwInvalid();
    // On-curve: y^2 = x^3 - 3x + b (cofactor 1, so this is also the
    // subgroup check — no small-subgroup sanitize step exists on P-256/P-384).
    const lhs = modP(y * y);
    const rhs = modP((x * x + modP(-3n)) * x + c.b);
    if (lhs !== rhs) throwInvalid();
    return { x, y };
  }

  /** CG RandomScalar: rejection-sample one scalar from fixed-size windows. */
  function randomScalarFromSeed(seed: Uint8Array): bigint {
    for (let start = 0, end = fieldBytes; ; start = end, end += fieldBytes) {
      if (end > seed.length) throw new Error('rejection sampling failed');
      const sk = bytesToNumberBE(seed.subarray(start, end));
      if (sk > 0n && sk < n) return sk;
    }
  }

  function throwInvalid(): never {
    throw new Error('invalid private or public key received');
  }

  return {
    name,
    fieldBytes,
    seedBytes,
    pointBytes: 1 + 2 * fieldBytes,
    /** Group order n (scalar range is [1, n); exposed for spec-defined
     * derivation loops such as HPKE DeriveKeyPair's candidate scan). */
    order: n,

    /** Scalar multiplication by the generator (keygen / ephemeral keys). */
    scalarBaseMult(scalar: bigint): { x: bigint; y: bigint } {
      return jacobianToAffine(scalarMult(generator, validateScalar(scalar)), p);
    },

    /** Shared-point multiplication for arbitrary valid peer points. */
    scalarMultPoint(scalar: bigint, point: { x: bigint; y: bigint }): { x: bigint; y: bigint } {
      return jacobianToAffine(scalarMult({ ...point, z: 1n }, validateScalar(scalar)), p);
    },

    encodePoint,
    decodePoint,
    randomScalarFromSeed,
    /** X-coordinate as fixed-length big-endian bytes (CG shared-secret form). */
    encodeSharedSecret(x: bigint): Uint8Array {
      const out = new Uint8Array(fieldBytes);
      writeBE(out, x, 0, fieldBytes);
      return out;
    },
  };
}

/** Big-endian write of a bigint into `bytes` at `offset`, exactly `length`. */
function writeBE(bytes: Uint8Array, value: bigint, offset: number, length: number): void {
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    bytes[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

type NistCurve = ReturnType<typeof createCurve> & {
  /** Keypair; `seed` is `seedBytes` of rejection-sampling material. */
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  /** Uncompressed SEC 1 public key for big-endian scalar bytes. */
  getPublicKey(secretKey: Uint8Array): Uint8Array;
  /**
   * X coordinate of the shared point as fieldBytes big-endian bytes.
   * Throws on invalid scalars or peer points.
   */
  getSharedSecret(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array;
  /** CG encapsulation over this group. Throws on invalid peer points. */
  encapsulate(publicKey: Uint8Array, seed?: Uint8Array): { sharedSecret: Uint8Array; cipherText: Uint8Array };
  /** CG decapsulation. Throws on invalid ciphertext points. */
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
};

function withKemApi(curve: ReturnType<typeof createCurve>): NistCurve {
  const { fieldBytes, seedBytes } = curve;
  // Standalone functions (no `this`) so encapsulate works even when methods
  // are destructured — same convention as the rest of the package.
  const keygen = (seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } => {
    const material = seed === undefined ? randomBytes(seedBytes) : copyBytes(seed);
    abytes(material, seedBytes, 'seed');
    const scalar = curve.randomScalarFromSeed(material);
    const secretKey = new Uint8Array(fieldBytes);
    writeBE(secretKey, scalar, 0, fieldBytes);
    const pub = curve.scalarBaseMult(scalar);
    const publicKey = curve.encodePoint(pub.x, pub.y);
    return { publicKey, secretKey };
  };
  const getPublicKey = (secretKey: Uint8Array): Uint8Array => {
    abytes(secretKey, fieldBytes, 'secretKey');
    // scalarBaseMult validates the scalar range (0 < s < order) itself.
    const pub = curve.scalarBaseMult(bytesToNumberBE(secretKey));
    return curve.encodePoint(pub.x, pub.y);
  };
  const getSharedSecret = (secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array => {
    abytes(secretKey, fieldBytes, 'secretKey');
    const point = curve.decodePoint(publicKey);
    const shared = curve.scalarMultPoint(bytesToNumberBE(secretKey), point);
    return curve.encodeSharedSecret(shared.x);
  };
  return Object.assign(curve, {
    keygen,
    getPublicKey,
    getSharedSecret,
    encapsulate(publicKey: Uint8Array, seed?: Uint8Array) {
      const ek = keygen(seed);
      const sharedSecret = getSharedSecret(ek.secretKey, publicKey); // may throw
      return { sharedSecret, cipherText: ek.publicKey };
    },
    decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array {
      return getSharedSecret(secretKey, cipherText);
    },
  });
}

/** NIST P-256 (secp256r1 / prime256v1) nominal group. */
export const p256: NistCurve = withKemApi(createCurve('P-256'));
/** NIST P-384 (secp384r1) nominal group. */
export const p384: NistCurve = withKemApi(createCurve('P-384'));
