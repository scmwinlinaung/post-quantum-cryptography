// Shared lattice arithmetic for ML-KEM and ML-DSA: modular reduction, the
// number-theoretic transform, bit-packing coders and the SHAKE-based
// extendable-output matrix expander.
//
// Ported from _crystals.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller). The radix-2 transform is the owned src/fft.ts port
// of @noble/curves' FFTCore loop, and SHA-3/SHAKE the owned src/hash.ts port
// of FIPS 202 — both twins stay operation-order identical.

import { FFTCore, reverseBits } from './fft.js';
import { shake128, shake256 } from './hash.js';
import { abytes, cleanBytes, getMask, type BytesCoderLen, type CoefCoder } from './utils.js';

/** SHAKE-based extendable-output reader factory (see XOF128/XOF256). */
export type XOF = (
  seed: Uint8Array,
  blockLen?: number
) => {
  /** Selects one (x, y) coordinate pair; a later call invalidates older readers. */
  get: (x: number, y: number) => () => Uint8Array;
  /** Wipe buffered state once the reader is no longer needed. */
  clean: () => void;
};

/** Shared polynomial and NTT parameters for CRYSTALS algorithms. */
export type CrystalOpts<T extends Uint16Array<ArrayBuffer> | Int32Array<ArrayBuffer>> = {
  newPoly: (n: number) => T;
  /** Polynomial size, typically 256. */
  N: number;
  /** Prime modulus for all coefficient arithmetic. */
  Q: number;
  /** Inverse-transform normalizer: 128^-1 mod q (Kyber) / 256^-1 mod q (Dilithium). */
  F: number;
  /** Principal root of unity for the transform domain. */
  ROOT_OF_UNITY: number;
  /** Number of bits used for bit-reversal ordering. */
  brvBits: number;
  /** true for Kyber/ML-KEM mode, false for Dilithium/ML-DSA mode. */
  isKyber: boolean;
};

type Crystals<T extends Uint16Array<ArrayBuffer> | Int32Array<ArrayBuffer>> = {
  mod: (a: number, modulo?: number) => number;
  smod: (a: number, modulo?: number) => number;
  nttZetas: T;
  NTT: {
    /** Forward transform in place (mutates and returns r). */
    encode: (r: T) => T;
    /** Inverse transform in place, scaled by F (mutates and returns r). */
    decode: (r: T) => T;
  };
  bitsCoder: (d: number, c: CoefCoder) => BytesCoderLen<T>;
};

/**
 * Creates shared modular arithmetic, NTT, and packing helpers for CRYSTALS
 * schemes (ML-KEM and ML-DSA share this layer).
 */
export const genCrystals = <T extends Uint16Array<ArrayBuffer> | Int32Array<ArrayBuffer>>(opts: CrystalOpts<T>): Crystals<T> => {
  const { newPoly, N, Q, F, ROOT_OF_UNITY, brvBits, isKyber } = opts;
  // Normalize JS `%` into the canonical representative [0, modulo-1].
  const mod = (a: number, modulo = Q): number => {
    const result = (a % modulo) | 0;
    return result >= 0 ? result : modulo + result;
  };
  // Centered representative for FIPS 204 §7.4 low-bit extraction:
  // [-floor((modulo-1)/2), floor(modulo/2)].
  const smod = (a: number, modulo = Q): number => {
    const r = mod(a, modulo);
    return r > modulo >> 1 ? r - modulo : r;
  };
  // zetas: ζ^BitRev(i) mod Q — FIPS 203 BitRev_7 (Kyber) / FIPS 204 §7.5
  // BitRev_8 (Dilithium).
  function getZettas(): T {
    const out = newPoly(N);
    for (let i = 0; i < N; i++) {
      const b = reverseBits(i, brvBits);
      const p = BigInt(ROOT_OF_UNITY) ** BigInt(b) % BigInt(Q);
      out[i] = Number(p);
    }
    return out;
  }
  const nttZetas = getZettas();

  // Kyber polynomials always enter the transform reduced to [0, Q), so
  // add/sub only need one conditional correction. ML-DSA keeps the generic
  // mod() path: its first forward stage sees centered (negative)
  // coefficients, where a single correction is not enough.
  const field = isKyber
    ? {
        add: (a: number, b: number) => {
          const r = (a + b) | 0;
          return r >= Q ? r - Q : r;
        },
        sub: (a: number, b: number) => {
          const r = (a - b) | 0;
          return r < 0 ? r + Q : r;
        },
        mul: (a: number, b: number) => mod((a | 0) * (b | 0)),
        inv: () => {
          throw new Error('not implemented');
        },
      }
    : {
        add: (a: number, b: number) => mod((a | 0) + (b | 0)),
        sub: (a: number, b: number) => mod((a | 0) - (b | 0)),
        mul: (a: number, b: number) => mod((a | 0) * (b | 0)),
        inv: () => {
          throw new Error('not implemented');
        },
      };
  const nttOpts = {
    N,
    roots: nttZetas as any,
    invertButterflies: true,
    skipStages: isKyber ? 1 : 0,
    brp: false,
  };
  const dif = FFTCore(field as any, { dit: false, ...nttOpts }) as (r: T) => T;
  const dit = FFTCore(field as any, { dit: true, ...nttOpts }) as (r: T) => T;
  const NTT = {
    encode: (r: T): T => dif(r),
    decode: (r: T): T => {
      dit(r);
      // Inverse-NTT normalization: 128^-1 mod q (Kyber) / 256^-1 mod q (Dilithium).
      for (let i = 0; i < r.length; i++) r[i] = mod(F * r[i]!);
      return r;
    },
  };
  // Pack one little-endian d-bit word per coefficient (FIPS 203 ByteEncode /
  // ByteDecode and the FIPS 204 BitsToBytes-based packing helpers).
  const bitsCoder = (d: number, c: CoefCoder): BytesCoderLen<T> => {
    // Validate the carry shape once: bitwise ops silently truncate wider
    // accumulators.
    for (let i = 0, bufLen = 0; i < N; i++) {
      bufLen += d;
      if (bufLen > 32) getMask(bufLen);
      bufLen %= 8;
    }
    const mask = getMask(d);
    const bytesLen = d * (N / 8);
    return {
      bytesLen,
      encode: (poly: T): Uint8Array => {
        const r = new Uint8Array(bytesLen);
        for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < poly.length; i++) {
          buf |= (c.encode(poly[i]!) & mask) << bufLen;
          bufLen += d;
          for (; bufLen >= 8; bufLen -= 8, buf >>= 8) r[pos++] = buf & 0xff;
        }
        return r;
      },
      decode: (bytes: Uint8Array): T => {
        abytes(bytes, bytesLen, 'bitsCoder.decode');
        const r = newPoly(N);
        for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < bytes.length; i++) {
          buf |= bytes[i]! << bufLen;
          bufLen += 8;
          for (; bufLen >= d; bufLen -= d, buf >>= d) r[pos++] = c.decode(buf & mask);
        }
        return r;
      },
    };
  };

  return { mod, smod, nttZetas, NTT, bitsCoder };
};

const createXofShake =
  (shake: typeof shake128): XOF =>
  (seed: Uint8Array, blockLen?: number) => {
    if (!blockLen) blockLen = shake.blockLen;
    const _seed = new Uint8Array(seed.length + 2);
    _seed.set(seed);
    const seedLen = seed.length;
    const buf = new Uint8Array(blockLen);
    let h = shake.create({});
    return {
      // Rebind to `seed || x || y` so callers implement the spec's
      // per-coordinate inputs like `rho || j || i`.
      get: (x: number, y: number) => {
        _seed[seedLen + 0] = x;
        _seed[seedLen + 1] = y;
        h.destroy();
        h = shake.create({}).update(_seed);
        return () => h.xofInto(buf);
      },
      clean: () => {
        h.destroy();
        cleanBytes(buf, _seed);
      },
    };
  };

/** SHAKE128-based XOF reader factory used by ML-KEM. */
export const XOF128: XOF = createXofShake(shake128);
/** SHAKE256-based XOF reader factory used by ML-DSA. */
export const XOF256: XOF = createXofShake(shake256);
