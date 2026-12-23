/**
 * Falcon (round 3) signature algorithm — FN-DSA candidate, FIPS 206 not
 * finalized. Four parameter sets: Falcon-512, Falcon-1024 and their padded
 * fixed-size variants.
 *
 * Read this before using Falcon:
 *
 * - **Keys are implementation-specific.** The spec under-specifies keygen
 *   (the NTRU solve pins details like the 25-bit scale_k and several
 *   implementation-specific skips), so a seed does not produce portable
 *   keys across libraries. Signatures and verification ARE portable: any
 *   Falcon verifier accepts signatures produced by any conformant keygen.
 *
 * - **Float determinism.** Falcon's solver and sampler run on binary64
 *   arithmetic with operation-order sensitivity; this port stores every
 *   float table as an exact u64 bit pattern (src/falcon-tables.ts, pinned
 *   bit-for-bit against the round-3 reference fpr.h/fpr.c) and keeps the
 *   reference op order. JS floats are IEEE-754 binary64 everywhere.
 *
 * - **Validation.** Byte-exact against the official round-3 KATs (200),
 *   PQClean padded NIST KATs (4) and Algorand deterministic vectors (48) —
 *   see vectors/falcon/README.md for the provenance chain.
 *
 * Unlike ML-DSA, Falcon has no standard deterministic signing mode; the
 * `extraEntropy: false` path derives its randomness from the key and message
 * (documented below), which is stable within this library but not a
 * cross-library standard.
 *
 * Ported from falcon.ts in noble-post-quantum v0.8.0 (MIT, Copyright
 * (c) 2024 Paul Miller) — a read-only reference; this package has zero
 * dependencies. The Dart twin packages/post_quantum_cryptography/
 * lib/src/falcon.dart mirrors this file operation-for-operation.
 */

import { genCrystals } from "./_crystals.js";
import { FFTCore } from "./fft.js";
import { shake256 } from "./hash.js";
import {
  APPROX_EXP,
  BITLENGTH,
  BNORM_MAX,
  CHACHA20_SIGMA,
  COMPLEX_ROOTS,
  GAUSS0,
  INV_SIGMA,
  L2BOUND,
  MAX_BL_LARGE,
  MAX_BL_SMALL,
  MAX_SIGN_ATTEMPTS,
  NONCELEN,
  SIGMA_MAX,
  SIGMA_MIN,
  gauss_1024_12289,
} from "./falcon-tables.js";
import {
  abytes,
  bytesCoder,
  bytesToNumberLE,
  cleanBytes,
  copyBytes,
  getMask,
  randomBytes,
  splitCoder,
  validateSigOpts,
  validateVerOpts,
  type BytesCoderLen,
  type CoefCoder,
  type SigOpts,
  type VerOpts,
} from "./utils.js";

type IPoly = Uint16Array<ArrayBuffer>; // Integer poly mod Q
type SPoly = Int8Array; // Small poly (f/g/F/G)
type BPoly = bigint[];

// Falcon's public modulus q = 12289 is also the NTT parameter chosen in round 3.
const Q: number = 12289; // 12 * 1024 + 1
const Qhalf: number = Q >> 1;
const QBig = BigInt(Q);
// Float scalars scaling FFT-domain products by 1/q — signRaw's sample() step
// computes t = FFT(c) ⊙ B̂⁻¹ whose halves carry the ±1/q factor.
const F_INV_Q = 1.0 / Q;
const F_MINUS_INV_Q = -F_INV_Q;
// This 16-bit Montgomery kernel uses R = 2^16, so mul(x, R2) converts x into Montgomery form.
const R2 = 10952; // 2^32 mod q
const Q0I = 12287; // -1/q mod 2^16

/** Modular inverse of `x` modulo `y` (extended Euclid; y > 0). */
function invert(x: bigint, y: bigint): bigint {
  // Invariant: oldR = oldS·(x % y) + k·y — when oldR hits gcd = 1, oldS is
  // the inverse of x mod y (x % y ≡ x).
  let [oldR, r] = [x % y, y];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error("invert: not invertible");
  return ((oldS % y) + y) % y;
}

// Falcon's q-field Montgomery kernel: mul() operates on Montgomery residues and returns one.
// inv() accepts a normal residue but returns its inverse in Montgomery form, so div(x, y) can stay
// `mul(x, inv(y))`; callers like toMontgomery() manage the representation boundaries.
const intField = {
  mul(x: number, y: number) {
    let z = Math.imul(x, y);
    const w = Math.imul(Q, Math.imul(z, Q0I) & 0xffff);
    z = ((z + w) >>> 16) - Q;
    z += Q & (z >> 31);
    return z >>> 0;
  },
  inv(y: number): number {
    // y^(q-2) mod q
    if (y === 0) throw new Error("divison by zero");
    const e00 = this.mul(y, R2); // e0 = 1
    const e01 = this.mul(e00, e00); // 2 * e0 = 2
    const e02 = this.mul(e01, e00); // e1 + e0 = 3
    const e03 = this.mul(e02, e01); // e3 = e2 + e1 = 5
    const e04 = this.mul(e03, e03); // e4 = 2 * e3 = 10
    const e05 = this.mul(e04, e04); // e5 = 2 * e4 = 20
    const e06 = this.mul(e05, e05); // e6 = 2 * e5 = 40
    const e07 = this.mul(e06, e06); // e7 = 2 * e6 = 80
    const e08 = this.mul(e07, e07); // e8 = 2 * e7 = 160
    const e09 = this.mul(e08, e02); // e9 = e8 + e2 = 163
    const e10 = this.mul(e09, e08); // e10 = e9 + e8 = 323
    const e11 = this.mul(e10, e10); // e11 = 2 * e10 = 646
    const e12 = this.mul(e11, e11); // e12 = 2 * e11 = 1292
    const e13 = this.mul(e12, e09); // e13 = e12 + e9 = 1455
    const e14 = this.mul(e13, e13); // e14 = 2 * e13 = 2910
    const e15 = this.mul(e14, e14); // e15 = 2 * e14 = 5820
    const e16 = this.mul(e15, e10); // e16 = e15 + e10 = 6143
    const e17 = this.mul(e16, e16); // e17 = 2 * e16 = 12286
    const e18 = this.mul(e17, e00); // e18 = e17 + e0 = 12287
    return e18;
  },
  div: (x: number, y: number): number => intField.mul(x, intField.inv(y)),
};

/**
 * Integer (mod-q) polynomial helpers for one Falcon dimension, wrapping the
 * shared CRYSTALS NTT: q = 12289, root of unity 7, `brvBits` fixed at 10 —
 * for N < 1024 the 10-bit reversal equals 2·(9-bit reversal), which is
 * exactly the square of the 1024th root, so one zeta table serves every
 * dimension. All mutators change their first argument in place; div() also
 * runs intt() before returning, so callers treat these as owned temporary
 * transforms, not pure helpers.
 */
function getIntPoly(logn: number) {
  const n = 1 << logn;
  const newPoly = (n: number): IPoly => new Uint16Array(n);
  const F = Number(invert(BigInt(n), QBig));
  const { mod, smod, NTT } = genCrystals({
    N: n,
    Q,
    F,
    ROOT_OF_UNITY: 7,
    newPoly,
    isKyber: false,
    brvBits: 10,
  });
  const ntt = (r: IPoly): IPoly => NTT.encode(r);
  const intt = (r: IPoly): IPoly => NTT.decode(r);
  // Centered representatives are in [-6144, 6144] for odd q = 12289,
  // not a generic [-q/2, q/2] range.
  const signedCoder = {
    encode: (p: IPoly): Int16Array => Int16Array.from(p, (x) => smod(x)),
    decode: (p: ArrayLike<number>): IPoly => Uint16Array.from(p, (x) => mod(x)),
  };
  const intPoly = {
    create: newPoly,
    smallSqnorm(f: SPoly) {
      let s = 0;
      let ng = 0;
      for (let u = 0; u < n; u++) {
        const z = f[u]!;
        s = (s + z * z) >>> 0;
        ng |= s;
      }
      return (s | -(ng >>> 31)) >>> 0;
    },
    isShort(s1: Int16Array, s2: Int16Array) {
      let s = 0 >>> 0;
      let ng = 0 >>> 0;
      for (let u = 0; u < n; u++) {
        const z1 = (s1[u]! << 16) >> 16;
        s = (s + ((z1 * z1) >>> 0)) >>> 0;
        ng |= s;
        const z2 = (s2[u]! << 16) >> 16;
        s = (s + ((z2 * z2) >>> 0)) >>> 0;
        ng |= s;
      }
      if (ng & 0x80000000) s = 0xffffffff;
      return s <= L2BOUND[logn]!;
    },
    sub(a: IPoly, b: IPoly): IPoly {
      for (let i = 0; i < n; i++) a[i] = mod(a[i]! - b[i]!);
      return a;
    },
    ntt,
    intt,
    toMontgomery(d: IPoly): IPoly {
      for (let i = 0; i < n; i++) d[i] = intField.mul(d[i]!, R2);
      return d;
    },
    mul(f: IPoly, d: IPoly): IPoly {
      for (let i = 0; i < n; i++) f[i] = intField.mul(f[i]!, d[i]!);
      return f;
    },
    div(f: IPoly, d: IPoly): IPoly {
      for (let i = 0; i < n; i++) f[i] = intField.div(f[i]!, d[i]!);
      this.intt(f);
      return f;
    },
  };
  return { newPoly, intPoly, signedCoder };
}

// --- BigInt scalars ----------------------------------------------------------

const _0n = /* @__PURE__ */ BigInt(0);
const _1n = /* @__PURE__ */ BigInt(1);
const _10n = /* @__PURE__ */ BigInt(10);
const _25n = /* @__PURE__ */ BigInt(25);
const _31n = /* @__PURE__ */ BigInt(31);
const _32n = /* @__PURE__ */ BigInt(32);
const _63n = /* @__PURE__ */ BigInt(63);
const _64n = /* @__PURE__ */ BigInt(64);
const MASK_63n = /* @__PURE__ */ BigInt("0x7fffffffffffffff");
const MASK_32n = /* @__PURE__ */ BigInt("0xffffffff");

// --- Float core: Falcon's binary64 complex FFT -------------------------------

type ComplexElm<T = number> = { re: T; im: T };
type CPoly = ComplexElm<number>[];
type FPoly = Float64Array<ArrayBuffer>;

/** Zero complex-polynomial temporaries in place. Requires fully initialized entries. */
const cleanCPoly = (...list: CPoly[]): void => {
  for (const p of list) {
    for (let i = 0; i < p.length; i++) {
      p[i]!.re = 0;
      p[i]!.im = 0;
    }
  }
};

// Falcon's binary64 complex field wrapper. One IEEE operation per statement,
// in the reference's evaluation order — float-determinism rule 2.
const fComplex = {
  add: (a: ComplexElm, b: ComplexElm): ComplexElm => ({
    re: a.re + b.re,
    im: a.im + b.im,
  }),
  sub: (a: ComplexElm, b: ComplexElm): ComplexElm => ({
    re: a.re - b.re,
    im: a.im - b.im,
  }),
  mul: (a: ComplexElm, b: ComplexElm): ComplexElm => ({
    re: a.re * b.re - a.im * b.im,
    im: a.re * b.im + a.im * b.re,
  }),
  neg: (a: ComplexElm): ComplexElm => ({ re: -a.re, im: -a.im }),
  conj: (a: ComplexElm): ComplexElm => ({ re: a.re, im: -a.im }),
  scale: (a: ComplexElm, x: number): ComplexElm => ({
    re: a.re * x,
    im: a.im * x,
  }),
  // Left association `((a.re² + a.im²) + b.re²) + b.im²` matches the reference exactly.
  magSqSum: (a: ComplexElm, b: ComplexElm): number =>
    a.re * a.re + a.im * a.im + b.re * b.re + b.im * b.im,
};

// Falcon real-polynomial FFT layout: [...re, ...im]. Requires an even-length
// flat array and copies into fresh objects instead of creating views.
const ComplexArr = {
  decode(lst: ArrayLike<number>): CPoly {
    const N = lst.length;
    const hn = N >> 1;
    if (N === 0) return [];
    if (N % 2 !== 0)
      throw new Error(
        "Array length must be even to pair real and imaginary parts.",
      );
    const res: CPoly = [];
    for (let i = 0; i < hn; i++) res.push({ re: lst[i]!, im: lst[i + hn]! });
    return res;
  },
  encode(lst: CPoly): number[] {
    const re: number[] = [];
    const im: number[] = [];
    for (const i of lst) {
      re.push(i.re);
      im.push(i.im);
    }
    return [...re, ...im];
  },
};

// Root-table layout [re0, im0, re1, im1, ...]: used for COMPLEX_ROOTS, not
// Falcon's packed polynomial FFT layout.
const ComplexArrInterleaved = {
  decode(lst: ArrayLike<number>): CPoly {
    const len = lst.length;
    if (len === 0) return [];
    if (len % 2 !== 0)
      throw new Error(
        "Array length must be even to pair real and imaginary parts.",
      );
    const res: CPoly = [];
    // Iterate through the list, taking two elements at a time
    for (let i = 0; i < len; i += 2) res.push({ re: lst[i]!, im: lst[i + 1]! });
    return res;
  },
  encode(lst: CPoly): number[] {
    const res: number[] = [];
    for (const c of lst) {
      res.push(c.re);
      res.push(c.im);
    }
    return res;
  },
};

// Detached copy of the exact round-3 / PQClean fpr_gm_tab payload in original order.
const COMPLEX_ROOTS_O =
  /* @__PURE__ */ ComplexArrInterleaved.decode(COMPLEX_ROOTS);
// Re-map roots into the local forward FFTCore schedule
// `{ dit: false, invertButterflies: true, brp: false }`.
// Index 0 stays intentionally unused because FFTCore's forward group counter starts at 1.
const FFTCoreRoots: Record<number, CPoly> = {};
// Inverse FFTCore reads roots as `N - grp`, so fill this table from the end and store
// -conj(root) rather than plain conjugates to match Falcon's split/iFFT sign convention
// under the local butterfly.
const FFTCoreRootsConj: Record<number, CPoly> = {};
for (let logn = 0; logn < 10; logn++) {
  const out: CPoly = new Array(1 << logn);
  const outC: CPoly = new Array(1 << logn);
  for (let i = 0, g1 = 1, g2 = 1; i < logn; i++) {
    const ng = 1 << i;
    for (let k = 0; k < ng; k++) out[g1++] = COMPLEX_ROOTS_O[(ng << 1) + k]!;
    const ng2 = 1 << (logn - i);
    for (let k = 0; k < ng2 >> 1; k++)
      outC[out.length - g2++] = fComplex.neg(
        fComplex.conj(COMPLEX_ROOTS_O[ng2 + k]!),
      );
  }
  FFTCoreRoots[logn] = out;
  FFTCoreRootsConj[logn] = outC;
}

/**
 * Mixed float-poly helper surface: most methods allocate / return fresh values,
 * but FFT() and iFFT() mutate their CPoly input in place. Flat Float64Array
 * buffers use ComplexArr's [...re, ...im] layout.
 */
function getFloatPoly(logn: number) {
  const n = 1 << logn;
  const N_COMPLEX = n >> 1;
  const hn = Math.log2(N_COMPLEX);
  const fftOpts = {
    N: N_COMPLEX,
    invertButterflies: true,
    skipStages: 0,
    brp: false,
  };
  const inv = 1.0 / N_COMPLEX;
  // Transform closures built once per getFloatPoly call instead of per FFT
  // invocation — FFT/iFFT run inside the signing hot loop (ffsampRec visits
  // every tree node) and rebuilding FFTCore's closure per call wasted the
  // roots-table lookup and options merge each time.
  const fft = FFTCore(fComplex, { ...fftOpts, dit: false, roots: FFTCoreRoots[hn]! });
  const ifft = FFTCore(fComplex, { ...fftOpts, dit: true, roots: FFTCoreRootsConj[hn]! });
  return {
    to: (f: FPoly): CPoly => ComplexArr.decode(Array.from(f)),
    from: (f: CPoly): FPoly => new Float64Array(ComplexArr.encode(f)),
    // Runtime callers also pass HashToPoint's Uint16Array output here; the
    // implementation only needs a numeric ArrayLike shape.
    convSmall: (f: ArrayLike<number>): CPoly =>
      ComplexArr.decode(Array.from(f)),
    add: (a: CPoly, b: CPoly): CPoly => a.map((i, j) => fComplex.add(i, b[j]!)),
    sub: (a: CPoly, b: CPoly): CPoly => a.map((i, j) => fComplex.sub(i, b[j]!)),
    neg: (a: CPoly): CPoly => a.map((i) => fComplex.neg(i)),
    mul: (a: CPoly, b: CPoly): CPoly => a.map((i, j) => fComplex.mul(i, b[j]!)),
    conj: (a: CPoly): CPoly => a.map((i) => fComplex.conj(i)),
    mulConst: (a: CPoly, x: number): CPoly =>
      a.map((i) => fComplex.scale(i, x)),
    scaleNorm: (a: CPoly, b: FPoly): CPoly =>
      a.map((i, j) => fComplex.scale(i, b[j]!)),
    invNorm: (a: CPoly, b: CPoly): FPoly =>
      new Float64Array(a.map((i, j) => 1.0 / fComplex.magSqSum(i, b[j]!))),
    FFT: (f: CPoly): CPoly => fft(f),
    iFFT(f: CPoly): CPoly {
      ifft(f);
      for (let i = 0; i < f.length; i++) f[i] = fComplex.scale(f[i]!, inv);
      return f;
    },
  };
}

// --- ChaCha20 (RFC 8439 §2.3 block fn) + float helpers for the FFT sampler ---

/** 32-bit left rotation over canonical-unsigned words (local, zero-dep). */
const rotl = (a: number, n: number): number =>
  ((a << n) | (a >>> (32 - n))) >>> 0;

// Falcon's PRNG uses the RFC 8439 §2.3 block function with all 32 bits of state word 12
// drawn from SHAKE256. Its own 64-bit counter is mixed into words 14 and 15.
function chacha20Block(state: Uint32Array, out: Uint32Array): void {
  out.set(state);
  const quarterRound = (a: number, b: number, c: number, d: number) => {
    out[a] = out[a]! + out[b]!; // Uint32Array assignment wraps mod 2³²
    out[d] = rotl(out[d]! ^ out[a]!, 16);
    out[c] = out[c]! + out[d]!;
    out[b] = rotl(out[b]! ^ out[c]!, 12);
    out[a] = out[a]! + out[b]!;
    out[d] = rotl(out[d]! ^ out[a]!, 8);
    out[c] = out[c]! + out[d]!;
    out[b] = rotl(out[b]! ^ out[c]!, 7);
  };
  for (let i = 0; i < 10; i++) {
    quarterRound(0, 4, 8, 12);
    quarterRound(1, 5, 9, 13);
    quarterRound(2, 6, 10, 14);
    quarterRound(3, 7, 11, 15);
    quarterRound(0, 5, 10, 15);
    quarterRound(1, 6, 11, 12);
    quarterRound(2, 7, 8, 13);
    quarterRound(3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) out[i] = out[i]! + state[i]!;
}

function ldlFFT(logn: number, g00t: CPoly, g01t: CPoly, g11t: CPoly) {
  // Algorithm 8: LDL*(G)
  // (Page 37)
  // Require: A full-rank self-adjoint matrix G = (Gᵢⱼ) ∈ FFT(Q[x]/(φ))²ˣ²
  // Ensure: The LDL* decomposition G = LDL* over FFT(Q[x]/(φ))
  // Format: All polynomials are in FFT representation.
  // 1: D₀₀ ← G₀₀
  // 2: L₁₀ ← G₁₀/G₀₀
  // 3: D₁₁ ← G₁₁ - L₁₀ ⊙ L₁₀* ⊙ G₀₀
  // 4: L ← [ 1 0 ; L₁₀ 1 ], D ← [ D₀₀ 0 ; 0 D₁₁ ]
  // 5: return (L, D)

  // Algorithm 9: ffLDL*(G)
  // (Page 37)
  // Require: A full-rank Gram matrix G ∈ FFT(Q[x]/(xⁿ + 1))²ˣ²
  // Ensure: A binary tree T
  // Format: All polynomials are in FFT representation.
  // 1: (L, D) ← LDL*(G) ▷ L = [ 1 0 ; L₁₀ 1 ], D = [ D₀₀ 0 ; 0 D₁₁ ]
  // 2: T.value ← L₁₀
  // 3: if (n = 2) then
  // 4:     T.leftchild ← D₀₀
  // 5:     T.rightchild ← D₁₁
  // 6:     return T
  // 7: else
  // 8:     d₀₀, d₀₁ ← splitfft(D₀₀) ▷ dᵢⱼ ∈ FFT(Q[x]/(x^{n/2} + 1))
  // 9:     d₁₀, d₁₁ ← splitfft(D₁₁)
  // 10:     G₀ ← [ d₀₀ d₀₁ ; d₀₁* d₀₀ ], G₁ ← [ d₁₀ d₁₁ ; d₁₁* d₁₀ ]
  //         ▷ Since D₀₀, D₁₁ are self-adjoint, (3.30) applies
  // 11:     T.leftchild ← ffLDL*(G₀) ▷ Recursive calls
  // 12:     T.rightchild ← ffLDL*(G₁)
  // 13:     return T

  // Recursive calls may alias g00t and g11t, and the top-level arrays persist across signing
  // retries. LDL replaces array entries, so shallow copies keep both kinds of caller state intact.
  g00t = g00t.slice();
  g01t = g01t.slice();
  g11t = g11t.slice();
  const hn = 1 << (logn - 1);
  for (let i = 0; i < hn; i++) {
    const g01 = g01t[i]!;
    const g11 = g11t[i]!;
    const mu = fComplex.scale(g01, 1.0 / g00t[i]!.re);
    g11t[i] = { re: g11.re - (mu.re * g01.re + mu.im * g01.im), im: g11.im };
    g01t[i] = fComplex.conj(mu);
  }
  return { g00: g00t, g01: g01t, g11: g11t };
}

function ApproxExp(x: number, ccs: number): number {
  // Algorithm 13: ApproxExp(x, ccs), (Page 42)
  // Require: Floating-point values x ∈ [0, ln(2)] and ccs ∈ [0, 1]
  // Ensure: A floating approximation of ccs · exp(-x); berExp() applies the later 2^63 scaling.
  // 1: C = [0x00000004741183A3, ...]
  // 2: y ← C[0] ▷ y and z remain in {0, ..., 2⁶³ - 1} the whole algorithm.
  // 3: z ← ⌊2⁶³ · x⌋
  // 4: for i = 1, ..., 12 do
  // 5:     y ← C[i] - (z · y) >> 63 ▷ (z · y) fits in 126 bits, but we only need the top 63 bits
  // 6: z ← ⌊2⁶³ · ccs⌋
  // 7: y ← (z · y) >> 63
  // 8: return y
  // FACCT / round-3 Falcon's leading 1.0 coefficient is implicit in `return ccs * (1.0 + z * y)`,
  // so the table below stores the remaining 12 polynomial coefficients only.
  const ev = APPROX_EXP;
  const y = -x;
  let z = ev[ev.length - 1]!;
  for (let i = ev.length - 2; i >= 0; i--) z = z * y + ev[i]!;
  return ccs * (1.0 + z * y);
}

// --- Key/sig bit coders ------------------------------------------------------

// Same as the ml-dsa bits coder, but MSB-first packing.
const bitsCoderMSB = <
  T extends Int8Array<ArrayBuffer> | Uint16Array<ArrayBuffer>,
>(
  newPoly: (n: number) => T,
  N: number,
  d: number,
  c: CoefCoder,
): BytesCoderLen<T> => {
  const mask = getMask(d);
  const bytesLen = d * (N / 8);
  return {
    bytesLen,
    encode: (poly: T): Uint8Array => {
      if (poly.length !== N)
        throw new Error(`wrong length: expected ${N}, got ${poly.length}`);
      const r = new Uint8Array(bytesLen);
      for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < poly.length; i++) {
        buf = (buf << d) | (c.encode(poly[i]!) & mask);
        bufLen += d;
        for (; bufLen >= 8; bufLen -= 8)
          r[pos++] = (buf >>> (bufLen - 8)) & 0xff;
      }
      return r;
    },
    decode: (bytes: Uint8Array): T => {
      const r = newPoly(N);
      for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < bytes.length; i++) {
        buf = (buf << 8) | bytes[i]!;
        bufLen += 8;
        for (; bufLen >= d; bufLen -= d)
          r[pos++] = c.decode((buf >>> (bufLen - d)) & mask) as any;
      }
      return r;
    },
  };
};

// Adds a single leading tag byte. Exact body validation is delegated to `restCoder.decode()`.
// encode() zeroizes the temporary encoded body after copying, so wrapped encoders must return
// owned scratch bytes rather than caller-owned buffers.
const headerCoder = <T>(
  tag: number,
  restCoder: BytesCoderLen<T>,
): BytesCoderLen<T> => {
  return {
    bytesLen: 1 + restCoder.bytesLen,
    encode(value: T): Uint8Array {
      const body = restCoder.encode(value);
      const out = new Uint8Array(1 + body.length);
      out[0] = tag;
      out.set(body, 1);
      cleanBytes(body);
      return out;
    },
    decode(data: Uint8Array): T {
      if (data.length < 1 || data[0] !== tag)
        throw new Error(`wrong tag: expected ${tag}, got 0x${data[0]?.toString(16) ?? "eof"}`);
      return restCoder.decode(data.subarray(1));
    },
  };
};

// Falcon-specific Golomb-Rice compressed format:
// Vec<[1bit sign, 7 bit low, array(1 terminated).length==high <<7]>.
// decode() returns only coefficients, so callers must still enforce exact consumed length /
// canonical framing around the payload.
const compCoder = (n: number) => {
  const LIMIT = 2047;
  return {
    encode(data: Int16Array): Uint8Array<ArrayBuffer> {
      // Algorithm 17: Compress(s, slen) (Page 47)
      // Require: A polynomial s = Σ sᵢxⁱ ∈ Z[x] of degree < n, a string bitlength slen
      // Ensure: A compressed representation str of s of slen bits, or ⊥
      // 1: str ← {} ▷ str is the empty string
      // 2: for i from 0 to n-1 do ▷ At each step, str ← (str||strᵢ), where strᵢ encodes sᵢ
      // 3:     str ← (str||b), where b = 1 if sᵢ < 0, b = 0 otherwise ▷ Encode the sign of sᵢ
      // 4:     str ← (str||b₆b₅...b₀), where bⱼ = (|sᵢ| >> j) & 0x1
      //        ▷ Encode in binary the low bits of |sᵢ|
      // 5:     k ← |sᵢ| >> 7
      // 6:     str ← (str||0ᵏ1) ▷ Encode in unary the high bits of |sᵢ|
      // 7: if |str| > slen then
      // 8:     str ← ⊥ ▷ Abort if str is too long
      // 9: else
      // 10:     str ← (str||0^{slen-|str|}) ▷ Pad str to slen bits
      // 11: return str
      if (data.length !== n) throw new Error("wrong length");
      const res: number[] = [];
      let buf = 0;
      let bufLen = 0;
      const writeBits = (n: number, v: number) => {
        bufLen += n;
        buf = (buf << n) | v;
        // flush buffer if bigger than byte; bufLen legitimately reaches 0
        // after the final full byte, and the shared getMask() rejects 0.
        for (; bufLen >= 8; bufLen > 0 ? (buf &= getMask(bufLen)) : (buf = 0)) {
          bufLen -= 8;
          res.push((buf >>> bufLen) & 0xff);
        }
      };
      for (let i = 0; i < n; i++) {
        let v = data[i]!;
        if (!Number.isInteger(v) || v < -LIMIT || v > LIMIT)
          throw new Error(`data[${i}]=${v} out of range`);
        const sign = v < 0 ? 1 : 0;
        v = Math.abs(v);
        writeBits(1, sign);
        writeBits(7, v & 0b0111_1111); // low
        writeBits((v >>> 7) + 1, 1); // high (unary)
      }
      if (bufLen > 0) res.push((buf << (8 - bufLen)) & 0xff);
      return new Uint8Array(res);
    },
    decode(data: Uint8Array): Int16Array<ArrayBuffer> {
      // Algorithm 18: Decompress(str, slen), (Page 48)
      // Require: A bitstring str = (str[i])_{i=0,...,slen-1}, a bitlength slen
      // Ensure: A polynomial s = Σ sᵢxⁱ ∈ Z[x], or ⊥
      // 1: if |str| ≠ slen then ▷ Enforce fixed bitlength
      // 2:     return ⊥
      // 3: for i from 0 to (n-1) do
      // 4:     s'ᵢ ← Σ_{j=0 to 6} 2⁶⁻ʲ · str[1 + j] ▷ We recover the lowest bits of |sᵢ|.
      // 5:     k ← 0
      // 6:     while str[8 + k] = 0 do ▷ We recover the highest bits of |sᵢ|.
      // 7:         k ← k + 1
      // 8:     sᵢ ← (-1)^{str[0]} · (s'ᵢ + 2⁷k) ▷ We recompute sᵢ.
      // 9:     if (sᵢ = 0) and (str[0] = 1) then ▷ Enforce unique encoding if sᵢ = 0
      // 10:         return ⊥
      // 11:     str ← str with first 9 + k bits removed ▷ We remove the bits of str that encode sᵢ.
      // 12: if str contains any non-zero bits then ▷ Enforce trailing bits at 0
      // 13:     return ⊥
      // 14: return s = Σ_{i=0}^{n-1} sᵢxⁱ
      const res = new Int16Array(n);
      let buf = 0;
      let bufLen = 0;
      let pos = 0;
      const readBits = (n: number) => {
        for (; bufLen < n && pos < data.length; bufLen += 8)
          buf = (buf << 8) | data[pos++]!;
        if (bufLen < n)
          throw new Error(
            `end of buffer: len=${bufLen} buf=${buf} lastByte=${data[pos]}`,
          );
        bufLen -= n;
        const val = buf >>> bufLen;
        // bufLen legitimately reaches 0 when a coefficient ends on a byte
        // boundary; the shared getMask() rejects 0, so guard here.
        if (bufLen > 0) buf &= getMask(bufLen);
        else buf = 0;
        return val;
      };
      for (let resPos = 0; resPos < n; resPos++) {
        const sign = readBits(1);
        const low = readBits(7);
        let high = 0;
        // Reference comp_decode adds 128 for each unary zero and rejects immediately above 2047.
        // Waiting for the terminating one first lets an invalid coefficient scan the entire input.
        while (!readBits(1)) {
          high++;
          if (high > LIMIT >>> 7)
            throw new Error(`limit: ${low | (high << 7)} > ${LIMIT}`);
        }
        const v = low | (high << 7);
        if (sign && v === 0) throw new Error("negative zero encoding");
        if (v > LIMIT) throw new Error(`limit: ${v} > ${LIMIT}`);
        res[resPos] = sign ? -v : v;
      }
      if (buf) throw new Error("non-empty accumulator");
      return res;
    },
  };
};

// Falcon padded-signature helper. encode() assumes `data.length <= len`; decode() strips trailing
// zero padding and returns a subarray view, so it is not a generic byte-string codec.
const pad = (len: number) => ({
  encode(data: Uint8Array): Uint8Array<ArrayBuffer> {
    const res = new Uint8Array(len);
    res.set(data);
    return res;
  },
  decode(data: Uint8Array): Uint8Array<ArrayBuffer> {
    let end = data.length;
    while (end > 0 && data[end - 1] === 0) end--;
    return data.subarray(0, end) as Uint8Array<ArrayBuffer>;
  },
});

// --- Per-parameter-set instance ----------------------------------------------

type FalconRandom = (bytesLength: number) => Uint8Array;
export type FalconSigOpts = SigOpts & { random?: FalconRandom };
type SignatureRaw = { msg: Uint8Array; nonce: Uint8Array; s2: Uint8Array };
/** Supplies the public 40-byte nonce and the secret 48-byte sampler seed, in that order. */
type SignCoins = (
  sk: Uint8Array,
  msg: Uint8Array,
) => {
  nonce: Uint8Array;
  seed: Uint8Array;
};

/** Falcon attached-signature API. */
type FalconAttached = {
  info: { readonly type: "falcon" };
  lengths: {
    readonly seed: 48;
    readonly publicKey: number;
    readonly secretKey: number;
    readonly signRand: 48;
  };
  keygen: (seed?: Uint8Array) => {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
  };
  getPublicKey: (sk: Uint8Array) => Uint8Array;
  /**
   * Signs a message and appends it to the returned attached signature.
   */
  seal(
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts?: FalconSigOpts,
  ): Uint8Array;
  /** Verifies an attached signature and returns the embedded message. */
  open(sig: Uint8Array, publicKey: Uint8Array, opts?: VerOpts): Uint8Array;
};

/** Falcon detached-signature API with an attached-signature helper. */
export type FalconInstance = {
  info: { readonly type: "falcon" };
  lengths: {
    readonly seed: 48;
    readonly publicKey: number;
    readonly secretKey: number;
    readonly signRand: 48;
    /** Fixed detached length (padded) or parameter-set maximum (compact). */
    readonly signature: number;
  };
  keygen: (seed?: Uint8Array) => {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
  };
  getPublicKey: (sk: Uint8Array) => Uint8Array;
  /** Signs a message, returning one detached signature. */
  sign(
    msg: Uint8Array,
    secretKey: Uint8Array,
    sigOpts?: FalconSigOpts,
  ): Uint8Array;
  /** Verifies one detached signature; `false` for any well-formed-but-invalid or malformed input. */
  verify(
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array,
    verOpts?: VerOpts,
  ): boolean;
  attached: FalconAttached;
};

type FalconOpts = {
  N: number;
  padded: boolean;
  // Table 3.3 fixed padded detached bytes, including the detached header byte and 40-byte nonce.
  sigLen: number;
  fgBits: number;
  FGBits: number;
  // Compressed-s payload bytes only, excluding the detached header byte and 40-byte nonce.
  paddedLen: number;
  // Compressed-s payload bytes only, excluding the detached header byte and 40-byte nonce.
  maxS2Len: number;
};

function genFalcon(opts: FalconOpts): FalconInstance {
  const { N } = opts;
  const logn = Math.log2(N);
  const id = <T>(n: T): T => n;
  const { newPoly, intPoly, signedCoder } = getIntPoly(logn);
  const floatPoly = getFloatPoly(logn);
  // Kinda like FFT Sampler: single function, but a lot of private deps and internal rng state
  class NTRU {
    private logn: number;
    private shake: ReturnType<typeof shake256.create>;
    constructor(logn: number, seed: Uint8Array) {
      this.logn = logn;
      this.shake = shake256.create().update(seed);
    }
    private gaussSingle() {
      const g = 1 << (10 - this.logn);
      let val = 0;
      for (let i = 0; i < g; i++) {
        const r128 = bytesToNumberLE(this.shake.squeeze(16));
        const r1 = r128 & MASK_63n;
        const r2 = (r128 >> _64n) & MASK_63n;
        const sign = Number((r128 >> _63n) & _1n);
        let f = r1 < gauss_1024_12289[0]! ? 1 : 0;
        let v = 0;
        for (let k = 1; k < gauss_1024_12289.length; k++) {
          const tBit = r2 >= gauss_1024_12289[k]! ? 1 : 0;
          v |= k & -(tBit & (f ^ 1));
          f |= tBit;
        }
        val += sign === 1 ? -v : v;
      }
      return val;
    }
    private polyGauss(): SPoly {
      const n = 1 << this.logn;
      let mod2 = 0; // xor sum of previous elements
      const f = new Int8Array(n);
      for (let u = 0; u < n; u++) {
        let s;
        while (true) {
          s = this.gaussSingle();
          if (s < -127 || s > 127) continue;
          if (u === n - 1) if ((mod2 ^ (s & 1)) === 0) continue;
          break;
        }
        if (u < n - 1) mod2 ^= s & 1;
        f[u] = s;
      }
      return f;
    }
    private galoisNorm(logn: number, a: BPoly): BPoly {
      const n = 1 << logn;
      const d = new Array<bigint>(n >> 1);
      for (let k = 0; k < n; k += 2) {
        let s: bigint = _0n;
        for (let i = 0; i <= k; i += 2) s += a[i]! * a[k - i]!;
        for (let i = k + 2; i < n; i += 2) s -= a[i]! * a[k + n - i]!;
        d[k >>> 1] = s;
      }
      for (let k = 0; k < n; k += 2) {
        let s: bigint = _0n;
        for (let i = 1; i < k; i += 2) s += a[i]! * a[k - i]!;
        for (let i = k + 1; i < n; i += 2) s -= a[i]! * a[k + n - i]!;
        d[k >>> 1]! -= s;
      }
      return d;
    }
    private mulConjD(logn: number, d: BPoly, a: BPoly, b: BPoly): BPoly {
      const n = 1 << logn;
      for (let k = 0; k < n; k++) {
        let s: bigint = _0n;
        for (let i = 0; i <= k; i += 2) s += b[i >>> 1]! * a[k - i]!;
        for (let i = k + 2 - (k & 1); i < n; i += 2)
          s -= b[i >>> 1]! * a[k + n - i]!;
        if ((k & 1) === 0) d[k] = s;
        else d[k] = -s;
      }
      return d;
    }
    private subMul(
      logn: number,
      a: BPoly,
      b: BPoly,
      c: BPoly,
      e: bigint,
    ): BPoly {
      const n = 1 << logn;
      for (let k = 0; k < n; k++) {
        let s: bigint = _0n;
        for (let i = 0; i <= k; i++) s += b[i]! * c[k - i]!;
        for (let i = k + 1; i < n; i++) s -= b[i]! * c[k + n - i]!;
        a[k]! -= s << e;
      }
      return a;
    }
    private reduce(
      logn: number,
      f: BPoly,
      g: BPoly,
      F: BPoly,
      G: BPoly,
      logn_top: number,
    ): boolean {
      // Algorithm 7: Reduce(f, g, F, G) (Page 35): k ← ⌊(Ff*+Gg*)/(ff*+gg*)⌋;
      // F ← F - kf; G ← G - kg; repeat while k ≠ 0. Multiple iterations may
      // be needed if k is computed in small precision.
      const n = 1 << logn;
      const depth = logn_top - logn;
      const floatPoly = getFloatPoly(logn);
      const slen = MAX_BL_SMALL[depth]!;
      const llen = MAX_BL_LARGE[depth]!;
      let maxFGBits = BigInt(31 * llen);
      let FGlen = BigInt(llen);
      const scalefg = BigInt(31 * (slen - 10));
      const fgMaxBits = BITLENGTH[depth]!.avg + 6 * BITLENGTH[depth]!.std;
      const fgMinBits = BITLENGTH[depth]!.avg - 6 * BITLENGTH[depth]!.std;
      let scaleK = BigInt(Math.round(31 * llen - fgMinBits));
      const fx = new Float64Array(n);
      const gx = new Float64Array(n);
      for (let i = 0; i < n; i++) {
        fx[i] = Number(f[i]! >> scalefg);
        gx[i] = Number(g[i]! >> scalefg);
      }
      const rt3 = floatPoly.conj(floatPoly.FFT(floatPoly.to(fx)));
      const rt4 = floatPoly.conj(floatPoly.FFT(floatPoly.to(gx)));
      const rt5 = floatPoly.invNorm(rt3, rt4);

      const Fx = new Float64Array(n);
      const Gx = new Float64Array(n);
      const k = new Array<bigint>(n);
      while (true) {
        const scaleFG = _31n * (FGlen - _10n);
        for (let i = 0; i < n; i++) {
          Fx[i] = Number(F[i]! >> scaleFG);
          Gx[i] = Number(G[i]! >> scaleFG);
        }
        const rt2 = floatPoly.mul(floatPoly.FFT(floatPoly.to(Gx)), rt4);
        const rt1 = floatPoly.mul(floatPoly.FFT(floatPoly.to(Fx)), rt3);
        const rt2f = floatPoly.from(
          floatPoly.iFFT(floatPoly.scaleNorm(floatPoly.add(rt2, rt1), rt5)),
        );
        const pdc = 2 ** Number(scaleFG - scalefg - scaleK);
        for (let i = 0; i < n; i++) {
          const BOUND = 2147483647.0;
          const val = rt2f[i]! * pdc;
          if (val <= -BOUND || val >= BOUND) return false;
          k[i] = BigInt(Math.round(val));
        }
        F = this.subMul(logn, F, f, k, scaleK); // 3:     F ← F - kf
        G = this.subMul(logn, G, g, k, scaleK); // 4:     G ← G - kg
        const maxfgNew = scaleK + BigInt(Math.round(fgMaxBits)) + _10n;
        if (maxfgNew < maxFGBits) maxFGBits = maxfgNew;
        if (FGlen > _1n && FGlen * _31n >= maxFGBits + _31n) FGlen--;
        if (scaleK <= _0n) break;
        scaleK -= _25n;
        if (scaleK < _0n) scaleK = _0n;
      }
      return true;
    }
    // Recursive descent from logn to 0 (Algorithm 6: NTRUSolve).
    private solveBranch(
      logn: number,
      f: BPoly,
      g: BPoly,
      F: BPoly,
      G: BPoly,
      logn_top?: number,
    ): boolean {
      if (logn === 0) {
        // 1: if n = 1 then — extended GCD on the two scalars
        const xf = f[0]!;
        const xg = g[0]!;
        // We can rely on 'invert' to throw if they are not coprime.
        if (xf <= _0n || xg <= _0n) return false;
        try {
          const u1 = invert(xf, xg); //  if gcd(f, g) ≠ 1 then
          const v1 = (_1n - u1 * xf) / xg;
          F[0] = -v1 * QBig; // 5:     (F, G) ← (vq, uq)
          G[0] = u1 * QBig;
          return true;
        } catch {
          return false;
        }
      }
      if (logn_top === undefined) logn_top = logn;
      const n = 1 << logn;
      const hn = n >>> 1;
      if (!f || f.length < n || !g || g.length < n) return false;
      const fp = this.galoisNorm(logn, f); // 8:     f' ← N(f)
      const gp = this.galoisNorm(logn, g); // 9:     g' ← N(g)
      const Fp = new Array<bigint>(hn); // 10:   (F', G') ← NTRUSolve_{n/2,q}(f', g')
      const Gp = new Array<bigint>(hn);
      if (!this.solveBranch(logn - 1, fp, gp, Fp, Gp, logn_top)) return false;
      F = this.mulConjD(logn, F, g, Fp); // 11:    F ← F'(x²)g(-x)
      G = this.mulConjD(logn, G, f, Gp); // 12:    G ← G'(x²)f(-x)
      return this.reduce(logn, f, g, F, G, logn_top); // 13: Reduce(f, g, F, G)
    }
    private solve(f: SPoly, g: SPoly): [SPoly, SPoly] | false {
      // Algorithm 5: NTRUGen(φ, q) steps 12–15: NTRUSolve + smallness check.
      const n = 1 << logn;
      const bf = Array.from(f).map(BigInt);
      const bg = Array.from(g).map(BigInt);
      const bF = new Array<bigint>(n);
      const bG = new Array<bigint>(n);
      if (!this.solveBranch(logn, bf, bg, bF, bG)) return false;
      const F = new Int8Array(n);
      const G = new Int8Array(n);
      for (let i = 0; i < n; i++) {
        const x = bF[i]!;
        const y = bG[i]!;
        if (x < -127 || x > +127 || y < -127 || y > +127) return false;
        F[i] = Number(x);
        G[i] = Number(y);
      }
      return [F, G];
    }
    generate(): [SPoly, SPoly, SPoly, SPoly, IPoly] {
      // Algorithm 4: Keygen(φ, q) — rejection loop until every check passes.
      let max = 1_000_000;
      let curr = 0;
      while (true) {
        if (curr++ === max) throw new Error("can't generate key");
        const f = this.polyGauss();
        const g = this.polyGauss();
        let lim = 1 << (opts.fgBits - 1);
        for (let u = 0; u < N; u++) {
          if (f[u]! >= lim || f[u]! <= -lim || g[u]! >= lim || g[u]! <= -lim) {
            lim = -1;
            break;
          }
        }
        if (lim < 0) continue;
        const normf = intPoly.smallSqnorm(f);
        const normg = intPoly.smallSqnorm(g);
        // JS sums mod 2^32 here; Dart's wider int takes the same branch: an
        // overflow flag collapses `norm` to -1, and any true overflow exceeds
        // 16823 either way — rejection is identical.
        const norm = (normf + normg) | -((normf | normg) >>> 31);
        // Cheap integer prefilter for the same 1.17^2*q Gram-Schmidt bound;
        // ceil(BNORM_MAX) = 16823.
        if (norm >= 16823) continue;
        let rt1 = floatPoly.FFT(floatPoly.convSmall(f));
        let rt2 = floatPoly.FFT(floatPoly.convSmall(g));
        const rt3 = floatPoly.invNorm(rt1, rt2);
        rt1 = floatPoly.iFFT(
          floatPoly.scaleNorm(floatPoly.mulConst(floatPoly.conj(rt1), Q), rt3),
        );
        rt2 = floatPoly.iFFT(
          floatPoly.scaleNorm(floatPoly.mulConst(floatPoly.conj(rt2), Q), rt3),
        );
        // Separate reals and then imaginary to enforce numerical stability
        let bnorm = 0;
        for (let u = 0; u < rt1.length; u++) {
          bnorm += rt1[u]!.re * rt1[u]!.re;
          bnorm += rt2[u]!.re * rt2[u]!.re;
        }
        for (let u = 0; u < rt1.length; u++) {
          bnorm += rt1[u]!.im * rt1[u]!.im;
          bnorm += rt2[u]!.im * rt2[u]!.im;
        }
        if (!(bnorm < BNORM_MAX)) continue;
        let pub;
        try {
          pub = computePublic(f, g);
        } catch {
          continue;
        }
        const solved = this.solve(f, g);
        if (solved === false) continue;
        return [f, g, solved[0], solved[1], pub]; // f g F G h
      }
    }
  }
  // same as ml-dsa id, but MSB bits
  const modqCoder = () => {
    const coder = bitsCoderMSB(newPoly, N, 14, {
      encode: id,
      decode: id,
    }) as BytesCoderLen<IPoly>;
    return {
      bytesLen: coder.bytesLen,
      encode(poly: IPoly) {
        // Keep these raw checks in sync with Q:
        // Falcon public-key coefficients must stay in [0, q - 1].
        for (let i = 0; i < poly.length; i++)
          if (poly[i]! >= 12289)
            throw new Error("public key coeff out of range");
        return coder.encode(poly);
      },
      decode(bytes: Uint8Array) {
        // Round-3 Falcon requires exact body length here; otherwise truncated
        // keys decode as zero-padded and overlong keys silently ignore the tail.
        if (bytes.length !== coder.bytesLen)
          throw new Error("wrong public key length");
        const poly = coder.decode(bytes);
        // Keep these raw checks in sync with Q:
        // Falcon public-key coefficients must stay in [0, q - 1].
        for (let i = 0; i < poly.length; i++)
          if (poly[i]! >= 12289)
            throw new Error("public key coeff out of range");
        const normalized = coder.encode(poly);
        if (normalized.length !== bytes.length)
          throw new Error("wrong public key length");
        for (let i = 0; i < bytes.length; i++)
          if (bytes[i] !== normalized[i])
            throw new Error("wrong public key encoding");
        return poly;
      },
    };
  };
  const trimI8Coder = (bits: number) => {
    const shift = 32 - bits;
    const coder = bitsCoderMSB((len) => new Int8Array(len), N, bits, {
      encode: (v) => v & ((1 << bits) - 1),
      decode: (w) => ((w & getMask(bits)) << shift) >> shift,
    }) as BytesCoderLen<SPoly>;
    return {
      bytesLen: coder.bytesLen,
      encode(poly: SPoly) {
        // Secret-key trim encodings keep a symmetric signed range and reserve the most-negative
        // value as a non-canonical sentinel, so encode() and decode() intentionally use different bounds.
        const max = (1 << (bits - 1)) - 1;
        const min = -max;
        for (let i = 0; i < poly.length; i++)
          if (poly[i]! < min || poly[i]! > max)
            throw new Error("private key coeff out of range");
        return coder.encode(poly);
      },
      decode(bytes: Uint8Array) {
        const poly = coder.decode(bytes);
        const min = -(1 << (bits - 1));
        for (let i = 0; i < poly.length; i++)
          if (poly[i] === min) throw new Error("forbidden private key coeff");
        return poly;
      },
    };
  };
  const fgCoder = trimI8Coder(opts.fgBits);
  const FGCoder = trimI8Coder(opts.FGBits);
  // 0x50 + logn || f || g || F
  const secretKeyCoder = headerCoder(
    0x50 + logn,
    splitCoder("falcon.secretKey", fgCoder, fgCoder, FGCoder),
  ) as unknown as BytesCoderLen<[SPoly, SPoly, SPoly]>;
  const publicKeyCoder = headerCoder(
    0x00 + logn,
    modqCoder(),
  ) as BytesCoderLen<IPoly>;
  const decodePaddedSig = (s2: Uint8Array): Uint8Array<ArrayBuffer> => {
    // The fixed padded form accepts only a canonical compressed payload
    // followed by an all-zero tail.
    const normalized = compCoder(N).encode(compCoder(N).decode(s2));
    for (let i = normalized.length; i < s2.length; i++)
      if (s2[i] !== 0) throw new Error("non-zero padding");
    return normalized;
  };
  const decodeUnpaddedSig = (s2: Uint8Array): Uint8Array<ArrayBuffer> => {
    // Unpadded attached and detached signatures require the compressed payload to use its exact
    // canonical bitlength. Appending a zero tail and adjusting the outer container length must
    // still be rejected.
    const normalized = compCoder(N).encode(compCoder(N).decode(s2));
    if (normalized.length !== s2.length)
      throw new Error("wrong signature length");
    return s2 as Uint8Array<ArrayBuffer>;
  };
  const decodeSig = opts.padded ? decodePaddedSig : decodeUnpaddedSig;
  // Unpadded: [ 2B sig_len ] [ 40B nonce ] [ message ] [ 1B header ] [ compressed_sig ]
  // Padded [ 1B header ] [ 40B nonce ] [ compressed_sig ] [ padding ] | [ message ]
  const SignatureCoderBasic = (logn: number) => {
    const TYPE_BYTE = 0x20 + logn;
    return {
      encode({ msg, nonce, s2 }: SignatureRaw): Uint8Array<ArrayBuffer> {
        let compressed: Uint8Array = s2;
        const payloadLen = 1 + compressed.length;
        const totalLen = 2 + NONCELEN + msg.length + payloadLen;
        const out = new Uint8Array(totalLen);
        let i = 0;
        out[i++] = (payloadLen >> 8) & 0xff;
        out[i++] = payloadLen & 0xff;
        out.set(nonce, i);
        i += NONCELEN;
        out.set(msg, i);
        i += msg.length;
        out[i++] = TYPE_BYTE;
        out.set(compressed, i);
        return out;
      },
      decode(data: Uint8Array): SignatureRaw {
        if (!data || data.length < NONCELEN + 3)
          throw new Error("signature coder: wrong length");
        const len = (data[0]! << 8) | data[1]!;
        const s2Len = len - 1;
        const msgLen = data.length - NONCELEN - 3 - s2Len;
        if (msgLen < 0) throw new Error("signature coder: wrong msg length");
        const typeByte = data[2 + NONCELEN + msgLen]!;
        if (typeByte !== TYPE_BYTE)
          throw new Error("signature coder: wrong type byte");
        const nonce = data.subarray(2, 2 + NONCELEN);
        const msg = data.subarray(2 + NONCELEN, 2 + NONCELEN + msgLen);
        const s2 = decodeUnpaddedSig(data.subarray(2 + NONCELEN + msgLen + 1));
        if (s2.length !== s2Len)
          throw new Error("signature coder: wrong s2 length");
        return { msg, nonce, s2 };
      },
    };
  };
  const SignatureCoderPadded = (logn: number) => {
    const sigLen = opts.paddedLen;
    return {
      encode({ msg, nonce, s2 }: SignatureRaw): Uint8Array {
        return headerCoder(
          0x30 + logn,
          splitCoder(
            "falcon.signature",
            bytesCoder(NONCELEN),
            bytesCoder(sigLen),
            bytesCoder(msg.length),
          ),
        ).encode([nonce, pad(sigLen).encode(s2), msg]);
      },
      decode(data: Uint8Array): SignatureRaw {
        // Keep API misuse on the coder's TypeError path before reading the container length.
        abytes(data, undefined, "signature");
        // The compressed-signature field is fixed-width here; only the message is variable. A
        // container shorter than the fixed part would make the s2 field borrow bytes from nowhere
        // and let a truncated encoding open to the same message.
        const msgLen = data.length - NONCELEN - sigLen - 1;
        if (msgLen < 0) throw new Error("signature coder: wrong length");
        const [nonce, s2, msg] = headerCoder(
          0x30 + logn,
          splitCoder(
            "falcon.signature",
            bytesCoder(NONCELEN),
            bytesCoder(sigLen),
            bytesCoder(msgLen),
          ),
        ).decode(data);
        return { nonce, s2: decodeSig(s2), msg };
      },
    };
  };
  const SignatureCoder = (
    opts.padded ? SignatureCoderPadded : SignatureCoderBasic
  )(logn);
  // [ 1B header ] [ 40B nonce ] [ compressed_sig ]
  const SignatureCoderDetached = (logn: number) => {
    const paddedSigLen = opts.sigLen - 1 - NONCELEN;
    const getSigLen = (s2: Uint8Array): number =>
      opts.padded ? paddedSigLen : s2.length;
    return {
      encode({ nonce, s2 }: { nonce: Uint8Array; s2: Uint8Array }): Uint8Array {
        return headerCoder(
          0x30 + logn,
          splitCoder(
            "falcon.detachedSignature",
            bytesCoder(NONCELEN),
            bytesCoder(getSigLen(s2)),
          ),
        ).encode([nonce, opts.padded ? pad(paddedSigLen).encode(s2) : s2]);
      },
      decode(data: Uint8Array): {
        nonce: Uint8Array<ArrayBuffer>;
        s2: Uint8Array<ArrayBuffer>;
      } {
        // Unpadded Round-3 signatures have parameter-set maxima (header + nonce + s2):
        // 752 bytes for Falcon-512 and 1462 for Falcon-1024. Reject before creating views or
        // entering the bit decoder so attacker-sized inputs cannot cause proportional work.
        if (!opts.padded && data.length > 1 + NONCELEN + opts.maxS2Len)
          throw new Error("detached signature too long");
        // Padded detached signatures are fixed-length (`lengths.signature`), so the payload width
        // must come from the parameter set, not from the input: deriving it would accept appended
        // zero bytes and truncated padding as extra valid encodings of the same signature.
        // Unpadded signatures are variable-length; decodeUnpaddedSig() enforces the exact canonical
        // bitlength of whatever remains.
        const payloadLen = opts.padded
          ? paddedSigLen
          : data.length - NONCELEN - 1;
        const [nonce, raw] = headerCoder(
          0x30 + logn,
          splitCoder(
            "falcon.detachedSignature",
            bytesCoder(NONCELEN),
            bytesCoder(payloadLen),
          ),
        ).decode(data);
        const s2 = decodeSig(raw);
        return { nonce, s2 } as {
          nonce: Uint8Array<ArrayBuffer>;
          s2: Uint8Array<ArrayBuffer>;
        };
      },
    };
  };
  // Round-3 Falcon rejects non-invertible f before division;
  // otherwise malformed secret keys leak a raw arithmetic error.
  // Returns NTT(f) after the nonzero-lane check;
  // callers still apply f^{-1} via coefficient-wise division.
  const invertF = (f: SPoly) => {
    const tt = intPoly.ntt(signedCoder.decode(f));
    for (let u = 0; u < N; u++)
      if (tt[u] === 0)
        throw new RangeError("invalid secretKey: non-invertible f");
    return tt;
  };
  function computePublic(f: SPoly, g: SPoly) {
    const tt = invertF(f);
    const h = intPoly.ntt(signedCoder.decode(g));
    // intPoly.div() returns to coefficient form via intt(), so public keys are encoded from the
    // canonical polynomial h = g/f and verifyRaw() re-enters the NTT domain later.
    const res = intPoly.div(h, tt); // h = g/f
    cleanBytes(tt);
    return res;
  }
  const checkModulus = 18433; // prime, 9 * 2048 + 1; 19 has order 2048, so x^N + 1 splits mod it
  // Dedicated negacyclic NTT for the NTRU basis check. Deliberately not a second genCrystals()
  // instance: closures from the same source share V8 type feedback, and running a second
  // instance makes the hot signing/verification NTTs measurably slower.
  const checkZetas = /* @__PURE__ */ (() => {
    const powMod = (b: number, e: number) => {
      let r = 1;
      for (; e > 0; e >>>= 1, b = (b * b) % checkModulus)
        if (e & 1) r = (r * b) % checkModulus;
      return r;
    };
    const psi = powMod(19, 2048 / (2 * N)); // primitive 2N-th root of unity
    const bits = Math.log2(N);
    const zetas = new Int32Array(N);
    for (let k = 0; k < N; k++) {
      let rev = 0;
      for (let i = 0; i < bits; i++) rev |= ((k >>> i) & 1) << (bits - 1 - i);
      zetas[k] = powMod(psi, rev);
    }
    return zetas;
  })();
  // Evaluates a small signed polynomial at every root of x^N + 1 modulo checkModulus.
  const checkNTT = (poly: SPoly): Int32Array => {
    const a = new Int32Array(N);
    // Map coefficients into [0, checkModulus) without branching on secret values.
    for (let i = 0; i < N; i++)
      a[i] = poly[i]! + (checkModulus & (poly[i]! >> 31));
    for (let len = N >> 1, k = 1; len >= 1; len >>= 1) {
      for (let start = 0; start < N; start += 2 * len) {
        const zeta = checkZetas[k++]!;
        for (let j = start; j < start + len; j++) {
          const t = (zeta * a[j + len]!) % checkModulus;
          a[j + len] = (a[j]! - t + checkModulus) % checkModulus;
          a[j] = (a[j]! + t) % checkModulus;
        }
      }
    }
    return a;
  };

  // Reconstruct the omitted secret-key limb G as g*F/f mod q, then mirror round-3 Falcon's centered
  // reduction and small-coefficient check. Validate the exact basis before using it for signing.
  function completePrivate(f: SPoly, g: SPoly, F: SPoly) {
    let t1 = intPoly.toMontgomery(intPoly.ntt(signedCoder.decode(g)));
    const t2 = intPoly.ntt(signedCoder.decode(F));
    const tt = invertF(f);
    t1 = intPoly.div(intPoly.mul(t1, t2), tt);
    const G = new Int8Array(N);
    for (let u = 0; u < N; u++) {
      let w = t1[u]!;
      // This mirrors round-3 Falcon's secret-key G reconstruction, not a generic centered reduction
      // helper: the threshold is floor(q/2), and w = Qhalf maps to -Qhalf - 1 here on purpose.
      w -= Q & ~-((w - Qhalf) >>> 31);
      const gi = w | 0;
      if (gi < -127 || gi > 127) {
        cleanBytes(t1, t2, tt, G);
        throw new Error("Coefficient out of bounds");
      }
      G[u] = gi;
    }
    cleanBytes(t1, t2, tt);
    // In Z[x]/(x^N + 1), f*G - g*F - q vanishes modulo q by construction. Each
    // coefficient has magnitude at most 2 * N * 127^2 + q, below q * checkModulus.
    // Vanishing modulo the second prime therefore proves exact equality.
    const nf = checkNTT(f);
    const ng = checkNTT(g);
    const nF = checkNTT(F);
    const nG = checkNTT(G);
    let mismatch = 0;
    for (let i = 0; i < N; i++)
      mismatch |= (nf[i]! * nG[i]! - ng[i]! * nF[i]! - Q) % checkModulus;
    cleanBytes(nf, ng, nF, nG);
    if (mismatch !== 0) {
      cleanBytes(G);
      throw new RangeError("invalid secretKey: invalid NTRU basis");
    }
    return G;
  }

  const keygenRaw = (seed: Uint8Array) => {
    const [f, g, F, _G, pub] = new NTRU(logn, seed).generate();
    const sk = secretKeyCoder.encode([f, g, F]);
    const pk = publicKeyCoder.encode(pub);
    cleanBytes(f, g, F, _G);
    return { publicKey: pk, secretKey: sk };
  };
  const tests = Object.freeze({
    publicKeyCoder: Object.freeze(publicKeyCoder),
    privateKeyCoder: Object.freeze(secretKeyCoder),
    compCoder: Object.freeze(compCoder(N)),
    completePrivate: (f: SPoly, g: SPoly, F: SPoly) => completePrivate(f, g, F),
    keygenRaw,
  });
  const info = Object.freeze({ type: "falcon" } as const);
  const keyLengths = Object.freeze({
    seed: 48 as const,
    publicKey: publicKeyCoder.bytesLen,
    secretKey: secretKeyCoder.bytesLen,
  });
  // `signRand` documents only the sampler-seed input length;
  // detached/attached signatures still include their own 40-byte nonce.
  const attachedLengths = Object.freeze({
    ...keyLengths,
    signRand: 48 as const,
  });
  // `signature` is the fixed detached length in padded mode and the
  // parameter-set maximum in compact mode (round-3 compact signatures are
  // variable-length; actual outputs are ≤ this). Deliberate deviation from
  // the reference, whose compact instances carry no signature length: the
  // repo registry pins one number per parameter set.
  const lengths = Object.freeze({
    ...attachedLengths,
    signature: opts.sigLen as number,
  });
  // No seed-length check inside keygenRaw: third-party vectors seed keygen with
  // SHAKE256 over arbitrary bytes; the public wrapper enforces 48.
  const keygen = (
    seed?: Uint8Array,
  ): { publicKey: Uint8Array; secretKey: Uint8Array } => {
    const randSeed = seed === undefined;
    if (randSeed) seed = randomBytes(48);
    abytes(seed!, 48, "seed");
    const res = keygenRaw(seed!);
    if (randSeed) cleanBytes(seed!);
    return res;
  };
  const getPublicKey = (sk: Uint8Array): Uint8Array => {
    abytes(sk, secretKeyCoder.bytesLen, "secretKey");
    const [f, g, F] = secretKeyCoder.decode(sk);
    try {
      const h = computePublic(f, g);
      cleanBytes(f, g, F);
      return publicKeyCoder.encode(h);
    } catch (e) {
      cleanBytes(f, g, F);
      throw e;
    }
  };
  function HashToPoint(nonce: Uint8Array, msg: Uint8Array): IPoly {
    // Algorithm 3: HashToPoint(str, q, n)
    // (Page 31)
    // Require: A string str, a modulus q ≤ 2¹⁶, a degree n ∈ N*
    // Ensure: An polynomial c = Σᵢ cᵢxⁱ in Zq[x]
    // 1: k ← ⌈2¹⁶/q⌉
    // 2: ctx ← SHAKE-256-Init()
    // 3: SHAKE-256-Inject(ctx, str)
    // 4: i ← 0
    // 5: while i < n do
    // 6:     t ← SHAKE-256-Extract(ctx, 16)
    // 7:     if t < kq then
    // 8:         cᵢ ← t mod q
    // 9:         i ← i + 1
    // 10: return c
    const h = shake256.create().update(nonce).update(msg); // 3: SHAKE-256-Inject(ctx, str)
    const c = new Uint16Array(N);
    // Round-3 Falcon keeps 16-bit draws only in 0..61444, i.e. below 61445 = 5*q, the largest
    // 16-bit multiple of q below 2^16; a literal ceil(2^16/q)*q would accept every sample.
    const kQ = 5 * Q;
    const tmp = new Uint8Array(2);
    for (let i = 0; i < N;) {
      h.xofInto(tmp); // 6:     t ← SHAKE-256-Extract(ctx, 16)
      const w = (tmp[0]! << 8) | tmp[1]!;
      if (w < kQ) c[i++] = w % Q; // 8:         cᵢ ← t mod q
    }
    return c;
  }
  // This is basically one sampling routine,
  // but it carries a lot of internal state and gets complex quickly.
  class FFSampler {
    private logn: number;
    // Shake
    private shake: ReturnType<typeof shake256.create>;
    private shakeBuf: Uint8Array;
    private shakeView: DataView;
    private ctrView: DataView;
    // ChaCha
    private ctr: bigint = _0n;
    private buf: Uint8Array;
    private bufView: DataView;
    private pos: number;
    private seedWords: Uint32Array;
    private chachaState: Uint32Array;
    private curBlock: Uint32Array;
    // Sampler
    private b01: CPoly;
    private b11: CPoly;
    private g00: CPoly;
    private g01: CPoly;
    private g11: CPoly;

    constructor(
      logn: number,
      seed: Uint8Array,
      b00: CPoly,
      b01: CPoly,
      b10: CPoly,
      b11: CPoly,
    ) {
      this.logn = logn;
      // Shake
      this.shake = shake256.create().update(seed);
      this.shakeBuf = new Uint8Array(56);
      this.shakeView = new DataView(this.shakeBuf.buffer);
      this.ctrView = new DataView(this.shakeBuf.buffer, 48, 8);
      // 8 key words and 4 nonce words, filled from shakeBuf after the sample() squeeze.
      this.seedWords = new Uint32Array(12);
      this.chachaState = new Uint32Array(16);
      this.chachaState.set(CHACHA20_SIGMA);
      this.curBlock = new Uint32Array(16);
      // whole rng buffer
      this.buf = new Uint8Array(8 * this.curBlock.byteLength);
      this.bufView = new DataView(this.buf.buffer);
      this.pos = this.buf.length; // not filled yet!
      // Sampler
      this.b01 = b01;
      this.b11 = b11;
      const { g00, g01, g11 } = this.gramFFT(b00, b10);
      this.g00 = g00;
      this.g01 = g01;
      this.g11 = g11;
    }
    destroy() {
      this.shake.destroy();
      cleanBytes(this.shakeBuf, this.chachaState, this.curBlock, this.buf);
      cleanCPoly(this.b01, this.b11, this.g00, this.g01, this.g11);
    }
    private refill(minBytes: number): void {
      if (this.buf.length - this.pos >= minBytes) return;
      const state = this.chachaState;
      const block32 = this.curBlock;
      const view = this.bufView;
      for (let i = 0; i < 8; i++, this.ctr++) {
        state[14] = this.seedWords[10]! ^ Number(this.ctr & MASK_32n);
        state[15] = this.seedWords[11]! ^ Number(this.ctr >> _32n);
        chacha20Block(state, block32);
        // Interleave like Falcon's AVX2 layout (by u32 chunks from 8 parallel chacha20),
        // serialized little-endian so byte-level consumers are host-endian independent.
        // (The reference swaps the u32 view in place on big-endian hosts, which would
        // toggle seedWords across signing retries — here serialization is explicit.)
        for (let j = 0; j < 16; j++)
          view.setUint32((i + j * 8) * 4, block32[j]!, true);
      }
      this.pos = 0;
    }
    // Sampler
    private gaussian0(): number {
      // Algorithm 12: BaseSampler()
      // (Page 41)
      // Require: -
      // Ensure: An integer z₀ ∈ {0, ..., 18} such that z ~ χ ▷ χ is uniquely defined by (3.33)
      // 1: u ← UniformBits(72) ▷ See (3.32)
      // 2: z₀ ← 0
      // 3: for i = 0, ..., 17 do
      // 4:     z₀ ← z₀ + [u < RCDT[i]] ▷ Note that one should use RCDT, not pdt or cdt
      // 5: return z₀
      this.refill(9);
      const t0 = this.bufView.getUint32(this.pos, true);
      const t1 = this.bufView.getUint32(this.pos + 4, true);
      const t2 = this.buf[this.pos + 8]!;
      this.pos += 9;
      const v0 = t0 & 0xffffff;
      const v1 = ((t0 >>> 24) & 0xff) | ((t1 & 0xffff) << 8);
      const v2 = ((t1 >>> 16) & 0xffff) | (t2 << 16);
      let z = 0;
      for (let i = 0; i < GAUSS0.length; i += 3) {
        let cc = (v0 - GAUSS0[i + 2]!) >>> 31;
        cc = (((v1 - GAUSS0[i + 1]!) | 0) - cc) >>> 31;
        cc = (((v2 - GAUSS0[i + 0]!) | 0) - cc) >>> 31;
        z += cc;
      }
      return z;
    }
    private berExp(x: number, ccs: number): boolean {
      // Algorithm 14: BerExp(x, ccs) (Page 43)
      // Require: Floating point values x, ccs ≥ 0
      // Ensure: A single bit, equal to 1 with probability ≈ ccs · exp(-x)
      // 1: s ← ⌊x/ln(2)⌋
      //    ▷ Compute the unique decomposition x = s · ln(2) + r,
      //      with (r, s) ∈ [0, ln 2) × Z⁺
      // 2: r ← x - s · ln(2)
      // 3: s ← min(s, 63)
      // 4: z ← (2 · ApproxExp(r, ccs) - 1) >> s ▷ z ≈ 2⁶⁴⁻ˢ · ccs · exp(-r) = 2⁶⁴ · ccs · exp(-x)
      // 5: i ← 64
      // 6: do
      // 7:     i ← i - 8
      // 8:     w ← UniformBits(8) - ((z >> i) & 0xFF)
      //        ▷ This loop does not need to be done in constant-time
      // 9: while ((w = 0) and (i > 0))
      // 10: return [w < 0] ▷ Return 1 with probability 2⁻⁶⁴ · z ≈ ccs · exp(-x)
      let s = Math.trunc(x * 1.4426950408889633870046509401);
      const r = x - s * 0.69314718055994530941723212146;
      let e = ApproxExp(r, ccs);
      e *= 2147483648.0;
      let z1 = e | 0;
      e = (e - z1) * 4294967296.0;
      let z0 = e | 0;
      z1 = (z1 << 1) | (z0 >>> 31);
      z0 <<= 1;
      s = (s | ((63 - s) >>> 26)) & 63;
      const sm = -(s >>> 5) | 0;
      z0 ^= sm & (z0 ^ z1);
      z1 &= ~sm;
      s &= 31;
      z0 = (z0 >>> s) | ((z1 << (31 - s)) << 1);
      z1 >>>= s;
      for (let j = 0; j < 2; j++) {
        for (let i = 24; i >= 0; i -= 8) {
          this.refill(1);
          const w = this.buf[this.pos++]!;
          const bz = (z1 >>> i) & 0xff;
          if (w !== bz) return w < bz;
        }
        z1 = z0;
      }
      return false;
    }
    private samplerZ(mu: number, isigma: number) {
      // Algorithm 15: SamplerZ(μ, σ'), (Page 43)
      // Require: Floating-point values μ, σ' ∈ R such that σ' ∈ [σ_{min}, σ_{max}]
      // Ensure: An integer z ∈ Z sampled from a distribution very close to DZ,μ,σ'
      // 1: r ← μ - ⌊μ⌋ ▷ r must be in [0, 1)
      // 2: ccs ← σ_{min}/σ' ▷ ccs helps to make the algorithm running time independent of σ'
      // 3: while (1) do
      // 4:     z₀ ← BaseSampler()
      // 5:     b ← UniformBits(8) & 0x1
      // 6:     z ← b + (2 · b - 1)z₀
      // 7:     x ← ((z-r)²)/(2σ'²)
      // 8:     if (BerExp(x, ccs) = 1) then
      // 9:         return z + ⌊μ⌋
      const s = Math.floor(mu);
      const r = mu - s;
      const dss = isigma * isigma * 0.5;
      const ccs = isigma * SIGMA_MIN[this.logn]!;
      for (;;) {
        const z0 = this.gaussian0();
        this.refill(1);
        const b = this.buf[this.pos++]! & 1;
        const z = (((z0 << 1) + 1) & -b) - z0;
        let x = z - r;
        x = x * x * dss - z0 * z0 * 0.1508650488753727203494747755;
        if (this.berExp(x, ccs)) return s + z;
      }
    }
    private splitFFT(logn: number, f: CPoly) {
      // Algorithm 1: splitfft(FFT(f))
      // (Page 29)
      // Require: FFT(f) = (f(ζ))ζ for some f ∈ Q[x]/(φ)
      // Ensure: FFT(f₀) = (f₀(ζ'))ζ' and FFT(f₁) = (f₁(ζ'))ζ' for some f₀, f₁ ∈ Q[x]/(φ')
      // Format: All polynomials are in FFT representation.
      // 1: for ζ such that φ(ζ) = 0 and Im(ζ) > 0 do ▷ See eq. (3.19) with 0 ≤ k < n/2
      // 2:     ζ' ← ζ²
      // 3:     f₀(ζ') ← ½ [f(ζ) + f(−ζ)]
      // 4:     f₁(ζ') ← (1/(2ζ)) [f(ζ) − f(−ζ)]
      // 5: return (FFT(f₀), FFT(f₁))
      const hn = 1 << (logn - 1);
      const qn = hn >> 1;
      if (logn === 1)
        return {
          f0: [{ re: f[0]!.re, im: 0.0 }],
          f1: [{ re: f[0]!.im, im: 0.0 }],
        };
      const f0t: CPoly = new Array(qn);
      const f1t: CPoly = new Array(qn);
      const ft = f;
      for (let i = 0; i < qn; i++) {
        const a = ft[(i << 1) + 0]!;
        const b = ft[(i << 1) + 1]!;
        f0t[i] = fComplex.scale(fComplex.add(a, b), 0.5);
        f1t[i] = fComplex.scale(
          fComplex.mul(
            fComplex.sub(a, b),
            fComplex.conj(COMPLEX_ROOTS_O[i + hn]!),
          ),
          0.5,
        );
      }
      return { f0: f0t, f1: f1t };
    }
    private splitSelfAdjFFT(logn: number, f: CPoly) {
      const hn = 1 << (logn - 1);
      const qn = hn >> 1;
      if (logn === 1)
        return { f0: [{ re: f[0]!.re, im: 0.0 }], f1: [{ re: 0.0, im: 0.0 }] };
      const f0t: CPoly = new Array(qn);
      const f1t: CPoly = new Array(qn);
      const ft = f;
      for (let i = 0; i < qn; i++) {
        const a = ft[(i << 1) + 0]!;
        const b = ft[(i << 1) + 1]!;
        f0t[i] = fComplex.scale(fComplex.add(a, b), 0.5);
        f1t[i] = fComplex.scale(
          fComplex.scale(
            fComplex.conj(COMPLEX_ROOTS_O[i + hn]!),
            fComplex.sub(a, b).re,
          ),
          0.5,
        );
      }
      return { f0: f0t, f1: f1t };
    }
    private mergeFFT(logn: number, f0: CPoly, f1: CPoly): CPoly {
      // Algorithm 2: mergefft(f₀, f₁)
      // (Page 29)
      // Require: FFT(f₀) = (f₀(ζ'))ζ' and FFT(f₁) = (f₁(ζ'))ζ' for some f₀, f₁ ∈ Q[x]/(φ')
      // Ensure: FFT(f) = (f(ζ))ζ for some f ∈ Q[x]/(φ)
      // Format: All polynomials are in FFT representation.
      // 1: for ζ such that φ(ζ) = 0 do ▷ See eq. (3.19)
      // 2:     ζ' ← ζ²
      // 3:     f(ζ) ← f₀(ζ') + ζf₁(ζ')
      // 4: return FFT(f)
      const hn = 1 << (logn - 1);
      const qn = hn >> 1;
      if (logn === 1) return [{ re: f0[0]!.re, im: f1[0]!.re }];
      const ft: CPoly = new Array(2 * qn);
      for (let i = 0; i < qn; i++) {
        const a = f0[i]!;
        const c = fComplex.mul(f1[i]!, COMPLEX_ROOTS_O[i + hn]!);
        ft[(i << 1) + 0] = fComplex.add(a, c);
        ft[(i << 1) + 1] = fComplex.sub(a, c);
      }
      return ft;
    }
    private gramFFT(b00: CPoly, b10: CPoly) {
      const { b01, b11 } = this;
      const hn = (1 << this.logn) >> 1;
      const g00: CPoly = new Array(hn);
      const g01: CPoly = new Array(hn);
      const g11: CPoly = new Array(hn);
      for (let i = 0; i < hn; i++) {
        const b00t = b00[i]!;
        const b01t = b01[i]!;
        const b10t = b10[i]!;
        const b11t = b11[i]!;
        const u = fComplex.mul(b00t, fComplex.conj(b10t));
        const v = fComplex.mul(b01t, fComplex.conj(b11t));
        g00[i] = { re: fComplex.magSqSum(b00t, b01t), im: 0.0 };
        g01[i] = fComplex.add(u, v);
        g11[i] = { re: fComplex.magSqSum(b10t, b11t), im: 0.0 };
      }
      return { g00, g01, g11 };
    }
    private ffsampRec(
      logn: number,
      t0: CPoly,
      t1: CPoly,
      g00i: CPoly,
      g01i: CPoly,
      g11i: CPoly,
    ): { t0: CPoly; t1: CPoly } {
      // Algorithm 11: ffSamplingₙ(t, T)
      // (Page 40)
      // Require: t = (t₀, t₁) ∈ FFT(Q[x]/(xⁿ + 1))², a FALCON tree T
      // Ensure: z = (z₀, z₁) ∈ FFT(Z[x]/(xⁿ + 1))²
      // Format: All polynomials are in FFT representation.
      // 1: if n = 1 then
      // 2:     σ' ← T.value ▷ It is always the case that σ' ∈ [σ_{min}, σ_{max}]
      // 3:     z₀ ← SamplerZ(t₀, σ') ▷ Since n=1, tᵢ = invFFT(tᵢ) ∈ Q and zᵢ = invFFT(zᵢ) ∈ Z
      // 4:     z₁ ← SamplerZ(t₁, σ')
      // 5:     return z = (z₀, z₁)
      // 6: (l, T₀, T₁) ← (T.value, T.leftchild, T.rightchild)
      // 7: t'₁ ← splitfft(t₁) ▷ t₀, t'₁ ∈ FFT(Q[x]/(x^{n/2} + 1))²
      // 8: z'₁ ← ffSampling_{n/2}(t'₁, T₁) ▷ First recursive call to ffSampling_{n/2}
      // 9: z₁ ← mergefft(z'₁) ▷ z₀, z₁ ∈ FFT(Z[x]/(x^{n/2} + 1))²
      // 10: t'₀ ← t₀ + (t₁ - z₁) ⊙ l
      // 11: t''₀ ← splitfft(t'₀)
      // 12: z'₀ ← ffSampling_{n/2}(t''₀, T₀) ▷ Second recursive call to ffSampling_{n/2}
      // 13: z₀ ← mergefft(z'₀)
      // 14: return z = (z₀, z₁)
      if (logn === 0) {
        // The dynamic sampler stores 1/σ' instead of σ'. Keygen guarantees this interval,
        // but an imported compact key may reconstruct an invalid basis. Check the actual LDL*
        // leaf before it can drive SamplerZ; the negated comparison also rejects NaN/infinity.
        const leaf = Math.sqrt(g00i[0]!.re) * INV_SIGMA[this.logn]!;
        const sigmaPrime = 1 / leaf;
        if (!(sigmaPrime >= SIGMA_MIN[this.logn]! && sigmaPrime <= SIGMA_MAX))
          throw new RangeError("invalid secretKey: sampler sigma out of range");
        // 3:     z₀ ← SamplerZ(t₀, σ')
        //        ▷ Since n=1, tᵢ = invFFT(tᵢ) ∈ Q and zᵢ = invFFT(zᵢ) ∈ Z
        const t0re = this.samplerZ(t0[0]!.re, leaf);
        const t1re = this.samplerZ(t1[0]!.re, leaf); // 4: z₁ ← SamplerZ(t₁, σ')
        return { t0: [{ re: t0re, im: 0.0 }], t1: [{ re: t1re, im: 0.0 }] };
      }
      // 6: (l, T₀, T₁) ← (T.value, T.leftchild, T.rightchild)
      const { g00, g01, g11 } = ldlFFT(logn, g00i, g01i, g11i);
      const { f0: g00f0, f1: g00f1 } = this.splitSelfAdjFFT(logn, g00);
      const { f0: g11f0, f1: g11f1 } = this.splitSelfAdjFFT(logn, g11);
      // 7: t'₁ ← splitfft(t₁)
      //    ▷ t₀, t'₁ ∈ FFT(Q[x]/(x^{n/2} + 1))²
      const { f0: t1f0in, f1: t1f1in } = this.splitFFT(logn, t1);
      const { t0: t1f0out, t1: t1f1out } = this.ffsampRec(
        logn - 1,
        t1f0in,
        t1f1in,
        g11f0,
        g11f1,
        g11f0,
      ); // 8: z'₁ ← ffSampling_{n/2}(t'₁, T₁) ▷ First recursive call to ffSampling_{n/2}
      // 9: z₁ ← mergefft(z'₁)
      //    ▷ z₀, z₁ ∈ FFT(Z[x]/(x^{n/2} + 1))²
      const t1new = this.mergeFFT(logn, t1f0out, t1f1out);
      // 10: t'₀ ← t₀ + (t₁ - z₁) ⊙ l
      const t0tmp = floatPoly.add(
        t0,
        floatPoly.mul(g01, floatPoly.sub(t1, t1new)),
      );
      const { f0: t0f0in, f1: t0f1in } = this.splitFFT(logn, t0tmp); // 11: t''₀ ← splitfft(t'₀)
      const { t0: t0f0out, t1: t0f1out } = this.ffsampRec(
        logn - 1,
        t0f0in,
        t0f1in,
        g00f0,
        g00f1,
        g00f0,
      ); // 12: z'₀ ← ffSampling_{n/2}(t''₀, T₀) ▷ Second recursive call to ffSampling_{n/2}
      const z1 = this.mergeFFT(logn, t0f0out, t0f1out); // 13: z₀ ← mergefft(z'₀)
      return { t0: z1, t1: t1new };
    }
    // sampling a preimage in FFT domain
    sample(hm: Uint16Array) {
      const t0t = floatPoly.FFT(floatPoly.convSmall(hm));
      const t0f = floatPoly.mulConst(floatPoly.mul(t0t, this.b11), F_INV_Q);
      const t1f = floatPoly.mulConst(
        floatPoly.mul(t0t, this.b01),
        F_MINUS_INV_Q,
      );
      // Set seed
      this.shake.xofInto(this.shakeBuf);
      // The seed words are serialized little-endian (the buffer below is written and
      // read back through LE views only), so the stream does not depend on host endianness.
      for (let i = 0; i < 12; i++)
        this.seedWords[i] = this.shakeView.getUint32(i * 4, true);
      this.chachaState.set(this.seedWords, 4);
      this.ctr = this.ctrView.getBigUint64(0, true);
      // prng_init starts every attempt on the new stream. Refill on the first read.
      this.pos = this.buf.length;
      // Actual sampling
      return this.ffsampRec(this.logn, t0f, t1f, this.g00, this.g01, this.g11);
    }
  }

  const signRaw = (
    sk: Uint8Array,
    msg: Uint8Array,
    maxLen: number,
    coins: SignCoins,
  ): SignatureRaw => {
    // Algorithm 10: Sign(m, sk, [β²]), (Page 39)
    // Require: A message m, a secret key sk, a bound [β²]
    // Ensure: A signature sig of m
    // 1: r ← {0, 1}³²⁰ uniformly
    // 2: c ← HashToPoint(r||m, q, n)
    // 3: t ← ( (1/q)FFT(c) ⊙ FFT(F), (1/q)FFT(c) ⊙ FFT(f) ) ▷ t = (FFT(c), FFT(0)) · B̂⁻¹
    // 4: do
    // 5:     do
    // 6:         z ← ffSamplingₙ(t, T)
    // 7:         s = (t - z)B̂
    //            ▷ At this point, s follows a Gaussian distribution:
    //              s ~ D_{(c,0)+Λ(B),σ,0}
    // 8:     while ||s||² > [β²]
    //        ▷ Since s is in FFT representation, one may use (3.8) to compute ||s||²
    // 9:     (s₁, s₂) ← invFFT(s) ▷ s₁ + s₂h = c mod (φ, q)
    // 10:     s ← Compress(s₂, 8 · sbytelen - 328)
    //         ▷ Remove 1 byte for the header, and 40 bytes for r
    // 11: while (s = ⊥)
    // 12: return sig = (r, s)
    abytes(msg, undefined, "msg");
    abytes(sk, secretKeyCoder.bytesLen, "secretKey");
    // The provider runs after the msg/secretKey checks above and returns the public 40-byte
    // nonce r and the sampler seed, in that order.
    const { nonce, seed } = coins(sk, msg);
    const hm = HashToPoint(nonce, msg); // 2: c ← HashToPoint(r||m, q, n)
    try {
      const [f, g, F] = secretKeyCoder.decode(sk);
      try {
        const G = completePrivate(f, g, F);
        const b00 = floatPoly.FFT(floatPoly.convSmall(g));
        const b01 = floatPoly.FFT(floatPoly.neg(floatPoly.convSmall(f)));
        const b10 = floatPoly.FFT(floatPoly.convSmall(G));
        const b11 = floatPoly.FFT(floatPoly.neg(floatPoly.convSmall(F)));
        const sampler = new FFSampler(logn, seed, b00, b01, b10, b11);
        const s2 = new Int16Array(N);
        try {
          for (let attempt = 0; attempt < MAX_SIGN_ATTEMPTS; attempt++) {
            const { t0, t1 } = sampler.sample(hm);
            // t2 = b00*t0 + b10*t1
            const t2 = floatPoly.add(
              floatPoly.mul(t0, b00),
              floatPoly.mul(t1, b10),
            );
            const t3 = floatPoly.mul(t0, b01); // t3 = b01*t0
            const t4 = floatPoly.iFFT(t2); // t4 = iFFT(tx)
            // t5 = iFFT(b11*t1 + ty)
            const t5 = floatPoly.iFFT(
              floatPoly.add(floatPoly.mul(t1, b11), t3),
            );
            // Traverse imaginary in exact same order to avoid numerical instability
            const hn = N >> 1;
            let sqn = 0;
            for (let i = 0; i < hn; i++) {
              sqn += (hm[i]! - (Math.round(t4[i]!.re) | 0)) ** 2;
              sqn += (hm[hn + i]! - (Math.round(t4[i]!.im) | 0)) ** 2;
              const z = -Math.round(t5[i]!.re);
              sqn += z * z;
              s2[i] = z & 0xffff;
              const z2 = -Math.round(t5[i]!.im);
              sqn += z2 * z2;
              s2[i + hn] = z2 & 0xffff;
            }
            cleanCPoly(t0, t1, t2, t3, t4, t5);
            if (!(sqn <= L2BOUND[logn]!)) continue;
            // 10:     s ← Compress(s₂, 8 · sbytelen - 328)
            //         ▷ Remove 1 byte for the header, and 40 bytes for r
            const s2comp = compCoder(N).encode(s2);
            if (s2comp.length > maxLen) {
              cleanBytes(s2comp);
              continue;
            }
            return { s2: s2comp, nonce, msg };
          }
          throw new Error("Falcon signing retry limit exceeded");
        } finally {
          cleanBytes(s2);
          sampler.destroy();
          cleanCPoly(b00, b01, b10, b11);
          cleanBytes(G);
        }
      } finally {
        cleanBytes(f, g, F);
      }
    } finally {
      cleanBytes(seed);
    }
  };

  // Falcon takes a sampler callback the other schemes do not, and rejects `context`
  // with its own message; both stay in the accepted set so the specific errors fire.
  const FALCON_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
    "context",
    "extraEntropy",
    "random",
  ]);
  // Domain separator for the hedged signing stream below.
  const SIGN_DERIVE_LABEL = Uint8Array.from("noble-falcon-sign-v1", (c) =>
    c.charCodeAt(0),
  );
  // Deterministic Falcon (Lazar-Peikert, github.com/algorand/falcon) fixed salt, version 0:
  //   salt_version || logn || "FALCON_DET" || zero padding to 40 bytes
  const DET_SALT_VERSION = 0;
  const DET_SALT = new Uint8Array(NONCELEN);
  DET_SALT.set([DET_SALT_VERSION, logn]);
  DET_SALT.set(
    Uint8Array.from("FALCON_DET", (c) => c.charCodeAt(0)),
    2,
  );
  // Reads the nonce first and the sampler seed second: KAT streams depend on that order.
  // Keep the raw 40-byte check in sync with NONCELEN: Falcon's r <- {0,1}^320 nonce feeds
  // HashToPoint(r || m) and the public signature framing, so callback bugs must fail fast.
  const coinsFromRandom =
    (rnd: FalconRandom): SignCoins =>
    () => {
      const nonce = rnd(NONCELEN);
      abytes(nonce, NONCELEN, "nonce");
      const seed = rnd(48);
      // Falcon implementations here use a fixed 48-byte sampler seed; reject callback bugs up front.
      abytes(seed, 48, "seed");
      return { nonce, seed };
    };
  // Signing randomness. The sampler coins must be secret and must never repeat across different
  // (key, message) pairs: ffSampling is only secure with fresh per-signature coins.
  //
  // - default: nonce and seed come from the system CSPRNG.
  // - `random`: raw hook that supplies both, for test-vector reproduction.
  // - `extraEntropy: false`, unpadded: Deterministic Falcon. The nonce is the fixed salt above and
  //   the sampler stream is SHAKE256(logn || secretKey || msg), so the output is the "salted"
  //   form of an algorand/falcon deterministic signature and matches its KATs byte-for-byte.
  // - `extraEntropy: bytes` (hedged), and `false` in padded mode: nonce and seed are
  //     SHAKE256(label || logn || maxS2Len || secretKey || flag || extraEntropy || msg)
  //   Padded mode cannot share the Deterministic Falcon salt: it rejects attempts that the unpadded
  //   mode accepts, so one key used in both modes would sign the same hashed point twice with
  //   different outputs. `maxS2Len` is bound here for the same reason.
  const getCoins = (sigOpts: FalconSigOpts): SignCoins => {
    // `context` stays in the accepted set so the specific "not supported" error below
    // still fires, rather than the generic unexpected-option one. The shared validator
    // returns its base type; Falcon extends it with `random` (keyed in FALCON_SIG_OPT_KEYS).
    const so = validateSigOpts(sigOpts, FALCON_SIG_OPT_KEYS) as FalconSigOpts;
    if (so.context !== undefined) throw new Error("context is not supported");
    if (so.random !== undefined && typeof so.random !== "function")
      throw new TypeError(
        '"opts.random" expected function, got type=' + typeof so.random,
      );
    if (so.random !== undefined) return coinsFromRandom(so.random);
    if (so.extraEntropy === undefined) return coinsFromRandom(randomBytes);
    const entropy = so.extraEntropy === false ? undefined : so.extraEntropy;
    if (entropy !== undefined) abytes(entropy, 48, "opts.extraEntropy");
    if (entropy === undefined && !opts.padded)
      return (sk, msg) => {
        // FFSampler absorbs the seed into SHAKE256, which gives SHAKE256(logn || secretKey || msg).
        const seed = new Uint8Array(1 + sk.length + msg.length);
        seed[0] = logn;
        seed.set(sk, 1);
        seed.set(msg, 1 + sk.length);
        return { nonce: DET_SALT.slice(), seed };
      };
    return (sk, msg) => {
      const h = shake256
        .create({ dkLen: NONCELEN + 48 })
        .update(SIGN_DERIVE_LABEL)
        .update(Uint8Array.of(logn, opts.maxS2Len >>> 8, opts.maxS2Len & 0xff))
        .update(sk)
        .update(Uint8Array.of(entropy === undefined ? 0 : 1));
      if (entropy !== undefined) h.update(entropy);
      const stream = h.update(msg).digest();
      h.destroy();
      const nonce = stream.slice(0, NONCELEN);
      const seed = stream.slice(NONCELEN);
      cleanBytes(stream);
      return { nonce, seed };
    };
  };
  // Raw helper: malformed encodings or wrong lengths still throw here; the public verify()/open()
  // wrappers decide whether to translate those failures into false or an exception.
  const verifyRaw = (
    pk: Uint8Array,
    s2comp: Uint8Array,
    nonce: Uint8Array,
    msg: Uint8Array,
  ) => {
    // Algorithm 16: Verify(m, sig, pk, [β²])
    // (Page 45)
    // Require: A message m, a signature sig = (r, s), a public key pk = h ∈ Zq[x]/(φ), a bound [β²]
    // Ensure: Accept or reject
    // 1: c ← HashToPoint(r||m, q, n)
    // 2: s₂ ← Decompress(s, 8 · sbytelen - 328)
    // 3: if (s₂ = ⊥) then
    // 4:     reject ▷ Reject invalid encodings
    // 5: s₁ ← c - s₂h mod q ▷ s₁ should be normalized between -q/2 and q/2
    // 6: if ||(s₁, s₂)||² < [β²] then
    // 7:     accept
    // 8: else
    // 9:     reject ▷ Reject signatures that are too long
    const s2 = compCoder(N).decode(s2comp); // 2: s₂ ← Decompress(s, 8 · sbytelen - 328)
    const c0 = HashToPoint(nonce, msg); // 1: c ← HashToPoint(r||m, q, n)
    const h = intPoly.toMontgomery(intPoly.ntt(publicKeyCoder.decode(pk)));
    const s1 = intPoly.intt(
      intPoly.mul(intPoly.ntt(signedCoder.decode(s2)), h),
    );
    intPoly.sub(s1, c0); // 5: s₁ ← c - s₂h mod q ▷ s₁ should be normalized between -q/2 and q/2
    return intPoly.isShort(signedCoder.encode(s1), s2); // 6: if ||(s₁, s₂)||² < [β²] then
  };
  const checkVerOpts = (vopts: VerOpts = {}) => {
    const normalized = validateVerOpts(vopts);
    if (normalized.context !== undefined)
      throw new Error("context is not supported");
  };
  /** Verify one detached Falcon signature.
   * Returns `false` for malformed detached signature encodings, non-canonical detached signatures
   * or public keys, and well-formed signatures that do not validate. Throws on malformed API
   * argument types, wrong-length fixed-size inputs (public key; signature in padded mode), or
   * unsupported verification options.
   */
  const verify = (
    sig: Uint8Array,
    msg: Uint8Array,
    pk: Uint8Array,
    verOpts: VerOpts = {},
  ) => {
    checkVerOpts(verOpts);
    // Fixed-size inputs with a wrong length are misuse and throw. Unpadded signatures are
    // variable-length, so their length is checked by the decoder below and folds into `false`.
    abytes(sig, opts.padded ? opts.sigLen : undefined, "signature");
    abytes(msg, undefined, "msg");
    // Non-canonical public-key encodings are decoded below and return false.
    abytes(pk, publicKeyCoder.bytesLen, "publicKey");
    try {
      const { s2, nonce } = SignatureCoderDetached(logn).decode(sig);
      return verifyRaw(pk, s2, nonce, msg);
    } catch {
      return false;
    }
  };
  /** Signs a message, returning one detached signature ([1B tag][40B nonce][compressed s₂]). */
  const sign = (
    msg: Uint8Array,
    sk: Uint8Array,
    sigOpts: FalconSigOpts = {},
  ): Uint8Array => {
    const { s2, nonce } = signRaw(sk, msg, opts.maxS2Len, getCoins(sigOpts));
    return SignatureCoderDetached(logn).encode({ nonce, s2 });
  };
  const attached: FalconAttached = Object.freeze({
    info,
    lengths: attachedLengths,
    keygen,
    getPublicKey,
    seal(
      msg: Uint8Array,
      sk: Uint8Array,
      sigOpts: FalconSigOpts = {},
    ): Uint8Array {
      const { s2, nonce } = signRaw(sk, msg, opts.maxS2Len, getCoins(sigOpts));
      return SignatureCoder.encode({ msg, nonce, s2 });
    },
    open(sig: Uint8Array, pk: Uint8Array, verOpts: VerOpts = {}) {
      checkVerOpts(verOpts);
      // Wrong argument types and wrong-length public keys are caller bugs and throw
      // (TypeError / RangeError); only what happens after this is untrusted input. Detached
      // verify() checks the public key the same way, so open() does too: a non-canonical key
      // folds into the single rejection below rather than leaking a raw codec error, exactly
      // as detached verify() folds it into `false`.
      abytes(sig, undefined, "signature");
      abytes(pk, publicKeyCoder.bytesLen, "publicKey");
      // Decode and verify owned snapshots. Apart from keeping the authenticated result stable
      // after open() returns, this ensures every verification step observes the same bytes when
      // an input is backed by SharedArrayBuffer or has subclass-overridden view methods.
      const ownedSig = copyBytes(sig);
      const ownedPk = copyBytes(pk);
      // Decode failures and malformed-key failures are rejected signatures, not internal
      // faults. Letting the codec's own errors out gave a caller handling untrusted input
      // several different messages for one corrupt byte, including "end of buffer: len=2
      // buf=0 lastByte=undefined", which reads as a library bug. Detached verify already
      // treats every such failure uniformly; open() collapses them into one Error (the
      // original preserved as `cause`). A well-formed signature that simply does not
      // validate falls through to the same message with no cause.
      try {
        let verifiedMsg: Uint8Array | undefined;
        try {
          const { s2, nonce, msg } = SignatureCoder.decode(ownedSig);
          if (verifyRaw(ownedPk, s2, nonce, msg)) verifiedMsg = msg;
        } catch (cause) {
          throw new Error("invalid signature", { cause });
        }
        if (verifiedMsg === undefined) throw new Error("invalid signature");
        // Do not retain or expose the full attached-signature allocation through `.buffer`.
        return copyBytes(verifiedMsg);
      } finally {
        cleanBytes(ownedSig, ownedPk);
      }
    },
  });
  const res: FalconInstance = {
    info,
    lengths,
    keygen,
    getPublicKey,
    sign,
    verify,
    attached,
  };
  (res as any).__test = tests;
  return Object.freeze(res);
}

const falcon512opts = {
  N: 512,
  // Keep the mode an own property: omitted config fields must not inherit from Object.prototype.
  padded: false,
  // Table 3.3 fixed padded detached bytes, including the detached header byte and 40-byte nonce.
  sigLen: 666,
  fgBits: 6,
  FGBits: 8,
  // Compressed-s payload bytes only, excluding the detached header byte and 40-byte nonce.
  paddedLen: 625,
};
/**
 * Falcon-512 keygen/verification surface (signing lands with the full API).
 */
export const falcon512 = /* @__PURE__ */ (() =>
  genFalcon({ ...falcon512opts, maxS2Len: 711 }))();
export const falcon512padded = /* @__PURE__ */ (() =>
  genFalcon({
    ...falcon512opts,
    padded: true,
    maxS2Len: 625,
  }))();

const falcon1024opts = {
  N: 1024,
  padded: false,
  // Table 3.3 fixed padded detached bytes, including the detached header byte and 40-byte nonce.
  sigLen: 1280,
  fgBits: 5,
  FGBits: 8,
  // Compressed-s payload bytes only, excluding the detached header byte and 40-byte nonce.
  paddedLen: 1239,
};
export const falcon1024 = /* @__PURE__ */ (() =>
  genFalcon({ ...falcon1024opts, maxS2Len: 1421 }))();
export const falcon1024padded = /* @__PURE__ */ (() =>
  genFalcon({
    ...falcon1024opts,
    padded: true,
    maxS2Len: 1239,
  }))();

/**
 * Test/internals surface. Not part of the public API: pinned layers are
 * exercised directly so a regression surfaces at its own milestone instead
 * of as an opaque KAT failure. Shape changes between minor versions.
 */
export const __tests = {
  intField,
  getIntPoly,
  invert,
  Q,
  Qhalf,
  QBig,
  R2,
  Q0I,
  CHACHA20_SIGMA,
  MAX_SIGN_ATTEMPTS,
  NONCELEN,
  fComplex,
  getFloatPoly,
  cleanCPoly,
  falcon512: (falcon512 as any).__test,
  falcon512padded: (falcon512padded as any).__test,
  falcon1024: (falcon1024 as any).__test,
  falcon1024padded: (falcon1024padded as any).__test,
} as const;
