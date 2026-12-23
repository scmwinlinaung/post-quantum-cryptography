/**
 * ML-DSA: Module Lattice-based Digital Signature Algorithm from FIPS 204.
 * A.k.a. CRYSTALS-Dilithium.
 *
 * Same CRYSTALS lattice layer as ML-KEM, but with Int32 polynomials
 * (centered representatives can be negative), Dilithium NTT mode
 * (isKyber: false, 8-bit bit-reversal), and its own packing coders.
 *
 * Scope (v1): the FIPS 204 pure (non-prehash) ML-DSA signature interface —
 * keygen, getPublicKey, sign (hedged by default, `extraEntropy: false` for
 * deterministic), verify. HashML-DSA (`prehash`) and `externalMu` are out of
 * scope and not exposed.
 *
 * Ported from ml-dsa.ts in noble-post-quantum v0.7.1 (MIT, Copyright
 * (c) 2024 Paul Miller).
 */

import { shake256 } from './hash.js';
import { genCrystals, type XOF, XOF128, XOF256 } from './_crystals.js';
import {
  abytes,
  type BytesCoderLen,
  cleanBytes,
  bytesEqual,
  randomBytes,
  getMessage,
  type SigOpts,
  validateSigOpts,
  type VerOpts,
  validateVerOpts,
  vecCoder,
  splitCoder,
  bytesCoder,
} from './utils.js';

// Constants
// FIPS 204 fixes ML-DSA over R = Z[X]/(X^256 + 1), so every polynomial has 256 coefficients.
const N = 256;
// 2**23 − 2**13 + 1, 23 bits: multiply will be 46 bits — safe in JS numbers (53-bit mantissa).
const Q = 8380417;
// FIPS 204 §8.5 / Table 1 fixes zeta = 1753 as the 256th root of unity used by ML-DSA's NTT.
const ROOT_OF_UNITY = 1753;
// f = 256**−1 mod q
const F = 8347681;
// FIPS 204 Table 1 / §7.4 fixes d = 13 dropped low bits for Power2Round on t.
const D = 13;
// FIPS 204 Table 1 fixes gamma2 to (q-1)/88 for ML-DSA-44 and (q-1)/32 for ML-DSA-65/87;
// §7.4 then uses alpha = 2*gamma2 for Decompose / MakeHint / UseHint.
const GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
const GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;

type XofGet = ReturnType<ReturnType<XOF>['get']>;

/** Public ML-DSA parameter-set description (FIPS 204 Table 1 subset). */
export type DSAParam = {
  K: number; // matrix rows
  L: number; // matrix columns
  D: number;
  GAMMA1: number;
  GAMMA2: number;
  TAU: number; // challenge Hamming weight
  ETA: number; // secret noise bound
  OMEGA: number; // max hint bits
};

// prettier-ignore
/** Table 1 lattice constants for security categories 2/3/5. */
const PARAMS: Record<string, DSAParam> = /* @__PURE__ */ (() =>
  Object.freeze({
    2: Object.freeze({
      K: 4, L: 4, D, GAMMA1: 2 ** 17, GAMMA2: GAMMA2_1, TAU: 39, ETA: 2, OMEGA: 80,
    }),
    3: Object.freeze({
      K: 6, L: 5, D, GAMMA1: 2 ** 19, GAMMA2: GAMMA2_2, TAU: 49, ETA: 4, OMEGA: 55,
    }),
    5: Object.freeze({
      K: 8, L: 7, D, GAMMA1: 2 ** 19, GAMMA2: GAMMA2_2, TAU: 60, ETA: 2, OMEGA: 75,
    }),
  } as const))();

// NOTE: there are many places where negative numbers are used (smod, not mod).
type Poly = Int32Array<ArrayBuffer>;
const newPoly = (n: number): Poly => new Int32Array(n);

// Shared CRYSTALS helper in the ML-DSA branch: non-Kyber mode, 8-bit bit-reversal,
// Int32Array polys because ordinary-form coefficients can be negative / centered.
const crystals = /* @__PURE__ */ genCrystals({
  N,
  Q,
  F,
  ROOT_OF_UNITY,
  newPoly,
  isKyber: false,
  brvBits: 8,
});

const id = <T>(n: T): T => n;
type IdNum = (n: number) => number;

// compress()/verify() must be compatible in both directions:
// wrap the shared d-bit packer with the FIPS 204 SimpleBitPack / BitPack coefficient maps.
// Malformed-input rejection only happens through the optional verify hook.
const polyCoder = (d: number, compress: IdNum = id, verify: IdNum = id) =>
  crystals.bitsCoder(d, {
    encode: (i: number) => compress(verify(i)),
    decode: (i: number) => verify(compress(i)),
  });

// Mutates `a` in place; callers must pass same-length polynomials.
const polyAdd = (a: Poly, b: Poly): Poly => {
  for (let i = 0; i < a.length; i++) a[i] = crystals.mod(a[i]! + b[i]!);
  return a;
};
// Mutates `a` in place; callers must pass same-length polynomials.
const polySub = (a: Poly, b: Poly): Poly => {
  for (let i = 0; i < a.length; i++) a[i] = crystals.mod(a[i]! - b[i]!);
  return a;
};

// Mutates `p` in place and assumes it is a decoded `t1`-range polynomial.
const polyShiftl = (p: Poly): Poly => {
  for (let i = 0; i < N; i++) p[i]! <<= D;
  return p;
};

const polyChknorm = (p: Poly, B: number): boolean => {
  // FIPS 204 Algorithms 7 and 8 express the same centered-norm check with explicit inequalities.
  for (let i = 0; i < N; i++) if (Math.abs(crystals.smod(p[i]!)) >= B) return true;
  return false;
};

// Both inputs must already be in NTT / `T_q` form.
const MultiplyNTTs = (a: Poly, b: Poly): Poly => {
  // mod(a[i] * b[i]) is safe: Q is 23 bit -> product is 46 bit < 53-bit mantissa.
  const c = newPoly(N);
  for (let i = 0; i < a.length; i++) c[i] = crystals.mod(a[i]! * b[i]!);
  return c;
};

// Fused NTT multiply-accumulate: t[i] += a[i]·b[i] (mod q) in place — no
// intermediate poly per product on the sign/verify hot paths. (Dart twin:
// MlDsa._polyMulAdd.)
const polyMulAdd = (t: Poly, a: Poly, b: Poly): Poly => {
  for (let i = 0; i < t.length; i++) t[i] = crystals.mod(t[i]! + a[i]! * b[i]!);
  return t;
};

// Return poly in NTT representation
function RejNTTPoly(xof: XofGet): Poly {
  // Samples a polynomial ∈ Tq. xof() must return byte lengths divisible by 3.
  const r = newPoly(N);
  for (let j = 0; j < N;) {
    const b = xof();
    if (b.length % 3) throw new Error('RejNTTPoly: unaligned block');
    for (let i = 0; j < N && i <= b.length - 3; i += 3) {
      // FIPS 204 Algorithm 14 clears the top bit of b2 before forming the 23-bit candidate.
      const t = (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16)) & 0x7fffff; // 3 bytes
      if (t < Q) r[j++] = t;
    }
  }
  return r;
}

type DilithiumOpts = {
  K: number;
  L: number;
  GAMMA1: number;
  GAMMA2: number;
  TAU: number;
  ETA: number;
  OMEGA: number;
  C_TILDE_BYTES: number;
  CRH_BYTES: number;
  TR_BYTES: number;
  XOF128: XOF;
  XOF256: XOF;
  securityLevel: number;
};

/** ML-DSA signer: keygen / getPublicKey / sign / verify (+ metadata). */
export type MlDsa = {
  info: { type: 'ml-dsa' };
  securityLevel: number;
  lengths: {
    seed: number;
    publicKey: number;
    secretKey: number;
    signature: number;
    signRand: number;
  };
  keygen: (seed?: Uint8Array) => { publicKey: Uint8Array; secretKey: Uint8Array };
  getPublicKey: (secretKey: Uint8Array) => Uint8Array;
  sign: (msg: Uint8Array, secretKey: Uint8Array, opts?: SigOpts) => Uint8Array;
  verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array, opts?: VerOpts) => boolean;
  /**
   * FIPS 204 internal interface: sign/verify take the message bytes AS-IS
   * (no `0x00 || len(ctx) || ctx` prefix — callers format M' themselves).
   * `context` is not accepted here; `extraEntropy` works as on `sign`.
   */
  internal: {
    info: { type: 'internal-ml-dsa' };
    lengths: MlDsa['lengths'];
    keygen: MlDsa['keygen'];
    getPublicKey: MlDsa['getPublicKey'];
    sign: (
      msg: Uint8Array,
      secretKey: Uint8Array,
      opts?: { extraEntropy?: Uint8Array | false }
    ) => Uint8Array;
    verify: (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean;
  };
};

// Instantiate one ML-DSA parameter set from the Table 1 lattice constants plus the
// Table 2 byte lengths / hash-width choices used by the public wrappers below.
function getDilithium(opts_: DilithiumOpts): MlDsa {
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts_;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, XOF128: x128, XOF256: x256f, securityLevel } = opts_;

  if (![2, 4].includes(ETA)) throw new Error('Wrong ETA');
  if (![1 << 17, 1 << 19].includes(GAMMA1)) throw new Error('Wrong GAMMA1');
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2)) throw new Error('Wrong GAMMA2');
  const BETA = TAU * ETA;

  const decompose = (r: number) => {
    // Decomposes r into (r1, r0) such that r ≡ r1(2γ2) + r0 mod q.
    const rPlus = crystals.mod(r);
    const r0 = crystals.smod(rPlus, 2 * GAMMA2) | 0;
    // FIPS 204 Algorithm 36 folds the top bucket `q-1` back to `(r1, r0) = (0, r0-1)`.
    if (rPlus - r0 === Q - 1) return { r1: 0 | 0, r0: (r0 - 1) | 0 };
    const r1 = Math.floor((rPlus - r0) / (2 * GAMMA2)) | 0;
    return { r1, r0 }; // r1 = HighBits, r0 = LowBits
  };

  const HighBits = (r: number) => decompose(r).r1;
  const LowBits = (r: number) => decompose(r).r0;
  // Whole-poly loop forms — avoid the per-coefficient decompose object of
  // `poly.map(...)` on the signing hot path. (Dart twin: _highBitsPoly /
  // _lowBitsPoly.)
  const polyHighBits = (p: Poly): Poly => {
    const out = newPoly(N);
    for (let i = 0; i < N; i++) out[i] = HighBits(p[i]!);
    return out;
  };
  const polyLowBits = (p: Poly): Poly => {
    const out = newPoly(N);
    for (let i = 0; i < N; i++) out[i] = LowBits(p[i]!);
    return out;
  };
  const MakeHint = (z: number, r: number) => {
    // Compute hint bit indicating whether adding z to r alters the high bits of r.
    // FIPS 204 §6.2 also permits the Section 5.1 alternative from [6], which uses the
    // transformed low-bits/high-bits state at this call site instead of Algorithm 39 literally.
    // This optimized predicate only applies to those transformed Section 5.1 inputs; it is
    // not a drop-in replacement for Algorithm 39 on arbitrary `(z, r)` pairs.

    // From dilithium code
    const res0 = z <= GAMMA2 || z > Q - GAMMA2 || (z === Q - GAMMA2 && r === 0) ? 0 : 1;
    // from FIPS204:
    // // const r1 = HighBits(r);
    // // const v1 = HighBits(r + z);
    // // const res1 = +(r1 !== v1);
    // But they return different results! However, decompose is same.
    // So, either there is a bug in Dilithium ref implementation or in FIPS204.
    // For now, lets use dilithium one, so test vectors can be passed.
    return res0;
  };

  // m = (q-1)/(2γ2): 44 for ML-DSA-44, 16 for 65/87. Hoisted out of UseHint, which runs
  // per coefficient during verification.
  const HINT_M = Math.floor((Q - 1) / (2 * GAMMA2));
  const UseHint = (h: number, r: number) => {
    // Returns the high bits of r adjusted according to hint h
    const { r1, r0 } = decompose(r);
    // 3: if h = 1 and r0 > 0 return (r1 + 1) mod m
    // 4: if h = 1 and r0 ≤ 0 return (r1 − 1) mod m
    if (h === 1) return r0 > 0 ? crystals.mod(r1 + 1, HINT_M) | 0 : crystals.mod(r1 - 1, HINT_M) | 0;
    return r1 | 0;
  };
  const Power2Round = (r: number) => {
    // Decomposes r into (r1, r0) such that r ≡ r1*(2**d) + r0 mod q.
    const rPlus = crystals.mod(r);
    const r0 = crystals.smod(rPlus, 2 ** D) | 0;
    return { r1: Math.floor((rPlus - r0) / 2 ** D) | 0, r0 };
  };

  const hintCoder: BytesCoderLen<Poly[] | false> = {
    bytesLen: OMEGA + K,
    encode: (h_) => {
      const h = h_ as Poly[];
      const res = new Uint8Array(OMEGA + K);
      for (let i = 0, k = 0; i < K; i++) {
        for (let j = 0; j < N; j++) if (h[i]![j] !== 0) res[k++] = j;
        res[OMEGA + i] = k;
      }
      return res;
    },
    decode: (buf) => {
      const h: Poly[] = [];
      let k = 0;
      for (let i = 0; i < K; i++) {
        const hi = newPoly(N);
        if (buf[OMEGA + i]! < k || buf[OMEGA + i]! > OMEGA) return false;
        for (let j = k; j < buf[OMEGA + i]!; j++) {
          if (j > k && buf[j]! <= buf[j - 1]!) return false;
          hi[buf[j]!] = 1;
        }
        k = buf[OMEGA + i]!;
        h.push(hi);
      }
      for (let j = k; j < OMEGA; j++) if (buf[j] !== 0) return false;
      return h;
    },
  };

  const ETACoder = polyCoder(
    ETA === 2 ? 3 : 4,
    (i) => ETA - i,
    (i) => {
      if (!(-ETA <= i && i <= ETA)) {
        throw new Error(`malformed key s1/s3 ${i} outside of ETA range [${-ETA}, ${ETA}]`);
      }
      return i;
    }
  );
  const T0Coder = polyCoder(13, (i) => (1 << (D - 1)) - i);
  const T1Coder = polyCoder(10);
  const ZCoder = polyCoder(GAMMA1 === 1 << 17 ? 18 : 20, (i) => crystals.smod(GAMMA1 - i));
  const W1Coder = polyCoder(GAMMA2 === GAMMA2_1 ? 6 : 4);
  const W1Vec = vecCoder(W1Coder, K);
  // Main structures
  const publicCoder = splitCoder('publicKey', bytesCoder(32), vecCoder(T1Coder, K));
  const secretCoder = splitCoder(
    'secretKey',
    bytesCoder(32),
    bytesCoder(32),
    bytesCoder(TR_BYTES),
    vecCoder(ETACoder, L),
    vecCoder(ETACoder, K),
    vecCoder(T0Coder, K)
  );
  const sigCoder = splitCoder('signature', bytesCoder(C_TILDE_BYTES), vecCoder(ZCoder, L), hintCoder);
  const CoefFromHalfByte =
    ETA === 2
      ? (n: number) => (n < 15 ? 2 - (n % 5) : false)
      : (n: number) => (n < 9 ? 4 - n : false);

  // Return poly in ordinary representation: ordinary-form `[-ETA, ETA]`
  // coefficients for ExpandS; callers apply NTT.encode() when needed.
  function RejBoundedPoly(xof: XofGet): Poly {
    const r: Poly = newPoly(N);
    for (let j = 0; j < N;) {
      const b = xof();
      for (let i = 0; j < N && i < b.length; i += 1) {
        // half byte
        const d1 = CoefFromHalfByte(b[i]! & 0x0f);
        const d2 = CoefFromHalfByte((b[i]! >> 4) & 0x0f);
        if (d1 !== false) r[j++] = d1;
        if (j < N && d2 !== false) r[j++] = d2;
      }
    }
    return r;
  }

  const SampleInBall = (seed: Uint8Array): Poly => {
    // Samples a polynomial c ∈ Rq with coefficients from {−1, 0, 1} and Hamming weight τ
    const pre = newPoly(N);
    const s = shake256.create({}).update(seed);
    const buf = new Uint8Array(shake256.blockLen);
    s.xofInto(buf);
    // FIPS 204 Algorithm 29 uses the first 8 squeezed bytes as the 64 sign bits,
    // then rejection-samples coefficient positions from the remaining XOF stream.
    const masks = buf.slice(0, 8);
    for (let i = N - TAU, pos = 8, maskPos = 0, maskBit = 0; i < N; i++) {
      let b = i + 1;
      for (; b > i;) {
        b = buf[pos++]!;
        if (pos < shake256.blockLen) continue;
        s.xofInto(buf);
        pos = 0;
      }
      pre[i] = pre[b]!;
      pre[b] = 1 - (((masks[maskPos]! >> maskBit++) & 1) << 1);
      if (maskBit >= 8) {
        maskPos++;
        maskBit = 0;
      }
    }
    return pre;
  };

  const polyPowerRound = (p: Poly) => {
    const res0 = newPoly(N);
    const res1 = newPoly(N);
    for (let i = 0; i < p.length; i++) {
      const { r0, r1 } = Power2Round(p[i]!);
      res0[i] = r0;
      res1[i] = r1;
    }
    return { r0: res0, r1: res1 };
  };
  const polyUseHint = (u: Poly, h: Poly): Poly => {
    // In-place on `u`: verification only needs the recovered high bits.
    for (let i = 0; i < N; i++) u[i] = UseHint(h[i]!, u[i]!);
    return u;
  };
  const polyMakeHint = (a: Poly, b: Poly) => {
    const v = newPoly(N);
    let cnt = 0;
    for (let i = 0; i < N; i++) {
      const h = MakeHint(a[i]!, b[i]!);
      v[i] = h;
      cnt += h;
    }
    return { v, cnt };
  };

  const signRandBytes = 32;
  const seedCoder = splitCoder('seed', bytesCoder(32), bytesCoder(64), bytesCoder(32));
  // API & argument positions are exactly as in FIPS 204.
  const keygen = (seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } => {
    // H(𝜉||IntegerToBytes(𝑘, 1)||IntegerToBytes(ℓ, 1), 128) 2: ▷ expand seed
    const seedDst = new Uint8Array(32 + 2);
    const xi = seed === undefined ? randomBytes(32) : seed;
    abytes(xi, 32, 'seed');
    seedDst.set(xi);
    if (seed === undefined) cleanBytes(xi); // only wipe entropy we generated
    seedDst[32] = K;
    seedDst[33] = L;
    const [rho, rhoPrime, K_] = seedCoder.decode(shake256(seedDst, { dkLen: seedCoder.bytesLen }));
    const xofPrime = x256f(rhoPrime);
    const s1: Poly[] = [];
    for (let i = 0; i < L; i++) s1.push(RejBoundedPoly(xofPrime.get(i & 0xff, (i >> 8) & 0xff)));
    const s2: Poly[] = [];
    for (let i = L; i < L + K; i++) s2.push(RejBoundedPoly(xofPrime.get(i & 0xff, (i >> 8) & 0xff)));
    const s1Hat = s1.map((i: Poly) => crystals.NTT.encode(i.slice()));
    const t0: Poly[] = [];
    const t1: Poly[] = [];
    const xof = x128(rho);
    const t = newPoly(N);
    for (let i = 0; i < K; i++) {
      // t ← NTT−1(A*NTT(s1)) + s2
      cleanBytes(t); // don't-reallocate
      for (let j = 0; j < L; j++) {
        const aij = RejNTTPoly(xof.get(j, i)); // super slow!
        polyMulAdd(t, aij, s1Hat[j]!);
      }
      crystals.NTT.decode(t);
      const { r0, r1 } = polyPowerRound(polyAdd(t, s2[i]!)); // (t1, t0) ← Power2Round(t, d)
      t0.push(r0);
      t1.push(r1);
    }
    const publicKey = publicCoder.encode([rho, t1]); // pk ← pkEncode(ρ, t1)
    const tr = shake256(publicKey, { dkLen: TR_BYTES }); // tr ← H(BytesToBits(pk), 512)
    // sk ← skEncode(ρ, K, tr, s1, s2, t0)
    const secretKey = secretCoder.encode([rho, K_, tr, s1, s2, t0]);
    xof.clean();
    xofPrime.clean();
    cleanBytes(rho, rhoPrime, K_, s1, s2, s1Hat, t, t0, t1, tr, seedDst);
    return { publicKey, secretKey };
  };

  const getPublicKey = (secretKey: Uint8Array): Uint8Array => {
    // (ρ, K, tr, s1, s2, t0) ← skDecode(sk)
    const [rho, , , s1, s2] = secretCoder.decode(secretKey);
    const xof = x128(rho);
    const s1Hat = s1.map((p: Poly) => crystals.NTT.encode(p.slice()));
    const t1: Poly[] = [];
    const tmp = newPoly(N);
    for (let i = 0; i < K; i++) {
      tmp.fill(0);
      for (let j = 0; j < L; j++) {
        const aij = RejNTTPoly(xof.get(j, i)); // A_ij in NTT
        polyMulAdd(tmp, aij, s1Hat[j]!); // += A_ij * s1_j
      }
      crystals.NTT.decode(tmp); // NTT⁻¹
      polyAdd(tmp, s2[i]!); // t_i = A·s1 + s2
      const { r1 } = polyPowerRound(tmp); // r1 = t1
      t1.push(r1);
    }
    xof.clean();
    cleanBytes(tmp, s1Hat, s1, s2);
    return publicCoder.encode([rho, t1]);
  };

  const sign = (
    msg: Uint8Array,
    secretKey: Uint8Array,
    opts: SigOpts = {}
  ): Uint8Array => {
    opts = validateSigOpts(opts);
    const { extraEntropy: random } = opts;
    // Prepare entropy before touching decoded secrets: randomBytes() may throw, and an RNG
    // failure must not leave expanded secret-polynomial copies behind.
    const ownRnd = random === false || random === undefined;
    const rnd =
      random === false ? new Uint8Array(32) : random === undefined ? randomBytes(signRandBytes) : random;
    abytes(rnd, 32, 'extraEntropy');
    // (ρ, K, tr, s1, s2, t0) ← skDecode(sk)
    const decoded = (() => {
      try {
        return secretCoder.decode(secretKey);
      } catch (error) {
        // A malformed key must not strand entropy owned by the library.
        if (ownRnd) cleanBytes(rnd);
        throw error;
      }
    })();
    const [rho, K_, tr, s1, s2, t0] = decoded;
    // M' ← 0 || BytesToBits(IntegerToBytes(|ctx|, 1)) || ctx || M  is done by
    // the caller via getMessage(); here msg is already the formatted M'.
    // Cache matrix to avoid re-compute later
    const A: Poly[][] = []; // A ← ExpandA(ρ)
    const xof = x128(rho);
    for (let i = 0; i < K; i++) {
      const pv: Poly[] = [];
      for (let j = 0; j < L; j++) pv.push(RejNTTPoly(xof.get(j, i)));
      A.push(pv);
    }
    xof.clean();
    for (let i = 0; i < L; i++) crystals.NTT.encode(s1[i]!); // sˆ1 ← NTT(s1)
    for (let i = 0; i < K; i++) {
      crystals.NTT.encode(s2[i]!); // sˆ2 ← NTT(s2)
      crystals.NTT.encode(t0[i]!); // tˆ0 ← NTT(t0)
    }
    // This part is per msg
    // 6: µ ← H(tr||M, 512) — compute message representative µ
    const mu = shake256.create({ dkLen: CRH_BYTES }).update(tr).update(msg).digest();
    // ρ′← H(K||rnd||µ, 512)
    const rhoprime = shake256.create({ dkLen: CRH_BYTES }).update(K_).update(rnd).update(mu).digest();
    // Only wipe entropy we generated; caller-provided extraEntropy stays caller-owned.
    if (ownRnd) cleanBytes(rnd);
    const x256 = x256f(rhoprime, ((GAMMA1 === 1 << 17 ? 18 : 20) * N) / 8); // one y_i poly per get()
    //  Rejection sampling loop
    main_loop: for (let kappa = 0; ;) {
      const y: Poly[] = [];
      // y ← ExpandMask(ρ′, κ)
      for (let i = 0; i < L; i++, kappa++) {
        y.push(ZCoder.decode(x256.get(kappa & 0xff, kappa >> 8)()));
      }
      const z = y.map((i: Poly) => crystals.NTT.encode(i.slice()));
      const w: Poly[] = [];
      for (let i = 0; i < K; i++) {
        // w ← NTT−1(A ◦ NTT(y))
        const wi = newPoly(N);
        for (let j = 0; j < L; j++) polyMulAdd(wi, A[i]![j]!, z[j]!);
        crystals.NTT.decode(wi);
        w.push(wi);
      }
      const w1: Poly[] = w.map(polyHighBits); // w1 ← HighBits(w)
      // Commitment hash: c˜ ∈{0, 1}^{2λ} ← H(µ||w1Encode(w1), 2λ)
      const cTilde = shake256
        .create({ dkLen: C_TILDE_BYTES })
        .update(mu)
        .update(W1Vec.encode(w1))
        .digest();
      // Verifier's challenge: c ← SampleInBall(c˜); cˆ ← NTT(c)
      const cHat = crystals.NTT.encode(SampleInBall(cTilde));
      // ⟨⟨cs1⟩⟩ ← NTT−1(cˆ◦ sˆ1)
      const cs1: Poly[] = s1.map((i: Poly) => MultiplyNTTs(i, cHat));
      for (let i = 0; i < L; i++) {
        polyAdd(crystals.NTT.decode(cs1[i]!), y[i]!); // z ← y + ⟨⟨cs1⟩⟩
        if (polyChknorm(cs1[i]!, GAMMA1 - BETA)) {
          // Rejected. Wipe this iteration's secret-derived buffers before retrying.
          cleanBytes(cTilde, cs1, cHat, w1, w, z, y);
          continue main_loop; // ||z||∞ ≥ γ1 − β
        }
      }
      // cs1 is now z (▷ Signer's response)
      let cnt = 0;
      const h: Poly[] = [];
      for (let i = 0; i < K; i++) {
        const cs2 = crystals.NTT.decode(MultiplyNTTs(s2[i]!, cHat)); // ⟨⟨cs2⟩⟩ ← NTT−1(cˆ◦ sˆ2)
        const r0 = polyLowBits(polySub(w[i]!, cs2)); // r0 ← LowBits(w − ⟨⟨cs2⟩⟩)
        if (polyChknorm(r0, GAMMA2 - BETA)) {
          cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h, cs2, r0);
          continue main_loop; // ||r0||∞ ≥ γ2 − β
        }
        const ct0 = crystals.NTT.decode(MultiplyNTTs(t0[i]!, cHat)); // ⟨⟨ct0⟩⟩ ← NTT−1(cˆ◦ tˆ0)
        if (polyChknorm(ct0, GAMMA2)) {
          cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h, cs2, r0, ct0);
          continue main_loop;
        }
        polyAdd(r0, ct0);
        // ▷ Signer's hint
        const hint = polyMakeHint(r0, w1[i]!);
        h.push(hint.v);
        cnt += hint.cnt;
      }
      if (cnt > OMEGA) {
        cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h);
        continue; // the number of 1's in h is greater than ω
      }
      x256.clean();
      const res = sigCoder.encode([cTilde, cs1, h]); // σ ← sigEncode(c˜, z mod±q, h)
      // rho, K_, tr are subarrays of secretKey, cannot clean.
      cleanBytes(cTilde, cs1, h, cHat, w1, w, z, y, rhoprime, s1, s2, t0, ...A);
      cleanBytes(mu);
      return res;
    }
  };

  const verify = (
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array
  ): boolean => {
    // ML-DSA.Verify(pk, M, σ): Verifies a signature σ for a message M.
    const [rho, t1] = publicCoder.decode(publicKey); // (ρ, t1) ← pkDecode(pk)
    const tr = shake256(publicKey, { dkLen: TR_BYTES }); // 6: tr ← H(BytesToBits(pk), 512)

    if (sig.length !== sigCoder.bytesLen) return false; // return false instead of exception
    // (c˜, z, h) ← sigDecode(σ)
    const [cTilde, z, h] = sigCoder.decode(sig);
    if (h === false) return false; // if h = ⊥ then return false
    for (let i = 0; i < L; i++) if (polyChknorm(z[i]!, GAMMA1 - BETA)) return false;
    // 7: µ ← H(tr||M, 512)
    const mu = shake256.create({ dkLen: CRH_BYTES }).update(tr).update(msg).digest();
    // Compute verifier's challenge from c˜: c ← SampleInBall(c˜)
    const c = crystals.NTT.encode(SampleInBall(cTilde));
    const zNtt: Poly[] = z.map((i: Poly) => i.slice()); // zNtt = NTT(z)
    for (let i = 0; i < L; i++) crystals.NTT.encode(zNtt[i]!);
    const wTick1: Poly[] = [];
    const xof = x128(rho);
    for (let i = 0; i < K; i++) {
      const ct12d = MultiplyNTTs(crystals.NTT.encode(polyShiftl(t1[i]!.slice())), c); // c * t1 * 2^d
      const Az = newPoly(N); // A * z
      for (let j = 0; j < L; j++) {
        const aij = RejNTTPoly(xof.get(j, i)); // A[i][j] inplace
        polyMulAdd(Az, aij, zNtt[j]!);
      }
      // wApprox = A*z - c*t1 * (2**d)
      const wApprox = crystals.NTT.decode(polySub(Az, ct12d));
      // Reconstruction of signer's commitment: w′ ← UseHint(h, w'approx)
      wTick1.push(polyUseHint(wApprox, h[i]!));
    }
    xof.clean();
    // c˜′← H(µ||w1Encode(w′1), 2λ) — hash it; this should match c˜
    const c2 = shake256
      .create({ dkLen: C_TILDE_BYTES })
      .update(mu)
      .update(W1Vec.encode(wTick1))
      .digest();
    // Additional checks in FIPS-204: number of 1's in h is ≤ ω
    for (const t of h) {
      const sum = t.reduce((acc: number, i: number) => acc + i, 0);
      if (!(sum <= OMEGA)) return false;
    }
    // NOTE: the z-norm check runs once at the top of verify (line ~615); the
    // earlier duplicate at this position was dead — z is never mutated between
    // the two sites.
    return bytesEqual(cTilde, c2);
  };

  const lengths = Object.freeze({
    seed: 32,
    publicKey: publicCoder.bytesLen,
    secretKey: secretCoder.bytesLen,
    signature: sigCoder.bytesLen,
    signRand: signRandBytes,
  });

  return Object.freeze({
    info: Object.freeze({ type: 'ml-dsa' }),
    securityLevel,
    lengths,
    keygen,
    getPublicKey,
    sign: (msg, secretKey, opts = {}) => {
      opts = validateSigOpts(opts);
      const M = getMessage(msg, opts.context);
      const inner: { extraEntropy?: Uint8Array | false } = {};
      if (opts.extraEntropy !== undefined) inner.extraEntropy = opts.extraEntropy;
      const res = sign(M, secretKey, inner);
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts = {}) => {
      opts = validateVerOpts(opts);
      abytes(sig, undefined, 'signature');
      return verify(sig, getMessage(msg, opts.context), publicKey);
    },
    internal: Object.freeze({
      info: Object.freeze({ type: 'internal-ml-dsa' }),
      lengths,
      keygen,
      getPublicKey,
      sign,
      verify,
    }),
  });
}

/** ML-DSA-44 for 128-bit security level. Not recommended after 2030, as per ASD. */
export const ml_dsa44: MlDsa = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[2]!,
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 32,
    XOF128,
    XOF256,
    securityLevel: 128,
  }))();

/** ML-DSA-65 for 192-bit security level. Not recommended after 2030, as per ASD. */
export const ml_dsa65: MlDsa = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[3]!,
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 48,
    XOF128,
    XOF256,
    securityLevel: 192,
  }))();

/** ML-DSA-87 for 256-bit security level. OK after 2030, as per ASD. */
export const ml_dsa87: MlDsa = /* @__PURE__ */ (() =>
  getDilithium({
    ...PARAMS[5]!,
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 64,
    XOF128,
    XOF256,
    securityLevel: 256,
  }))();

/** Parameter sets by name ('44' | '65' | '87') — public read-only view. */
export const ML_DSA_PARAMS: Record<string, DSAParam> = PARAMS;
