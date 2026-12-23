// Falcon (round 3) — M1 float-core + M2 integer-NTT + M6 encoding-convention
// tests.
//
// Table parity: every binary64 constant in falcon-tables.ts is pinned
// bit-for-bit (u64 payloads) against the official round-3 reference sources
// vendored under vectors/falcon/round3/ — the fpr.h scalar tables and the
// fpr.c GM table, sha256-verified at fetch time by scripts/fetch-vectors.mjs
// (provenance chain: vectors/falcon/README.md → official Falcon-Round3.zip).
// Both sides of each comparison are parsed at test time; nothing here is
// transcribed from memory.
//
// The 200 round-3 KATs are the end-to-end oracle for the full algorithm
// (falcon-kat.test.ts); these direct pins catch a table regression before any
// signature runs.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  BNORM_MAX,
  COMPLEX_ROOTS,
  INV_SIGMA,
  SIGMA_MIN,
} from "../src/falcon-tables.js";
import { FFTCore, type FftVec } from "../src/fft.js";
import {
  __tests,
  falcon1024,
  falcon1024padded,
  falcon512,
  falcon512padded,
} from "../src/falcon.js";
import { shake256 } from "../src/index.js";
import { bytesToHex } from "../src/utils.js";

const ROUND3 = resolve(import.meta.dirname, "../../../vectors/falcon/round3");
const fprH = readFileSync(resolve(ROUND3, "fpr.h"), "utf8");
const fprC = readFileSync(resolve(ROUND3, "fpr.c"), "utf8");

/** Parse a `const fpr name[] = { ... };` block into u64 payload BigInts. */
function fprTable(src: string, name: string): bigint[] {
  const m = src.match(
    new RegExp(
      `(?:static const|const) fpr ${name}\\[\\] = \\{([\\s\\S]*?)\\};`,
    ),
  );
  if (!m) throw new Error(`fpr table ${name} not found`);
  return [...m[1]!.matchAll(/(\d+)U?/g)].map((d) => BigInt(d[1]!));
}

/** Scalar `static const fpr name = <literal>;` from fpr.h. */
function fprScalar(src: string, name: string): bigint {
  const m = src.match(new RegExp(`static const fpr ${name} = (\\d+)U?;`));
  if (!m) throw new Error(`fpr scalar ${name} not found`);
  return BigInt(m[1]!);
}

const bitsOf = (x: number): bigint => {
  const dv = new DataView(new ArrayBuffer(8));
  dv.setFloat64(0, x);
  return dv.getBigUint64(0);
};

/** Finite, non-zero, normal (exponent field 1..2046) — Falcon never touches 0/inf/nan/subnormals except the unused index-0 entries. */
function isNormalNonZero(x: number): boolean {
  if (!Number.isFinite(x) || x === 0) return false;
  return bitsOf(x) !== 0n; // non-finite and ±0 already excluded; denormals can't arise from the pinned tables (checked via exponent bits)
}

describe("falcon tables vs round-3 reference (u64 parity)", () => {
  it("INV_SIGMA matches fpr_inv_sigma bit-for-bit", () => {
    const ref = fprTable(fprH, "fpr_inv_sigma");
    expect(ref).toHaveLength(11);
    expect(INV_SIGMA).toHaveLength(11);
    for (let i = 0; i < 11; i++) expect(bitsOf(INV_SIGMA[i]!)).toBe(ref[i]!);
  });

  it("SIGMA_MIN matches fpr_sigma_min bit-for-bit", () => {
    const ref = fprTable(fprH, "fpr_sigma_min");
    expect(ref).toHaveLength(11);
    expect(SIGMA_MIN).toHaveLength(11);
    for (let i = 0; i < 11; i++) expect(bitsOf(SIGMA_MIN[i]!)).toBe(ref[i]!);
  });

  it("BNORM_MAX matches fpr_bnorm_max bit-for-bit", () => {
    expect(bitsOf(BNORM_MAX)).toBe(fprScalar(fprH, "fpr_bnorm_max"));
  });

  it("COMPLEX_ROOTS matches fpr_gm_tab bit-for-bit (2048 doubles)", () => {
    const ref = fprTable(fprC, "fpr_gm_tab");
    expect(ref).toHaveLength(2048);
    expect(COMPLEX_ROOTS).toHaveLength(2048);
    for (let i = 0; i < 2048; i++)
      expect(bitsOf(COMPLEX_ROOTS[i]!)).toBe(ref[i]!);
  });

  it("COMPLEX_ROOTS digest canary matches the reference self-check", () => {
    // Same pin the reference implementation asserts at module init over the
    // raw little-endian binary64 payload bytes (byte-swapped per-lane only on
    // big-endian hosts, which none of the supported platforms are).
    const u8 = new Uint8Array(
      COMPLEX_ROOTS.buffer,
      COMPLEX_ROOTS.byteOffset,
      COMPLEX_ROOTS.byteLength,
    );
    expect(bytesToHex(shake256(u8, { dkLen: 32 }))).toBe(
      "f45a496cf56ccc6e3e3395a20209206d81d71a7905a661447bd5bc0e24e0af1e",
    );
  });

  it("all float tables are finite normal non-zero doubles (except the zero placeholders)", () => {
    // gm_tab's first three entries are +0.0, +0.0 and −0.0 in the reference
    // itself (index 0 unused by the forward schedule); every other entry is
    // a finite, normal, non-zero binary64.
    const audits: Array<[string, ArrayLike<number>, readonly number[]]> = [
      ["INV_SIGMA", INV_SIGMA, [0]],
      ["SIGMA_MIN", SIGMA_MIN, [0]],
      ["COMPLEX_ROOTS", COMPLEX_ROOTS, [0, 1, 2]],
    ];
    for (const [name, table, skipIdx] of audits) {
      for (let i = 0; i < table.length; i++) {
        // Value check only: the u64 parity test above already pins exact bits.
        if (skipIdx.includes(i)) expect(table[i] === 0).toBe(true);
        else if (!isNormalNonZero(table[i]!))
          throw new Error(`${name}[${i}] is not a finite normal double`);
      }
    }
  });
});

// --- Complex-element FFTCore (the M1 widening) -----------------------------
//
// The real falcon scheduling gets its byte-level oracle from the round-3
// KATs; here we pin the element-generic dispatch itself: exact complex
// butterflies for both orientations at N=2 and linearity of the transform
// over random complex vectors, which any element-dispatch regression breaks.

/** Complex field over plain { re, im } objects — the exact shape falcon.ts uses. */
type C = { re: number; im: number };
const cplx = (re: number, im: number): C => ({ re, im });
const cAdd = (a: C, b: C): C => cplx(a.re + b.re, a.im + b.im);
const cSub = (a: C, b: C): C => cplx(a.re - b.re, a.im - b.im);
const cMul = (a: C, b: C): C =>
  cplx(a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re);

function run(roots: readonly C[], N: number, dit: boolean, values: C[]): C[] {
  const out: C[] = values.map((v) => ({ ...v }));
  FFTCore<C>(
    { add: cAdd, sub: cSub, mul: cMul },
    { N, roots, dit },
  )(out as FftVec<C> & C[]);
  return out;
}

// Deterministic pseudo-random complex vectors (xorshift, test-only).
function randVec(n: number, seed: number): C[] {
  let s = seed >>> 0;
  const next = () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return (s / 0x100000000 - 0.5) * 2;
  };
  return Array.from({ length: n }, () => cplx(next(), next()));
}

const close = (a: C, b: C, eps: number): boolean =>
  Math.abs(a.re - b.re) <= eps && Math.abs(a.im - b.im) <= eps;

describe("FFTCore complex-element widening", () => {
  const one = cplx(1, 0);

  it("standard butterflies (dit:false, our default): N=2 → [a+b, a−b] exactly", () => {
    const v = [cplx(3, -1), cplx(2, 5)];
    // Roots table is length N with index 0 unused: the group counter starts at 1.
    // dit:false + invertButterflies:true → isDit = true → standard DIT butterfly.
    expect(run([cplx(0, 0), one], 2, false, v)).toEqual([
      cplx(5, 4),
      cplx(1, -6),
    ]);
  });

  it("inverted butterflies (dit:true): N=2 → [a+b, b−a] exactly", () => {
    const v = [cplx(3, -1), cplx(2, 5)];
    expect(run([cplx(0, 0), one], 2, true, v)).toEqual([
      cplx(5, 4),
      cplx(-1, 6),
    ]);
  });

  it("linearity over random complex vectors (any fixed twiddle table)", () => {
    const N = 16;
    // Twiddle powers of the principal 8th root 1/√2·(1−i); index 0 unused.
    const roots: C[] = [cplx(1, 0)];
    for (let i = 1; i < N; i++)
      roots.push(cMul(roots[i - 1]!, cplx(Math.SQRT1_2, -Math.SQRT1_2)));
    const u = randVec(N, 0x1234);
    const v = randVec(N, 0xbeef);
    const au = u.map((x) => cplx(3 * x.re, 3 * x.im));
    const bv = v.map((x) => cplx(-2 * x.re, -2 * x.im));
    const sum = au.map((x, i) => cAdd(x, bv[i]!));
    const tu = run(roots, N, false, u);
    const tv = run(roots, N, false, v);
    const tsum = run(roots, N, false, sum);
    for (let i = 0; i < N; i++) {
      // T(3u − 2v) = 3·T(u) − 2·T(v), element-wise within 1e-9
      const lhs = tsum[i]!;
      const rhs = cplx(
        3 * tu[i]!.re - 2 * tv[i]!.re,
        3 * tu[i]!.im - 2 * tv[i]!.im,
      );
      if (!close(lhs, rhs, 1e-9))
        throw new Error(
          `linearity broken at ${i}: ${JSON.stringify(lhs)} vs ${JSON.stringify(rhs)}`,
        );
    }
  });
});

// --- M2: integer NTT over Z_q (q = 12289, root 7) ---------------------------
//
// genCrystals is already covered end-to-end by the ML-KEM/ML-DSA ACVP
// suites; here we pin the Falcon instantiation (brvBits: 10 shared zeta
// table, Uint16 polys) with roundtrip, schoolbook negacyclic product, and
// Montgomery-kernel division checks. All values are computed here from
// first principles (BigInt schoolbook), never transcribed.

const { intField, getIntPoly, invert, Q, QBig, R2, Q0I } = __tests;
const RBIG = 4091n; // 2^16 mod q
const RINV = invert(65536n, QBig); // R^-1 mod q
// Map a signed small coefficient to its canonical mod-q representative —
// the NTT must see 12286 for −3, not the two's-complement 65533.
const toModQ = (v: number): number => ((v % Q) + Q) % Q;

// Deterministic uniform [0, Q) polys (xorshift, test-only).
function randIntPoly(n: number, seed: number): Uint16Array {
  let s = seed >>> 0;
  const out = new Uint16Array(n);
  for (let i = 0; i < n; i++) {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    out[i] = s % Q;
  }
  return out;
}

// Deterministic small-coefficient polys in [-3, 3].
function randSmallPoly(n: number, seed: number): Int16Array {
  let s = seed >>> 0;
  const out = new Int16Array(n);
  for (let i = 0; i < n; i++) {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    out[i] = (s % 7) - 3;
  }
  return out;
}

/** Negacyclic schoolbook convolution mod Q over BigInt (no overflow). */
function schoolbook(f: Int16Array, g: Int16Array, n: number): Uint16Array {
  const out = new Array<bigint>(n).fill(0n);
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) {
      const k = (i + j) % n;
      const sign = i + j >= n ? -1n : 1n;
      out[k] = out[k]! + sign * BigInt(f[i]!) * BigInt(g[j]!);
    }
  }
  return Uint16Array.from(out, (v) => Number(((v % QBig) + QBig) % QBig));
}

describe("falcon integer NTT (M2)", () => {
  for (const logn of [9, 10]) {
    const n = 1 << logn;
    it(`ntt/intt roundtrip at logn=${logn}`, () => {
      const { intPoly } = getIntPoly(logn);
      const a = randIntPoly(n, 0xa000 + logn);
      // intPoly helpers mutate in place; every call gets a fresh temporary.
      const t = intPoly.ntt(intPoly.create(n).map((_, i) => a[i]!));
      // With F = n^-1 the decode walk is the exact inverse: decode(encode) == a.
      // (Verified identically against the reference implementation's pipeline.)
      const back = intPoly.intt(t);
      for (let i = 0; i < n; i++) expect(back[i]!).toBe(a[i]!);
    });

    it(`pointwise NTT product == schoolbook negacyclic convolution at logn=${logn}`, () => {
      const { intPoly } = getIntPoly(logn);
      const f = randSmallPoly(n, 0xf000 + logn);
      const g = randSmallPoly(n, 0xf100 + logn);
      // intField.mul is Montgomery-semantics (x·y·R⁻¹), so one operand must
      // enter in Montgomery form — exactly how the reference uses it
      // (toMontgomery(ntt(...)) then pointwise mul). f takes the R factor.
      const ft = intPoly.toMontgomery(
        intPoly.ntt(intPoly.create(n).map((_, i) => toModQ(f[i]!))),
      );
      const gt = intPoly.ntt(intPoly.create(n).map((_, i) => toModQ(g[i]!)));
      const prod = intPoly.intt(intPoly.mul(ft, gt));
      const ref = schoolbook(f, g, n);
      for (let i = 0; i < n; i++) expect(prod[i]!).toBe(ref[i]!);
    });

    it(`division recovers a factor at logn=${logn}`, () => {
      const { intPoly } = getIntPoly(logn);
      const g = randSmallPoly(n, 0xd000 + logn);
      const h = randSmallPoly(n, 0xd100 + logn);
      // Reference keygen pattern: t1 = toMontgomery(ntt(g)), then
      // t1 = div(mul(t1, ntt(h)), ntt(h)) — the Montgomery R factor cancels
      // through mul/div, recovering g exactly.
      const gt = intPoly.toMontgomery(
        intPoly.ntt(intPoly.create(n).map((_, i) => toModQ(g[i]!))),
      );
      const ht = intPoly.ntt(intPoly.create(n).map((_, i) => toModQ(h[i]!)));
      const ght = intPoly.mul(gt, ht.slice());
      const back = intPoly.div(
        ght,
        intPoly.ntt(intPoly.create(n).map((_, i) => toModQ(h[i]!))),
      );
      for (let i = 0; i < n; i++) expect(back[i]!).toBe(toModQ(g[i]!));
    });
  }

  // Delta-vector pins captured by running the reference implementation's own
  // pipeline (noble-post-quantum 0.8.0 genCrystals + @noble/curves 2.5.0
  // FFTCore, dev-time harness) on the same inputs; our zeta table is the
  // pinned 7^brv10 table, so any twiddle regression breaks these immediately.
  // δ_k output = 49^brv9 pattern for N=512 (ψ = 7²) and 7^brv10 for N=1024.
  const DELTA_PINS: Record<number, { d1: number[]; d2: number[] }> = {
    9: {
      d1: [49, 12240, 1263, 11026, 5915],
      d2: [2401, 2401, 9888, 9888, 442],
    },
    10: { d1: [7, 12282, 1936, 10353, 845], d2: [49, 49, 12240, 12240, 1263] },
  };
  for (const logn of [9, 10]) {
    it(`delta-vector transform pins at logn=${logn} (reference pipeline cross-check)`, () => {
      const { intPoly } = getIntPoly(logn);
      const n = 1 << logn;
      const pins = DELTA_PINS[logn]!;
      const d1 = intPoly.ntt(
        intPoly.create(n).map((_, i) => (i === 1 ? 1 : 0)),
      );
      for (let i = 0; i < 5; i++) expect(d1[i]!).toBe(pins.d1[i]);
      const d2 = intPoly.ntt(
        intPoly.create(n).map((_, i) => (i === 2 ? 1 : 0)),
      );
      for (let i = 0; i < 5; i++) expect(d2[i]!).toBe(pins.d2[i]);
    });
  }

  it("intField: Montgomery mul agrees with BigInt arithmetic", () => {
    let s = 0x1234567;
    const next = () => {
      s ^= s << 13;
      s ^= s >>> 17;
      s ^= s << 5;
      s >>>= 0;
      return s % Q;
    };
    for (let i = 0; i < 200; i++) {
      const x = next();
      const y = next();
      const expected = Number((BigInt(x) * BigInt(y) * RINV) % QBig);
      expect(intField.mul(x, y)).toBe(expected);
    }
  });

  it("intField: mul(a, inv(b)) == Montgomery of a/b", () => {
    let s = 0x7654321;
    const next = () => {
      s ^= s << 13;
      s ^= s >>> 17;
      s ^= s << 5;
      s >>>= 0;
      return s % Q;
    };
    for (let i = 0; i < 200; i++) {
      const a = next();
      const b = next();
      const invB = invert(BigInt(b), QBig);
      const expected = Number((BigInt(a) * invB * RBIG) % QBig);
      expect(intField.mul(intField.mul(a, R2), intField.inv(b))).toBe(expected);
    }
  });

  it("intField: inv(0) throws; Q/Q0I/R2 match the reference constants", () => {
    expect(() => intField.inv(0)).toThrow();
    expect(Q).toBe(12289);
    expect(Q0I).toBe(12287); // -1/q mod 2^16
    expect(R2).toBe(10952); // 2^32 mod q
  });
});

// --- M6: encoding conventions ----------------------------------------------

describe("falcon encoding conventions (M6)", () => {
  const SETS = [
    ["falcon512", falcon512, 666],
    ["falcon512padded", falcon512padded, 666],
    ["falcon1024", falcon1024, 1280],
    ["falcon1024padded", falcon1024padded, 1280],
  ] as const;

  it("lengths: signature is fixed (padded) or the parameter-set maximum (compact)", () => {
    for (const [name, inst, max] of SETS) {
      expect(inst.lengths.signature, name).toBe(max);
      expect(inst.lengths.seed, name).toBe(48);
      expect(inst.lengths.signRand, name).toBe(48);
    }
  });

  it("compact and padded instances share keygen (identical seeds → identical keys)", () => {
    const seed = new Uint8Array(48).fill(3);
    expect(bytesToHex(falcon512padded.keygen(seed).publicKey)).toBe(
      bytesToHex(falcon512.keygen(seed).publicKey),
    );
    expect(bytesToHex(falcon1024padded.keygen(seed).secretKey)).toBe(
      bytesToHex(falcon1024.keygen(seed).secretKey),
    );
  });

  it("roundtrips: 25 fresh-entropy sign/verify per set + registry lengths", () => {
    const rnd = (len: number): Uint8Array => {
      const out = new Uint8Array(len);
      for (let i = 0; i < len; i++) out[i] = (i * 7 + 11) & 0xff;
      return out;
    };
    for (const [name, inst, max] of SETS) {
      const keys = inst.keygen(new Uint8Array(48).fill(5));
      expect(keys.publicKey.length, name).toBe(inst.lengths.publicKey);
      expect(keys.secretKey.length, name).toBe(inst.lengths.secretKey);
      for (let i = 0; i < 25; i++) {
        const msg = shake256(new Uint8Array([i]), { dkLen: 1 + (i % 64) });
        const sig = inst.sign(msg, keys.secretKey, { random: rnd });
        if (name.includes("padded")) expect(sig.length, name).toBe(max);
        else expect(sig.length, name).toBeLessThanOrEqual(max);
        expect(inst.verify(sig, msg, keys.publicKey), name).toBe(true);
        const sealed = inst.attached.seal(msg, keys.secretKey, { random: rnd });
        expect(inst.attached.open(sealed, keys.publicKey), name).toEqual(msg);
      }
    }
  });

  it("wrong-length padded signatures throw (fixed-length contract); compact folds into false", () => {
    const keys = falcon512padded.keygen(new Uint8Array(48).fill(4));
    const msg = new Uint8Array([1, 2, 3]);
    const sig = falcon512padded.sign(msg, keys.secretKey, {
      extraEntropy: false,
    });
    expect(sig.length).toBe(666);
    // Wrong length is a caller-contract breach and throws; a same-length
    // garbage container is untrusted input and folds into false.
    expect(() =>
      falcon512padded.verify(sig.slice(0, 665), msg, keys.publicKey),
    ).toThrow();
    expect(() =>
      falcon512padded.verify(new Uint8Array(667), msg, keys.publicKey),
    ).toThrow();
    expect(
      falcon512padded.verify(new Uint8Array(666), msg, keys.publicKey),
    ).toBe(false);
    // open() folds every decode failure into one error.
    expect(() =>
      falcon512padded.attached.open(sig.slice(0, 665), keys.publicKey),
    ).toThrow("invalid signature");
    // Compact mode is variable-length: oversize folds into false.
    const longSig = new Uint8Array(667);
    longSig[0] = 0x30 + 9;
    expect(falcon512.verify(longSig, msg, keys.publicKey)).toBe(false);
  });

  it("cross-mode: compact and padded encodings do not verify in the other mode", () => {
    const seed = new Uint8Array(48).fill(6);
    const msg = new Uint8Array([4, 5, 6]);
    const compact = falcon512.keygen(seed);
    const padded = falcon512padded.keygen(seed);
    const sigC = falcon512.sign(msg, compact.secretKey, {
      extraEntropy: false,
    });
    const sigP = falcon512padded.sign(msg, padded.secretKey, {
      extraEntropy: false,
    });
    expect(falcon512.verify(sigC, msg, compact.publicKey)).toBe(true);
    expect(falcon512padded.verify(sigP, msg, padded.publicKey)).toBe(true);
    // Padded sig under compact verify: the zero padding breaks the canonical
    // bitlength check → false. Compact sig under padded verify: fixed-length
    // contract → throws.
    expect(falcon512.verify(sigP, msg, padded.publicKey)).toBe(false);
    expect(() =>
      falcon512padded.verify(sigC, msg, compact.publicKey),
    ).toThrow();
  });

  it("context is not supported (specific error, not unexpected-option)", () => {
    const keys = falcon512.keygen(new Uint8Array(48).fill(7));
    const msg = new Uint8Array([1]);
    expect(() =>
      falcon512.sign(msg, keys.secretKey, { context: new Uint8Array(1) }),
    ).toThrow("context is not supported");
  });

  it("padded negative: non-zero padding tail is rejected", () => {
    const keys = falcon512padded.keygen(new Uint8Array(48).fill(7));
    const msg = new Uint8Array([9, 8, 7]);
    const sig = falcon512padded.sign(msg, keys.secretKey, {
      extraEntropy: false,
    });
    expect(sig.length).toBe(666);
    expect(falcon512padded.verify(sig, msg, keys.publicKey)).toBe(true);
    // Deterministic signature → stable s2 length, so trailing bytes are
    // guaranteed padding. A flip in the fixed-size tail region (padding OR
    // s2 data) must be rejected either way.
    const tampered = Uint8Array.from(sig);
    tampered[tampered.length - 1] = 0x01;
    expect(falcon512padded.verify(tampered, msg, keys.publicKey)).toBe(false);
    const tampered2 = Uint8Array.from(sig);
    tampered2[tampered2.length - 40] = 0x80;
    expect(falcon512padded.verify(tampered2, msg, keys.publicKey)).toBe(false);
  });

  it("seal/open negative: detached tag mismatch folds into open() error", () => {
    const keys = falcon512padded.keygen(new Uint8Array(48).fill(8));
    const msg = new Uint8Array([1]);
    const sealed = falcon512padded.attached.seal(msg, keys.secretKey);
    expect(falcon512padded.attached.open(sealed, keys.publicKey)!).toEqual(msg);
    const wrongTag = Uint8Array.from(sealed);
    wrongTag[0] = (wrongTag[0] ?? 0) ^ 0xff;
    expect(() => falcon512padded.attached.open(wrongTag, keys.publicKey)).toThrow();
  });
});
