// Radix-2 number-theoretic transform used by ML-KEM/ML-DSA — owned pure-
// TypeScript implementation, the exact loop shape of the Dart twin's
// lib/src/crystals.dart `_fftCore` (itself a port of @noble/curves' FFTCore,
// MIT, Copyright (c) 2024 Paul Miller), so both twins stay operation-order
// identical. Verified byte-for-byte by the ACVP keyGen/sigGen suites, which
// fail on any transform deviation.
//
// The transform walks the zeta table once globally per run (grp = g++): the
// twist factor is constant per subarray, matching the Kyber/Dilithium
// reference NTTs where the factor changes per subblock, not per butterfly.
//
// Element-generic (M1): Falcon's complex FFT reuses the same audited loop
// with `{ re, im }` binary64 elements and a complex field; float op order —
// the determinism contract — is untouched by the element type.

/**
 * Field ops over the transform's element type (all results canonical):
 * `number` coefficients mod Q for the CRYSTALS NTTs, `{ re, im }` binary64
 * pairs for Falcon's complex FFT (M1 widening — the loop shape is
 * element-agnostic, so both share one audited transform).
 */
export type FftField<T = number> = {
  add: (a: T, b: T) => T;
  sub: (a: T, b: T) => T;
  mul: (a: T, b: T) => T;
};

export type FftOpts<T = number> = {
  /** Transform size, a power of two (256 for CRYSTALS). */
  N: number;
  /** ζ^BitRev(i) table (length N), or Falcon's remapped complex roots. */
  roots: readonly T[];
  /** true: forward/decode direction naming as in the CRYSTALS references. */
  dit: boolean;
  /** true flips butterfly orientation vs `dit` (always true here). */
  invertButterflies?: boolean;
  /** Dropped low stage: 1 for Kyber (works on 128-point halves), 0 for Dilithium. */
  skipStages?: boolean | number;
  /** Boundary bit-reversal: not used by the CRYSTALS NTTs. */
  brp?: boolean;
};

/** Mutable array-like container the transform operates on in place. */
export type FftVec<T> = { length: number; [index: number]: T };

function log2(n: number): number {
  let l = 0;
  while (1 << (l + 1) <= n) l++;
  return l;
}

/** Bit-reversal of the low `bits` bits of `n`. */
export function reverseBits(n: number, bits: number): number {
  let res = 0;
  for (let i = 0; i < bits; i++, n >>>= 1) res = (res << 1) | (n & 1);
  return res;
}

/** Returns the in-place transform function for the given direction. */
export function FFTCore<T = number>(
  field: FftField<T>,
  opts: FftOpts<T>
): <V extends FftVec<T>>(values: V) => V {
  const { N, roots, dit, invertButterflies = true, skipStages = 0, brp = false } = opts;
  if (brp) throw new Error('FFTCore: brp is not supported (unused by the CRYSTALS NTTs)');
  if (skipStages !== 0 && skipStages !== 1) {
    throw new Error('FFTCore: skipStages must be 0 or 1');
  }
  const skip = skipStages as number;
  // noble semantics: isDit = dit !== invertButterflies — with
  // invertButterflies always true, the forward pass uses the standard DIT
  // butterfly and the inverse pass the inverted one.
  const isDit = dit !== invertButterflies;
  const bits = log2(N);
  return (values) => {
    for (let i = 0, g = 1; i < bits - skip; i++) {
      const s = dit ? i + 1 + skip : bits - i;
      const m = 1 << s;
      const m2 = m >> 1;
      for (let k = 0; k < N; k += m) {
        const grp = g++;
        const rootPos = dit ? N - grp : grp;
        const omega = roots[rootPos]!;
        for (let j = 0; j < m2; j++) {
          const i0 = k + j;
          const i1 = i0 + m2;
          const b = values[i1]!;
          const a = values[i0]!;
          if (isDit) {
            const t = field.mul(b, omega); // standard DIT butterfly
            values[i0] = field.add(a, t);
            values[i1] = field.sub(a, t);
          } else {
            // inverted butterflies (inverse direction)
            values[i0] = field.add(b, a);
            values[i1] = field.mul(field.sub(b, a), omega);
          }
        }
      }
    }
    return values;
  };
}
