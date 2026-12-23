// ML-KEM: Module-Lattice-based Key Encapsulation Mechanism (FIPS 203),
// a.k.a. CRYSTALS-Kyber.
//
// Unlike ECDH, decapsulation NEVER throws on a wrong ciphertext: it returns
// an implicit-rejection shared secret (FIPS 203 Algorithms 18/21) — the
// CCA-security property applications should rely on.
//
// Ported from ml-kem.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller).

import { sha3_256, sha3_512, shake256 } from './hash.js';
import { genCrystals, type XOF, XOF128 } from './_crystals.js';
import {
  abytes,
  bytesCoder,
  bytesEqual,
  cleanBytes,
  type CoefCoder,
  randomBytes,
  splitCoder,
  vecCoder,
} from './utils.js';

const N = 256; // polynomial size
const Q = 3329; // 13*2^8 + 1
const F = 3303; // 128^-1 mod q
const ROOT_OF_UNITY = 17; // primitive 256th root of unity mod Q

// Shared CRYSTALS helper: Kyber mode, 7-bit bit-reversal, Uint16Array polys.
const crystals = genCrystals({
  N,
  Q,
  F,
  ROOT_OF_UNITY,
  newPoly: (n: number) => new Uint16Array(n),
  brvBits: 7,
  isKyber: true,
});

/** Public ML-KEM parameter-set description (FIPS 203 Table 2). */
export type KEMParam = {
  N: number;
  /** Module rank. */
  K: number;
  Q: number;
  /** CBD parameter for secret-key noise. */
  ETA1: number;
  /** CBD parameter for error noise. */
  ETA2: number;
  /** Compression width for the u vector. */
  du: number;
  /** Compression width for the v polynomial. */
  dv: number;
};

/** Built-in parameter presets for `ml_kem512` / `ml_kem768` / `ml_kem1024`. */
export const PARAMS: Record<string, KEMParam> = Object.freeze({
  512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4 }),
  768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4 }),
  1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5 }),
});

// FIPS 203 compress/decompress. d=12 is ByteEncode12 (not lossy); ByteDecode12
// reduces mod q so the encapsulate() modulus check actually rejects malformed
// coefficients like 4095.
const compress = (d: number): CoefCoder => {
  if (d >= 12) return { encode: (i: number) => i, decode: (i: number) => (i >= Q ? i - Q : i) };
  const a = 2 ** (d - 1);
  return {
    encode: (i: number) => ((i << d) + Q / 2) / Q,
    decode: (i: number) => (i * Q + a) >>> d,
  };
};

// Raw ByteEncode_d / ByteDecode_d: identity coefficient coders (with the d=12
// mod-q reduction).
const byteCoder = (d: number) =>
  crystals.bitsCoder(
    d,
    d === 12
      ? { encode: (i: number) => i, decode: (i: number) => (i >= Q ? i - Q : i) }
      : { encode: (i: number) => i, decode: (i: number) => i }
  );

// Encoding and compression merged (same d param); d=12 is plain ByteEncode12.
const polyCoder = (d: number) => (d === 12 ? byteCoder(12) : crystals.bitsCoder(d, compress(d)));

type Poly = Uint16Array<ArrayBuffer>;

// Coefficients always stay reduced in [0, Q) here, so one conditional
// correction replaces the generic mod().
function polyAdd(a: Poly, b: Poly): void {
  for (let i = 0; i < N; i++) {
    const r = a[i]! + b[i]!;
    a[i] = r >= Q ? r - Q : r;
  }
}
function polySub(a: Poly, b: Poly): void {
  for (let i = 0; i < N; i++) {
    const r = a[i]! - b[i]!;
    a[i] = r < 0 ? r + Q : r;
  }
}

// FIPS 203: product of degree-one polys w.r.t. the quadratic modulus.
// Reduce a1*b1 before multiplying by zeta so every intermediate stays int32.
function BaseCaseMultiply(a0: number, a1: number, b0: number, b1: number, zeta: number) {
  const c0 = crystals.mod(crystals.mod(a1 * b1) * zeta + a0 * b0);
  const c1 = crystals.mod(a0 * b1 + a1 * b0);
  return { c0, c1 };
}

// FIPS 203: product of two NTT-form polynomials, in place on `f`.
function MultiplyNTTs(f: Poly, g: Poly): Poly {
  for (let i = 0; i < N / 2; i++) {
    let z = crystals.nttZetas[64 + (i >> 1)]!;
    if (i & 1) z = -z;
    const { c0, c1 } = BaseCaseMultiply(f[2 * i]!, f[2 * i + 1]!, g[2 * i]!, g[2 * i + 1]!, z);
    f[2 * i] = c0;
    f[2 * i + 1] = c1;
  }
  return f;
}

type PRF = (l: number, key: Uint8Array, nonce: number) => Uint8Array;
type XofGet = ReturnType<ReturnType<XOF>['get']>;

// FIPS 203 Algorithm 7: rejection-sample a uniform poly in NTT form. The
// reader must bind the seed||j||i bytes and return 3-divisible blocks.
function SampleNTT(xof: XofGet): Poly {
  const r: Poly = new Uint16Array(N);
  for (let j = 0; j < N; ) {
    const b = xof();
    if (b.length % 3) throw new Error('SampleNTT: unaligned block');
    for (let i = 0; j < N && i + 3 <= b.length; i += 3) {
      const d1 = ((b[i]! >> 0) | (b[i + 1]! << 8)) & 0xfff;
      const d2 = ((b[i + 1]! >> 4) | (b[i + 2]! << 4)) & 0xfff;
      if (d1 < Q) r[j++] = d1;
      if (j < N && d2 < Q) r[j++] = d2;
    }
  }
  return r;
}

// FIPS 203 Algorithm 8: centered binomial distribution. `buf` holds the PRF
// output of exactly 64*eta bytes, consumed little-endian bit by bit.
const sampleCBDBytes = (buf: Uint8Array, eta: number): Poly => {
  const r: Poly = new Uint16Array(N);
  let len = 0;
  for (let i = 0, p = 0, bb = 0, t0 = 0; i < buf.length; i++) {
    let b = buf[i]!;
    for (let j = 0; j < 8; j++) {
      bb += b & 1;
      b >>= 1;
      len += 1;
      if (len === eta) {
        t0 = bb;
        bb = 0;
      } else if (len === 2 * eta) {
        r[p++] = crystals.mod(t0 - bb);
        bb = 0;
        len = 0;
      }
    }
  }
  if (len) throw new Error(`sampleCBD: leftover bits: ${len}`);
  return r;
};

function sampleCBD(PRF: PRF, seed: Uint8Array, nonce: number, eta: number): Poly {
  return sampleCBDBytes(PRF((eta * N) / 4, seed, nonce), eta);
}

// ---- K-PKE (FIPS 203 Algorithms 13-15) -------------------------------------

type KyberOpts = KEMParam & {
  HASH256: typeof sha3_256;
  HASH512: typeof sha3_512;
  KDF: typeof shake256;
  XOF: XOF;
  PRF: PRF;
};

const genKPKE = (opts: KyberOpts) => {
  const { K, PRF, XOF, ETA1, ETA2, du, dv } = opts;
  const poly1 = polyCoder(1);
  const polyV = polyCoder(dv);
  const polyU = polyCoder(du);
  const publicCoder = splitCoder('publicKey', vecCoder(polyCoder(12), K), bytesCoder(32));
  const secretCoder = vecCoder(polyCoder(12), K);
  const cipherCoder = splitCoder('ciphertext', vecCoder(polyU, K), polyV);
  const seedCoder = splitCoder('seed', bytesCoder(32), bytesCoder(32));
  // Algorithm 14 core, after ek parsing. `tHat` and every poly returned by
  // getA(i, j) are treated as disposable scratch (mutated in place).
  const encryptCore = (
    tHat: Poly[],
    getA: (i: number, j: number) => Poly,
    msg: Uint8Array,
    seed: Uint8Array
  ): Uint8Array => {
    const rHat: Poly[] = [];
    for (let i = 0; i < K; i++) rHat.push(crystals.NTT.encode(sampleCBD(PRF, seed, i, ETA1)));
    const tmp2 = new Uint16Array(N);
    const u: Poly[] = [];
    for (let i = 0; i < K; i++) {
      const e1 = sampleCBD(PRF, seed, K + i, ETA2);
      const tmp = new Uint16Array(N);
      for (let j = 0; j < K; j++) {
        const aij = getA(i, j); // A[j][i], transposed access
        polyAdd(tmp, MultiplyNTTs(aij, rHat[j]!)); // tmp += aij * rHat[j]
      }
      polyAdd(e1, crystals.NTT.decode(tmp)); // e1 += tmp
      u.push(e1);
      polyAdd(tmp2, MultiplyNTTs(tHat[i]!, rHat[i]!)); // tmp2 += tHat[i] * rHat[i]
      cleanBytes(tmp);
    }
    const e2 = sampleCBD(PRF, seed, 2 * K, ETA2);
    polyAdd(e2, crystals.NTT.decode(tmp2)); // e2 += tmp2
    const v = poly1.decode(msg); // plaintext m -> polynomial
    polyAdd(v, e2); // v += e2
    cleanBytes(tHat, rHat, tmp2, e2);
    return cipherCoder.encode([u, v]);
  };
  return {
    secretCoder,
    lengths: {
      secretKey: secretCoder.bytesLen,
      publicKey: publicCoder.bytesLen,
      cipherText: cipherCoder.bytesLen,
    },
    keygen: (seed: Uint8Array) => {
      abytes(seed, 32, 'seed');
      const seedDst = new Uint8Array(33);
      seedDst.set(seed);
      // Algorithm 13 appends the parameter-set byte k before G(d || k), so
      // the same seed under different sets yields unrelated keys.
      seedDst[32] = K;
      const seedHash = opts.HASH512(seedDst);
      const [rho, sigma] = seedCoder.decode(seedHash) as [Uint8Array, Uint8Array];
      const sHat: Poly[] = [];
      const tHat: Poly[] = [];
      for (let i = 0; i < K; i++) sHat.push(crystals.NTT.encode(sampleCBD(PRF, sigma, i, ETA1)));
      const x = XOF(rho);
      for (let i = 0; i < K; i++) {
        const e = crystals.NTT.encode(sampleCBD(PRF, sigma, K + i, ETA1));
        for (let j = 0; j < K; j++) {
          const aji = SampleNTT(x.get(j, i)); // A[i][j], transposed access
          polyAdd(e, MultiplyNTTs(aji, sHat[j]!));
        }
        tHat.push(e); // t <- A o s + e
      }
      x.clean();
      const res = {
        publicKey: publicCoder.encode([tHat, rho]),
        secretKey: secretCoder.encode(sHat),
      };
      cleanBytes(rho, sigma, sHat, tHat, seedDst, seedHash);
      return res;
    },
    encrypt: (publicKey: Uint8Array, msg: Uint8Array, seed: Uint8Array): Uint8Array => {
      const [tHat, rho] = publicCoder.decode(publicKey) as [Poly[], Uint8Array];
      const x = XOF(rho);
      const res = encryptCore(tHat, (i, j) => SampleNTT(x.get(i, j)), msg, seed);
      x.clean();
      return res;
    },
    decrypt: (cipherText: Uint8Array, privateKey: Uint8Array): Uint8Array => {
      const [u, v] = cipherCoder.decode(cipherText) as [Poly[], Poly];
      const sk = secretCoder.decode(privateKey) as Poly[]; // s <- ByteDecode_12(dkPKE)
      const tmp = new Uint16Array(N);
      for (let i = 0; i < K; i++) polyAdd(tmp, MultiplyNTTs(sk[i]!, crystals.NTT.encode(u[i]!)));
      polySub(v, crystals.NTT.decode(tmp)); // w = v' - tmp
      const res = poly1.encode(v);
      cleanBytes(tmp, sk, u, v);
      return res;
    },
  };
};

/** The KEM interface shared by ML-KEM instances and hybrid presets. */
export type KEM = {
  info?: { type: string };
  lengths: {
    seed?: number;
    msg?: number;
    msgRand?: number;
    publicKey: number;
    secretKey: number;
    cipherText: number;
    sharedSecret?: number;
  };
  keygen: (seed?: Uint8Array) => { publicKey: Uint8Array; secretKey: Uint8Array };
  getPublicKey?: (secretKey: Uint8Array) => Uint8Array;
  encapsulate: (
    publicKey: Uint8Array,
    msg?: Uint8Array
  ) => { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array) => Uint8Array;
};

/** ML-KEM instance type: KEM surface with concrete lengths. */
export type MLKEM = KEM & {
  lengths: {
    seed: number;
    msg: number;
    msgRand: number;
    publicKey: number;
    secretKey: number;
    cipherText: number;
    sharedSecret: number;
  };
};

/**
 * Public ML-KEM wrapper over K-PKE. `keygen(seed)` / `encapsulate(pk, msg)`
 * are the deterministic test hooks for Algorithms 16-17; the optional `msg`
 * is the 32-byte randomness m — the shared-secret preimage, NOT a plaintext.
 * decapsulate() follows the Algorithms 18/21 implicit-reject structure:
 * re-encrypt, compare, return Khat on match or Kbar on mismatch.
 */
function createKyber(opts: KyberOpts): MLKEM {
  const KPKE = genKPKE(opts);
  const { HASH256, HASH512, KDF } = opts;
  const { secretCoder: KPKESecretCoder, lengths } = KPKE;
  // The composite secret key stores dkPKE as an opaque byte slice; noble
  // composes it from byte lengths, not the polynomial vector coder.
  const secretCoder = splitCoder(
    'secretKey',
    bytesCoder(lengths.secretKey),
    bytesCoder(lengths.publicKey),
    bytesCoder(32),
    bytesCoder(32)
  );
  const msgLen = 32;
  const seedLen = 64;
  // FIPS 203 §7.3 modulus check: ek == ByteEncode12(ByteDecode12(ek)).
  const validateModulus = (publicKey: Uint8Array, fn: string) => {
    const eke = publicKey.subarray(0, 384 * opts.K);
    // decode never mutates its input and encode allocates fresh — no copy
    // needed (matches the Dart twin, which decodes a view directly).
    const ek = KPKESecretCoder.encode(KPKESecretCoder.decode(eke));
    const ok = bytesEqual(ek, eke);
    cleanBytes(ek);
    if (!ok) throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
  };
  const kemLengths = Object.freeze({
    ...lengths,
    seed: seedLen,
    msg: msgLen,
    msgRand: msgLen,
    secretKey: secretCoder.bytesLen,
    sharedSecret: 32,
  });
  return Object.freeze({
    info: Object.freeze({ type: 'ml-kem' }),
    lengths: kemLengths,
    keygen: (seed?: Uint8Array) => {
      const s = seed === undefined ? randomBytes(seedLen) : seed;
      abytes(s, seedLen, 'seed');
      const keys = KPKE.keygen(s.subarray(0, 32));
      const publicKey = keys.publicKey;
      const publicKeyHash = HASH256(publicKey);
      // secretKey = dkPKE || ek || H(ek) || z
      const secretKey = secretCoder.encode([
        keys.secretKey,
        publicKey,
        publicKeyHash,
        s.subarray(32),
      ]);
      cleanBytes(keys.secretKey, publicKeyHash);
      return { publicKey, secretKey };
    },
    getPublicKey: (secretKey: Uint8Array): Uint8Array => {
      abytes(secretKey, secretCoder.bytesLen, 'secretKey');
      const [, publicKey, ,] = secretCoder.decode(secretKey);
      return publicKey as Uint8Array;
    },
    encapsulate: (publicKey: Uint8Array, msg?: Uint8Array) => {
      const m = msg === undefined ? randomBytes(msgLen) : msg;
      abytes(publicKey, lengths.publicKey, 'publicKey');
      abytes(m, msgLen, 'message');
      validateModulus(publicKey, 'encapsulate');
      // kr = G(m || H(ek)); r = kr[32:64], K = kr[0:32]
      const publicKeyHash = HASH256(publicKey);
      const kr = HASH512.create().update(m).update(publicKeyHash).digest();
      cleanBytes(publicKeyHash);
      const cipherText = KPKE.encrypt(publicKey, m, kr.subarray(32, 64));
      const sharedSecret = Uint8Array.from(kr.subarray(0, 32));
      cleanBytes(kr.subarray(32));
      return { cipherText, sharedSecret };
    },
    decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array => {
      abytes(secretKey, secretCoder.bytesLen, 'secretKey');
      abytes(cipherText, lengths.cipherText, 'cipherText');
      // test = H(ek) must equal the stored hash (dk[384k : 768k+32] IS ek).
      const k768 = secretCoder.bytesLen - 96;
      const start = k768 + 32;
      const dkPKE = k768 / 2;
      const test = HASH256(secretKey.subarray(dkPKE, start));
      if (!bytesEqual(test, secretKey.subarray(start, start + 32))) {
        throw new Error('invalid secretKey: hash check failed');
      }
      cleanBytes(test);
      const [sk, publicKey, publicKeyHash, z] = secretCoder.decode(secretKey);
      const msg = KPKE.decrypt(cipherText, sk as Uint8Array);
      // kr = G(m || H(ek)); Khat = kr[0:32], r = kr[32:64]
      const kr = HASH512.create()
        .update(msg)
        .update(publicKeyHash as Uint8Array)
        .digest();
      const Khat = Uint8Array.from(kr.subarray(0, 32));
      // re-encrypt using the derived randomness
      const cipherText2 = KPKE.encrypt(publicKey as Uint8Array, msg, kr.subarray(32, 64));
      // if ciphertexts do not match, "implicitly reject"
      const isValid = bytesEqual(cipherText, cipherText2);
      const Kbar = KDF.create({ dkLen: 32 })
        .update(z as Uint8Array)
        .update(cipherText)
        .digest();
      cleanBytes(msg, cipherText2, kr.subarray(32), !isValid ? Khat : Kbar);
      return isValid ? Khat : Kbar;
    },
  });
}

// FIPS 203 PRF_eta: SHAKE256(key || [nonce], dkLen). The single-byte nonce
// rides in reusable scratch — PRF runs O(K) times per keygen/encapsulate.
const PRF_NONCE = new Uint8Array(1);
function shakePRF(dkLen: number, key: Uint8Array, nonce: number): Uint8Array {
  PRF_NONCE[0] = nonce;
  return shake256
    .create({ dkLen })
    .update(key)
    .update(PRF_NONCE)
    .digest();
}

// Fixed ML-KEM hash/XOF bindings (HASH256 = H, HASH512 = G, KDF = J).
const opts = {
  HASH256: sha3_256,
  HASH512: sha3_512,
  KDF: shake256,
  XOF: XOF128,
  PRF: shakePRF,
};
const mk = (params: KEMParam) => createKyber({ ...opts, ...params });

/** ML-KEM-512: k=2, η1=3, η2=2, du=10, dv=4; sizes 800/1632/768/32. */
export const ml_kem512: MLKEM = mk(PARAMS[512]!);
/** ML-KEM-768: k=3, η1=2, η2=2, du=10, dv=4; sizes 1184/2400/1088/32. */
export const ml_kem768: MLKEM = mk(PARAMS[768]!);
/** ML-KEM-1024: k=4, η1=2, η2=2, du=11, dv=5; sizes 1568/3168/1568/32. */
export const ml_kem1024: MLKEM = mk(PARAMS[1024]!);
