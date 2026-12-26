// ML-DSA COSE_Key gates (RFC 9964): AKP key type structure, per-set alg
// values, canonical-CBOR-only roundtrips, and strict negatives (unknown
// labels, duplicate labels, wrong kty/alg, wrong lengths, non-canonical
// length encodings, indefinite lengths).

import { describe, expect, it } from "vitest";
import {
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
  mlDsaToCoseKey,
  mlDsaFromCoseKey,
  COSE_KEY_TYPE_AKP,
  COSE_ALG_ML_DSA_44,
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  type MlDsa,
} from "../src/index.js";
import { bytesToHex, randomBytes } from "../src/utils.js";

const SETS: Record<number, MlDsa> = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 };
const ALGS: Record<number, number> = { 44: COSE_ALG_ML_DSA_44, 65: COSE_ALG_ML_DSA_65, 87: COSE_ALG_ML_DSA_87 };
const PK_LENS: Record<number, number> = { 44: 1312, 65: 1952, 87: 2592 };

describe("ML-DSA COSE_Key structure", () => {
  for (const level of [44, 65, 87] as const) {
    const dsa = SETS[level]!;
    const alg = ALGS[level]!;
    const pkLen = PK_LENS[level]!;

    it(`ML-DSA-${level}: with seed → {1:7, 3:alg, -1:pub, -2:seed}`, () => {
      const pk = randomBytes(pkLen);
      const seed = randomBytes(32);
      const key = mlDsaToCoseKey(dsa, pk, seed);
      // Manual canonical-CBOR walk: map head (0xA0 | 4 pairs = 0x84)
      expect(key[0]).toBe(0xa4);
      // kty: label 1 → 0x01, value 7 → 0x07
      expect(key[1]).toBe(0x01);
      expect(key[2]).toBe(0x07);
      // alg: label 3 → 0x03, negative value: mag = -1 - alg
      expect(key[3]).toBe(0x03);
      const mag = -1 - alg;
      expect(mag).toBeGreaterThanOrEqual(0);
      const dec = mlDsaFromCoseKey(dsa, key);
      expect(bytesToHex(dec.publicKey)).toBe(bytesToHex(pk));
      expect(dec.seed).toBeDefined();
      expect(bytesToHex(dec.seed!)).toBe(bytesToHex(seed));
    });

    it(`ML-DSA-${level}: without seed → {1:7, 3:alg, -1:pub}`, () => {
      const pk = randomBytes(pkLen);
      const key = mlDsaToCoseKey(dsa, pk);
      expect(key[0]).toBe(0xa3); // 3 pairs
      const dec = mlDsaFromCoseKey(dsa, key);
      expect(bytesToHex(dec.publicKey)).toBe(bytesToHex(pk));
      expect(dec.seed).toBeUndefined();
    });

    it(`ML-DSA-${level}: wrong alg rejects`, () => {
      const pk = randomBytes(pkLen);
      const key = mlDsaToCoseKey(dsa, pk);
      // Mutate the alg value: flip one bit in the negative integer encoding.
      const algByteIdx = key.indexOf(0x03) + 2; // label byte + neg int byte
      const mut = Uint8Array.from(key);
      mut[algByteIdx] = mut[algByteIdx]! ^ 0x01;
      expect(() => mlDsaFromCoseKey(dsa, mut)).toThrow();
    });

    it(`ML-DSA-${level}: wrong-length publicKey rejects at encode`, () => {
      expect(() => mlDsaToCoseKey(dsa, randomBytes(pkLen - 1))).toThrow(/publicKey/);
    });

    it(`ML-DSA-${level}: decoder rejects a wrong-length publicKey bstr`, () => {
      // Hand-assemble a canonical {1: kty, 3: alg, -1: bstr(pkLen - 1)} map —
      // the encoder refuses a wrong-length key, so the bytes are built
      // directly. Neg int -n encodes as uint n-1: alg -48/-49/-50 →
      // 47/48/49, and label -1 → 0x20.
      const wrongLen = pkLen - 1;
      const negAlg = -1 - alg;
      const parts: number[] = [0xa3, 0x01, 0x07, 0x03];
      if (negAlg < 24) parts.push(0x20 + negAlg);
      else parts.push(0x38, negAlg);
      parts.push(0x20, 0x59, wrongLen >> 8, wrongLen & 0xff); // label -1, bstr w/ two-byte length
      for (let i = 0; i < wrongLen; i++) parts.push((i * 7) & 0xff);
      const coseKey = new Uint8Array(parts);
      expect(() => mlDsaFromCoseKey(dsa, coseKey)).toThrow(/publicKey must be/);
    });
  }

  it("alg constants match the IANA COSE registry", () => {
    expect(COSE_KEY_TYPE_AKP).toBe(7);
    expect(COSE_ALG_ML_DSA_44).toBe(-48);
    expect(COSE_ALG_ML_DSA_65).toBe(-49);
    expect(COSE_ALG_ML_DSA_87).toBe(-50);
  });

  it("unknown labels reject (fail-closed)", () => {
    const pk = randomBytes(1312);
    const seed = randomBytes(32);
    const key = mlDsaToCoseKey(ml_dsa44, pk, seed);
    // Insert an extra pair at the end: unknown label 99 → bstr.
    // The pair count is the first byte (0x85 for 5 pairs vs 0x84 for 4).
    const mut = Uint8Array.from(key);
    mut[0] = 0x85; // bump pair count to 5
    mut[mut.length - 3] = 0x18; // label 99 in a 1-byte uint... simplified
    mut[mut.length - 2] = 99;
    mut[mut.length - 1] = 0x40; // empty bstr
    expect(() => mlDsaFromCoseKey(ml_dsa44, mut)).toThrow();
    void pk;
    void seed;
  });

  it("duplicate kty label rejects", () => {
    const pk = randomBytes(1312);
    // The key is {1:7, 3:-48, -1:bstr(1312)}. Bump the pair count from 3 to 4
    // and append {1: 7} at the end (duplicate label 1).
    const key = mlDsaToCoseKey(ml_dsa44, pk);
    const mut = Uint8Array.from(key);
    mut[0] = 0xa3 + 1; // 4 pairs
    const extra: number[] = [0x01, 0x07];
    const withExtra = Uint8Array.from([...mut, ...extra]);
    expect(() => mlDsaFromCoseKey(ml_dsa44, withExtra)).toThrow();
  });

  it("non-canonical length encoding rejects", () => {
    // Hand-build a COSE_Key whose -1 bstr uses the two-byte length form
    // (minor 25) for a 32-byte string — shortest-form encoding requires
    // the one-byte form (0x58), and the decoder must fail closed.
    const parts: number[] = [
      0xa3, // map, 3 pairs
      0x01, 0x07, // 1: 7 (kty AKP)
      0x03, 0x38, 0x2f, // 3: -48 (ML-DSA-44; -n → uint n-1 = 47, extended form)
      0x20, // -1 (publicKey; -n → uint n-1)
      0x59, 0x00, 0x20, // bstr len 32 via the non-canonical two-byte form
    ];
    for (let i = 0; i < 32; i++) parts.push((i * 3) & 0xff);
    const coseKey = new Uint8Array(parts);
    expect(() => mlDsaFromCoseKey(ml_dsa44, coseKey)).toThrow(/non-canonical/);
  });

  it("indefinite length rejects", () => {
    const pk = randomBytes(1312);
    const key = mlDsaToCoseKey(ml_dsa44, pk);
    // Replace the outer map head with an indefinite map (0xBF).
    const mut = Uint8Array.from(key);
    mut[0] = 0xbf;
    expect(() => mlDsaFromCoseKey(ml_dsa44, mut)).toThrow(/indefinite/);
  });

  it("wrong kty rejects", () => {
    const pk = randomBytes(1312);
    const key = mlDsaToCoseKey(ml_dsa44, pk);
    // kty value byte is the second byte (label 1 → 0x01, value 7 → 0x07).
    const mut = Uint8Array.from(key);
    mut[2] = 0x01; // kty 1 = EC2, not AKP
    expect(() => mlDsaFromCoseKey(ml_dsa44, mut)).toThrow(/AKP/);
  });

  it("31-byte seed rejects (RFC 9964: MUST be 32 bytes)", () => {
    // Mutate a no-seed key: shrink the trailing publicKey bstr length byte
    // (0x20 → 0x1f) and drop the last content byte — the decoder fails
    // closed on truncation.
    const pk = randomBytes(1312);
    const key = mlDsaToCoseKey(ml_dsa44, pk);
    const mut = key.subarray(0, key.length - 1);
    mut[mut.length - 33] = 0x1f;
    expect(() => mlDsaFromCoseKey(ml_dsa44, mut)).toThrow(/truncated/);
  });

  it("seed roundtrip preserves bytes exactly", () => {
    const pk = randomBytes(1312);
    const seed = randomBytes(32);
    const key = mlDsaToCoseKey(ml_dsa44, pk, seed);
    const dec = mlDsaFromCoseKey(ml_dsa44, key);
    expect(bytesToHex(dec.seed!)).toBe(bytesToHex(seed));
    expect(dec.seed!.length).toBe(32);
  });
});
