// CG hybrid KEM gates (MLKEM768-P256 / MLKEM1024-P384,
// draft-irtf-cfrg-concrete-hybrid-kems) — the same four gates as X-Wing:
//   1. official draft Appendix-A vectors (10 cases per instance: keygen from
//      seed, encapsulate with fixed randomness, decapsulate);
//   2. roundtrips with fresh entropy;
//   3. adversarial: an invalid curve-side ciphertext point THROWS, a tampered
//      ML-KEM half implicitly rejects deterministically, wrong lengths throw;
//   4. determinism: same root seed -> identical keys; sk IS the seed.

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ml_kem1024_p384, ml_kem768_p256 } from '../src/hybrid.js';
import type { KEM } from '../src/ml-kem.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/hybrids');

const SETS: { kem: KEM; file: string; label: string; mlkemPk: number; mlkemCt: number }[] = [
  { kem: ml_kem768_p256, file: 'mlkem768-p256.json', label: 'MLKEM768-P256', mlkemPk: 1184, mlkemCt: 1088 },
  { kem: ml_kem1024_p384, file: 'mlkem1024-p384.json', label: 'MLKEM1024-P384', mlkemPk: 1568, mlkemCt: 1568 },
];

for (const { kem, file, label, mlkemCt, mlkemPk } of SETS) {
  describe(`${label} vectors`, () => {
    it('vector file exists', () => {
      expect(existsSync(resolve(VECTORS, file)), 'run scripts/fetch-vectors.mjs').toBe(true);
    });

    it(`draft Appendix-A vectors (${file}) pass end-to-end`, () => {
      const cases = JSON.parse(readFileSync(resolve(VECTORS, file), 'utf8'));
      expect(cases.length).toBe(10);
      for (const c of cases) {
        const kp = kem.keygen(hexToBytes(c.seed));
        expect(bytesToHex(kp.publicKey), 'pk').toBe(c.pk);
        expect(bytesToHex(kp.secretKey), 'sk (root seed)').toBe(c.sk);
        const enc = kem.encapsulate(kp.publicKey, hexToBytes(c.randomness));
        expect(bytesToHex(enc.cipherText), 'ct').toBe(c.ct);
        expect(bytesToHex(enc.sharedSecret), 'ss').toBe(c.ss);
        const dec = kem.decapsulate(enc.cipherText, kp.secretKey);
        expect(bytesToHex(dec), 'decapsulated ss').toBe(c.ss);
      }
    });
  });

  describe(`${label} roundtrips and structure`, () => {
    it('25 roundtrips with fresh entropy; lengths match spec', () => {
      const L = kem.lengths;
      for (let i = 0; i < 25; i++) {
        const kp = kem.keygen();
        expect(kp.publicKey.length).toBe(L.publicKey);
        expect(kp.secretKey.length).toBe(L.secretKey); // 32-byte root seed
        const r = kem.encapsulate(kp.publicKey);
        expect(r.cipherText.length).toBe(L.cipherText);
        expect(r.sharedSecret.length).toBe(L.sharedSecret);
        const ss = kem.decapsulate(r.cipherText, kp.secretKey);
        expect(bytesToHex(ss), `roundtrip #${i}`).toBe(bytesToHex(r.sharedSecret));
      }
    });

    it('getPublicKey(secretKey) re-derives the same public key', () => {
      const kp = kem.keygen();
      expect(bytesToHex(kem.getPublicKey!(kp.secretKey))).toBe(bytesToHex(kp.publicKey));
    });
  });

  describe(`${label} adversarial`, () => {
    it('invalid curve-side ciphertext point throws', () => {
      const kp = kem.keygen();
      const r = kem.encapsulate(kp.publicKey);
      // Off-curve point in the curve-ct half (its two halves' bytes XORed so
      // it stays in range but fails y^2 = x^3 - 3x + b).
      const bad = Uint8Array.from(r.cipherText);
      const half = bad.subarray(mlkemCt);
      const pointLen = (half.length - 1) / 2;
      for (let i = 0; i < pointLen; i++) {
        half[1 + i] = half[1 + i]! ^ half[1 + pointLen + i]!;
      }
      expect(() => kem.decapsulate(bad, kp.secretKey)).toThrow();
      // Wrong SEC 1 prefix in the curve half also throws.
      const badPrefix = Uint8Array.from(r.cipherText);
      badPrefix[mlkemCt] = 0x03;
      expect(() => kem.decapsulate(badPrefix, kp.secretKey)).toThrow();
    });

    it('tampered ML-KEM half implicitly rejects deterministically', () => {
      const kp = kem.keygen();
      const r = kem.encapsulate(kp.publicKey);
      const bad = Uint8Array.from(r.cipherText);
      bad[5] = bad[5]! ^ 0x08; // inside ctMLKEM half
      let ss: Uint8Array | undefined;
      expect(() => (ss = kem.decapsulate(bad, kp.secretKey)), 'ml-kem half never throws').not.toThrow();
      const ss2 = kem.decapsulate(bad, kp.secretKey);
      expect(bytesToHex(ss!)).toBe(bytesToHex(ss2)); // deterministic rejection
      expect(bytesToHex(ss!)).not.toBe(bytesToHex(r.sharedSecret));
    });

    it('tampered ML-KEM PUBLIC key (encapsulate side) still completes', () => {
      // Encapsulation binds the peer pk through the combiner only for the
      // curve half; the ML-KEM half binds it internally. A corrupted
      // ML-KEM pk half must NOT throw in encapsulate — ML-KEM derives a
      // deterministic (wrong-peer) shared secret from it.
      const kp = kem.keygen();
      const bad = Uint8Array.from(kp.publicKey);
      bad[3] = bad[3]! ^ 0x01; // inside ekMLKEM half
      const r = kem.encapsulate(bad);
      expect(r.cipherText.length).toBe(kem.lengths.cipherText);
    });

    it('wrong lengths throw', () => {
      const kp = kem.keygen();
      const r = kem.encapsulate(kp.publicKey);
      const L = kem.lengths;
      expect(() => kem.decapsulate(r.cipherText.subarray(0, L.cipherText - 1), kp.secretKey)).toThrow();
      expect(() => kem.decapsulate(r.cipherText, kp.secretKey.subarray(0, 31))).toThrow();
      expect(() => kem.keygen(new Uint8Array(31))).toThrow();
      expect(() => kem.encapsulate(kp.publicKey.subarray(0, L.publicKey - 1))).toThrow();
      expect(() => kem.encapsulate(kp.publicKey, new Uint8Array(L.msgRand! - 1))).toThrow();
      expect(L.seed).toBe(32);
      expect(L.publicKey).toBe(mlkemPk + (L.cipherText - mlkemCt));
    });
  });

  describe(`${label} determinism`, () => {
    it('same root seed -> identical keys', () => {
      const seed = randomBytes(32);
      const a = kem.keygen(seed);
      const b = kem.keygen(seed);
      expect(bytesToHex(a.publicKey)).toBe(bytesToHex(b.publicKey));
      expect(bytesToHex(a.secretKey)).toBe(bytesToHex(b.secretKey));
    });
  });
}
