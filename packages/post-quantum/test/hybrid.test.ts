// X-Wing (ML-KEM-768 + X25519 hybrid KEM) test gates:
//   1. noble draft vectors (keygen from seed, encapsulate with fixed
//      randomness, decapsulate);
//   2. roundtrips with fresh entropy;
//   3. adversarial: low-order X25519 ciphertext points THROW (unlike
//      ML-KEM), tampered ML-KEM ciphertext half implicitly rejects
//      deterministically, wrong lengths throw;
//   4. determinism: same root seed -> identical keys; sk IS the seed.

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ml_kem768_x25519 } from '../src/hybrid.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/hybrids');

describe('X-Wing vectors', () => {
  it('vector file exists', () => {
    expect(existsSync(resolve(VECTORS, 'mlkem768-x25519.json')), 'run scripts/fetch-vectors.mjs').toBe(true);
  });

  it('noble MLKEM768X25519 vectors (10 cases) pass end-to-end', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'mlkem768-x25519.json'), 'utf8'));
    for (const c of cases) {
      const kp = ml_kem768_x25519.keygen(hexToBytes(c.seed));
      expect(bytesToHex(kp.publicKey), 'pk').toBe(c.pk);
      expect(bytesToHex(kp.secretKey), 'sk (root seed)').toBe(c.sk);
      const enc = ml_kem768_x25519.encapsulate(kp.publicKey, hexToBytes(c.randomness));
      expect(bytesToHex(enc.cipherText), 'ct').toBe(c.ct);
      expect(bytesToHex(enc.sharedSecret), 'ss').toBe(c.ss);
      const dec = ml_kem768_x25519.decapsulate(enc.cipherText, kp.secretKey);
      expect(bytesToHex(dec), 'decapsulated ss').toBe(c.ss);
    }
  });
});

describe('X-Wing roundtrips and structure', () => {
  it('50 roundtrips with fresh entropy; lengths match spec', () => {
    const L = ml_kem768_x25519.lengths;
    for (let i = 0; i < 50; i++) {
      const kp = ml_kem768_x25519.keygen();
      expect(kp.publicKey.length).toBe(L.publicKey);
      expect(kp.secretKey.length).toBe(L.secretKey); // 32-byte root seed
      const r = ml_kem768_x25519.encapsulate(kp.publicKey);
      expect(r.cipherText.length).toBe(L.cipherText);
      expect(r.sharedSecret.length).toBe(L.sharedSecret);
      const ss = ml_kem768_x25519.decapsulate(r.cipherText, kp.secretKey);
      expect(bytesToHex(ss), `roundtrip #${i}`).toBe(bytesToHex(r.sharedSecret));
    }
  });

  it('getPublicKey(secretKey) re-derives the same public key', () => {
    const kp = ml_kem768_x25519.keygen();
    expect(bytesToHex(ml_kem768_x25519.getPublicKey!(kp.secretKey))).toBe(bytesToHex(kp.publicKey));
  });
});

describe('X-Wing adversarial', () => {
  const kem = ml_kem768_x25519;

  it('low-order X25519 ciphertext point throws (KEM combiner requirement)', () => {
    const kp = kem.keygen();
    const r = kem.encapsulate(kp.publicKey);
    // Little-endian encodings: u=0, u=1, u=P-1 (P=2^255-19 -> LE 'ec ff..7f').
    const points = [
      '00'.repeat(32),
      `01${'00'.repeat(31)}`,
      `ec${'ff'.repeat(30)}7f`,
    ];
    for (const point of points) {
      const bad = Uint8Array.from(r.cipherText);
      bad.set(hexToBytes(point), 1088); // ctX25519 half
      expect(() => kem.decapsulate(bad, kp.secretKey), `point ${point.slice(0, 8)}...`).toThrow();
    }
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

  it('wrong lengths throw', () => {
    const kp = kem.keygen();
    const r = kem.encapsulate(kp.publicKey);
    expect(() => kem.decapsulate(r.cipherText.subarray(0, 1119), kp.secretKey)).toThrow();
    expect(() => kem.decapsulate(r.cipherText, kp.secretKey.subarray(0, 31))).toThrow();
    expect(() => kem.keygen(new Uint8Array(31))).toThrow();
    expect(() => kem.encapsulate(kp.publicKey.subarray(0, 1215))).toThrow();
    expect(() => kem.encapsulate(kp.publicKey, new Uint8Array(63))).toThrow();
  });
});

describe('X-Wing determinism', () => {
  it('same root seed -> identical keys', () => {
    const seed = randomBytes(32);
    const a = ml_kem768_x25519.keygen(seed);
    const b = ml_kem768_x25519.keygen(seed);
    expect(bytesToHex(a.publicKey)).toBe(bytesToHex(b.publicKey));
    expect(bytesToHex(a.secretKey)).toBe(bytesToHex(b.secretKey));
  });
});
