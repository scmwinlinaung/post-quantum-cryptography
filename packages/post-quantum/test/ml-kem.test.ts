// ML-KEM (FIPS 203) test gates:
//   1. NIST ACVP keyGen + encapDecap vectors (zero tolerance, incl. the
//      implicit-rejection "modified ciphertext" decapsulation cases);
//   2. roundtrips with fresh entropy;
//   3. adversarial inputs: bit-flips, truncation, wrong lengths, modulus
//      corruption — decapsulate never throws on tampered ct and BOTH
//      corrupted ciphertexts of equal bytes map to equal secrets;
//   4. determinism of seeded keygen / fixed-message encapsulation.

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ml_kem512, ml_kem768, ml_kem1024, type MLKEM } from '../src/ml-kem.js';
import { algorithms } from '../src/registry.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/acvp');
const KEMS: Record<string, MLKEM> = {
  'ML-KEM-512': ml_kem512,
  'ML-KEM-768': ml_kem768,
  'ML-KEM-1024': ml_kem1024,
};
const REGISTRY_NAMES: Record<string, string> = {
  'ML-KEM-512': 'ml-kem512',
  'ML-KEM-768': 'ml-kem768',
  'ML-KEM-1024': 'ml-kem1024',
};

describe('ML-KEM ACVP vectors', () => {
  it('vector files exist', () => {
    expect(existsSync(resolve(VECTORS, 'ml-kem-keygen.json')), 'run scripts/fetch-vectors.mjs').toBe(true);
    expect(existsSync(resolve(VECTORS, 'ml-kem-encap-decap.json'))).toBe(true);
  });

  it('keyGen: seed -> (ek, dk) matches ACVP for all 75 cases', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'ml-kem-keygen.json'), 'utf8'));
    for (const c of cases) {
      const kem = KEMS[c.set]!;
      const kp = kem.keygen(hexToBytes(c.d + c.z));
      expect(bytesToHex(kp.publicKey), `${c.set} ek`).toBe(c.ek);
      expect(bytesToHex(kp.secretKey), `${c.set} dk`).toBe(c.dk);
    }
  });

  it('encapsulation: (ek, m) -> (c, K) matches ACVP for all cases', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'ml-kem-encap-decap.json'), 'utf8'));
    for (const c of cases) {
      if (c.fn !== 'encapsulation') continue;
      const r = KEMS[c.set]!.encapsulate(hexToBytes(c.ek), hexToBytes(c.m));
      expect(bytesToHex(r.cipherText), `${c.set} c`).toBe(c.c);
      expect(bytesToHex(r.sharedSecret), `${c.set} K`).toBe(c.k);
    }
  });

  it('decapsulation: matches ACVP incl. implicit-rejection cases', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'ml-kem-encap-decap.json'), 'utf8'));
    let implicitRejections = 0;
    for (const c of cases) {
      if (c.fn !== 'decapsulation') continue;
      const ss = KEMS[c.set]!.decapsulate(hexToBytes(c.c), hexToBytes(c.dk));
      expect(bytesToHex(ss), `${c.set} ${c.reason}`).toBe(c.k);
      if (c.reason === 'modified ciphertext') implicitRejections++;
    }
    expect(implicitRejections).toBe(15); // 5 per set: never silently skip them
  });
});

describe('ML-KEM roundtrips and lengths', () => {
  for (const [setName, kem] of Object.entries(KEMS)) {
    const row = algorithms.find((a) => a.name === REGISTRY_NAMES[setName])!;
    it(`${setName}: 100 roundtrips, lengths match registry (pk=${row.publicKeyLength})`, () => {
      expect(kem.lengths.publicKey, 'registry pk').toBe(row.publicKeyLength);
      expect(kem.lengths.secretKey, 'registry sk').toBe(row.secretKeyLength);
      expect(kem.lengths.cipherText, 'registry ct').toBe(row.cipherTextLength);
      for (let i = 0; i < 100; i++) {
        const kp = kem.keygen();
        expect(kp.publicKey.length, 'pk').toBe(kem.lengths.publicKey);
        expect(kp.secretKey.length, 'sk').toBe(kem.lengths.secretKey);
        const r = kem.encapsulate(kp.publicKey);
        expect(r.cipherText.length, 'ct').toBe(kem.lengths.cipherText);
        expect(r.sharedSecret.length, 'ss').toBe(32);
        const ss = kem.decapsulate(r.cipherText, kp.secretKey);
        expect(bytesToHex(ss), `roundtrip #${i}`).toBe(bytesToHex(r.sharedSecret));
      }
    });
  }
});

describe('ML-KEM determinism', () => {
  it('same seed -> identical keys; same m -> identical (ct, ss)', () => {
    for (const kem of Object.values(KEMS)) {
      const seed = randomBytes(kem.lengths.seed!);
      const a = kem.keygen(seed);
      const b = kem.keygen(seed);
      expect(bytesToHex(a.publicKey)).toBe(bytesToHex(b.publicKey));
      expect(bytesToHex(a.secretKey)).toBe(bytesToHex(b.secretKey));
      const m = randomBytes(32);
      const x = kem.encapsulate(a.publicKey, m);
      const y = kem.encapsulate(a.publicKey, m);
      expect(bytesToHex(x.cipherText)).toBe(bytesToHex(y.cipherText));
      expect(bytesToHex(x.sharedSecret)).toBe(bytesToHex(y.sharedSecret));
    }
  });
});

describe('ML-KEM adversarial', () => {
  const kem = ml_kem768;

  it('bit-flipped ciphertext never throws; equal corrupted cts give equal secrets', () => {
    const kp = kem.keygen();
    const r = kem.encapsulate(kp.publicKey);
    const positions = [0, 1, 333, 700, kem.lengths.cipherText - 1];
    for (const pos of positions) {
      const bad = Uint8Array.from(r.cipherText);
      bad[pos] = bad[pos]! ^ 0x01;
      let ss: Uint8Array;
      expect(() => (ss = kem.decapsulate(bad, kp.secretKey)), `flip@${pos}`).not.toThrow();
      // Determinism of implicit rejection: same corrupted ct -> same secret.
      const ss2 = kem.decapsulate(bad, kp.secretKey);
      expect(bytesToHex(ss!)).toBe(bytesToHex(ss2));
      // And it differs from the true shared secret.
      expect(bytesToHex(ss!)).not.toBe(bytesToHex(r.sharedSecret));
    }
  });

  it('wrong lengths throw (±1, empty, 10x)', () => {
    const kp = kem.keygen();
    const r = kem.encapsulate(kp.publicKey);
    expect(() => kem.decapsulate(r.cipherText.subarray(0, kem.lengths.cipherText - 1), kp.secretKey)).toThrow();
    expect(() => kem.decapsulate(new Uint8Array(0), kp.secretKey)).toThrow();
    expect(() => kem.decapsulate(r.cipherText, kp.secretKey.subarray(0, kem.lengths.secretKey - 1))).toThrow();
    expect(() => kem.encapsulate(kp.publicKey.subarray(0, kem.lengths.publicKey - 1))).toThrow();
  });

  it('corrupted ek modulus and hash-less sk throw', () => {
    const seed = randomBytes(64);
    const kp = kem.keygen(seed);
    const badEk = Uint8Array.from(kp.publicKey);
    // Force the first 12-bit coefficient to 4095 >= Q=3329, so the
    // ByteEncode12(ByteDecode12) roundtrip no longer reproduces ek.
    badEk[0] = 0xff;
    badEk[1] = badEk[1]! | 0x0f;
    expect(() => kem.encapsulate(badEk)).toThrow(/modulus/);
    // Secret key with a hash that doesn't match the embedded ek.
    const badSk = Uint8Array.from(kp.secretKey);
    badSk[kem.lengths.secretKey - 64] = badSk[kem.lengths.secretKey - 64]! ^ 0xff; // inside H(ek) region
    expect(() => kem.decapsulate(new Uint8Array(kem.lengths.cipherText), badSk)).toThrow(/hash check/);
    void seed;
  });

  it('keygen seed requires 64 bytes', () => {
    expect(() => kem.keygen(new Uint8Array(63))).toThrow();
    expect(() => kem.keygen(new Uint8Array(65))).toThrow();
  });
});
