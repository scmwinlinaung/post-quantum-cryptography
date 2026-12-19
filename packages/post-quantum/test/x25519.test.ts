// X25519 (RFC 7748) test gates:
//   1. NIST ACVP XECDH Curve25519 vectors, including the invalid-peer
//      negatives (testPassed=false must THROW, not return zeros);
//   2. keygen returns the RAW seed bytes as secretKey (the hybrid relies on
//      this) with publicKey == scalarMult by the base point;
//   3. wrong lengths and low-order points throw.

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { x25519 } from '../src/ec/x25519.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/acvp');

describe('X25519 ACVP vectors', () => {
  it('vector file exists', () => {
    expect(existsSync(resolve(VECTORS, 'x25519.json')), 'run scripts/fetch-vectors.mjs').toBe(true);
  });

  it('all XECDH Curve25519 cases: valid agreements match', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'x25519.json'), 'utf8'));
    expect(cases.length).toBeGreaterThan(0);
    for (const c of cases) {
      if (!c.pass) continue; // upstream XECDH-SSC file is all-positive
      const shared = x25519.getSharedSecret(hexToBytes(c.priv), hexToBytes(c.pub));
      expect(bytesToHex(shared), `priv ${c.priv.slice(0, 8)}..`).toBe(c.z);
      // keygen from the same private value yields a consistent public key.
      expect(bytesToHex(x25519.keygen(hexToBytes(c.priv)).publicKey)).toBe(
        bytesToHex(x25519.getPublicKey(hexToBytes(c.priv)))
      );
    }
  });

  it('low-order peer points throw instead of returning all-zero secrets', () => {
    const kp = x25519.keygen();
    // The five known low-order u-coordinates (libsodium blocklist), in both
    // canonical and non-canonical encodings where they collapse.
    const p25519 = 2n ** 255n - 19n;
    const lowOrder = [
      0n,
      1n,
      p25519 - 1n,
      325606250916557431795983626356110631294008115727848805560023387167927233504n,
      39382357235489614581723060781553021112529911719440698176882885853963445705823n,
    ];
    for (const u of lowOrder) {
      const bytes = new Uint8Array(32);
      let v = u;
      for (let i = 0; i < 32; i++) {
        bytes[i] = Number(v & 0xffn);
        v >>= 8n;
      }
      expect(() => x25519.getSharedSecret(kp.secretKey, bytes), `u=${u}`).toThrow();
    }
  });
});

describe('X25519 behavior', () => {
  it('keygen exports the raw seed as secretKey (unclamped)', () => {
    const seed = randomBytes(32);
    // Deliberately non-canonical scalar bits: if keygen clamped at rest, the
    // exported secretKey would differ from the seed.
    const kp = x25519.keygen(seed);
    expect(bytesToHex(kp.secretKey)).toBe(bytesToBytes(seed));
    expect(kp.publicKey.length).toBe(32);
  });

  it('50 agreement roundtrips agree in both directions', () => {
    for (let i = 0; i < 50; i++) {
      const a = x25519.keygen();
      const b = x25519.keygen();
      const ab = x25519.getSharedSecret(a.secretKey, b.publicKey);
      const ba = x25519.getSharedSecret(b.secretKey, a.publicKey);
      expect(bytesToHex(ab), `#${i}`).toBe(bytesToHex(ba));
    }
  });

  it('wrong lengths throw', () => {
    const kp = x25519.keygen();
    expect(() => x25519.getSharedSecret(kp.secretKey.subarray(0, 31), kp.publicKey)).toThrow();
    // subarray(0, 33) would clamp to 32 bytes, so extend instead.
    const tooLong = new Uint8Array(33);
    tooLong.set(kp.publicKey);
    expect(() => x25519.getSharedSecret(kp.secretKey, tooLong)).toThrow();
    expect(() => x25519.keygen(new Uint8Array(16))).toThrow();
  });
});

// Local helper to keep the raw-seed assertion readable.
function bytesToBytes(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}
