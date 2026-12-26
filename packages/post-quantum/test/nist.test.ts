// NIST P-256 / P-384 nominal-group gates (the classical side of the CG
// hybrids, draft-irtf-cfrg-concrete-hybrid-kems):
//   1. Wycheproof ECDH vectors: every `valid` case must reproduce the shared
//      X coordinate; every `invalid` case must throw. The single
//      `acceptable` case per curve is a COMPRESSED public key — our API is
//      uncompressed-SEC-1-only by construction (the CG drafts never produce
//      compressed points), so it must throw too;
//   2. node:crypto differential on random keys (dev oracle; Wycheproof is
//      the committed one);
//   3. structure: wrong lengths, wrong SEC 1 prefix, out-of-range
//      coordinates, off-curve points, out-of-range scalars all throw;
//   4. rejection-sampling determinism, exhausted-seed failure, and
//      roundtrip consistency (scalarMult(s) of an encoded point re-encodes
//      to the same point).

import { createECDH } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { p256, p384 } from '../src/ec/nist.js';
import { bytesToHex, bytesToNumberBE, hexToBytes, randomBytes } from '../src/utils.js';

const WYCHE = resolve(import.meta.dirname, '../../../vectors/wycheproof');

const CURVES = [
  { curve: p256, file: 'ecdh-secp256r1-ecpoint.json', node: 'prime256v1' },
  { curve: p384, file: 'ecdh-secp384r1-ecpoint.json', node: 'secp384r1' },
] as const;

describe('Wycheproof ECDH', () => {
  for (const { curve, file } of CURVES) {
    it(`${curve.name}: file exists`, () => {
      expect(existsSync(resolve(WYCHE, file)), 'run scripts/fetch-vectors.mjs').toBe(true);
    });

    it(`${curve.name}: valid cases reproduce the shared X coordinate`, () => {
      const cases = JSON.parse(readFileSync(resolve(WYCHE, file), 'utf8'));
      // Some Wycheproof private scalars carry a leading zero byte; our API
      // takes the fixed-length big-endian encoding, so normalize first.
      const norm = (hex: string) => {
        let h = hex.replace(/^00/, '');
        while (h.length < curve.fieldBytes * 2) h = '0' + h;
        return hexToBytes(h);
      };
      for (const c of cases) {
        if (c.result !== 'valid') continue;
        const shared = curve.getSharedSecret(norm(c.private), hexToBytes(c.public));
        expect(bytesToHex(shared), `tcId ${c.tcId} (${c.comment})`).toBe(c.shared);
      }
    });

    it(`${curve.name}: invalid and acceptable cases throw`, () => {
      const cases = JSON.parse(readFileSync(resolve(WYCHE, file), 'utf8'));
      for (const c of cases) {
        if (c.result === 'valid') continue;
        // `acceptable` here means Wycheproof accepted it with a warning: both
        // acceptable cases are compressed public keys (0x02/0x03 prefix),
        // which the CG nominal-group interface rejects by construction.
        expect(
          () => curve.getSharedSecret(hexToBytes(c.private), hexToBytes(c.public)),
          `tcId ${c.tcId} (${c.comment}, ${c.result}) must throw`
        ).toThrow();
      }
    });
  }
});

describe('node:crypto differential', () => {
  it('random-key ECDH and public keys agree with OpenSSL (20 pairs/curve)', () => {
    for (const { curve, node } of CURVES) {
      for (let i = 0; i < 20; i++) {
        const a = createECDH(node);
        const b = createECDH(node);
        a.generateKeys();
        b.generateKeys();
        // OpenSSL strips the leading zero byte when the scalar happens to be
        // below 2^(fieldBits-8) (~1/256 of keys) — left-pad back to the field
        // length, exactly what DER INTEGER decoding would do.
        const raw = new Uint8Array(a.getPrivateKey());
        const sk = new Uint8Array(curve.fieldBytes);
        sk.set(raw, curve.fieldBytes - raw.length);
        const pub = new Uint8Array(a.getPublicKey(null, 'uncompressed'));
        // Re-derive the public key from the raw scalar.
        expect(bytesToHex(curve.getPublicKey(sk)), `${curve.name} pk #${i}`).toBe(
          Buffer.from(pub).toString('hex')
        );
        const ours = bytesToHex(curve.getSharedSecret(sk, new Uint8Array(b.getPublicKey(null, 'uncompressed'))));
        const ref = b.computeSecret(Buffer.from(pub), null, 'hex') as string;
        expect(ours, `${curve.name} ss #${i}`).toBe(ref);
      }
    }
  });
});

describe('structure and edge cases', () => {
  for (const { curve } of CURVES) {
    it(`${curve.name}: malformed elements throw`, () => {
      const kp = curve.keygen();
      const bad = (bytes: Uint8Array) =>
        expect(() => curve.getSharedSecret(kp.secretKey, bytes), `${curve.name}`).toThrow();
      bad(new Uint8Array(curve.pointBytes - 1)); // wrong length
      bad(new Uint8Array(curve.pointBytes + 1));
      const compressed = Uint8Array.from(kp.publicKey);
      compressed[0] = 0x02; // compressed prefix
      bad(compressed);
      const bigX = Uint8Array.from(kp.publicKey);
      bigX.fill(0xff, 1); // x >= p
      bad(bigX);
      const offCurve = Uint8Array.from(kp.publicKey);
      offCurve[offCurve.length - 1] = offCurve[offCurve.length - 1]! ^ 0x01; // flip a y bit -> off curve
      bad(offCurve);
    });

    it(`${curve.name}: out-of-range scalars throw`, () => {
      expect(() => curve.keygen(new Uint8Array(curve.seedBytes)), 'zero seed: every window is 0').toThrow(
        'rejection sampling failed'
      );
      expect(() => curve.getSharedSecret(new Uint8Array(curve.fieldBytes), curve.keygen().publicKey)).toThrow();
      // scalar == order is rejected.
      const orderBytes = hexToBytes(
        curve.name === 'P-256'
          ? 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'
          : 'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'
      );
      expect(() => curve.getSharedSecret(orderBytes, curve.keygen().publicKey)).toThrow();
    });

    it(`${curve.name}: rejection sampling is deterministic and skips bad windows`, () => {
      // First window 0 (skipped), second window valid.
      const seed = new Uint8Array(curve.seedBytes);
      const half = curve.seedBytes / (2 * curve.fieldBytes);
      void half;
      if (curve.seedBytes >= 2 * curve.fieldBytes) {
        seed.fill(0, 0, curve.fieldBytes);
        seed[curve.fieldBytes] = 1;
        const kp = curve.keygen(seed);
        const kp2 = curve.keygen(seed);
        expect(bytesToHex(kp.publicKey)).toBe(bytesToHex(kp2.publicKey));
        expect(bytesToHex(kp.secretKey)).toBe('01' + '00'.repeat(curve.fieldBytes - 1));
      } else {
        // P-384: Nseed == Nscalar, so a zero seed must exhaust the budget.
        expect(() => curve.keygen(seed)).toThrow('rejection sampling failed');
      }
    });

    it(`${curve.name}: point roundtrip and scalar-1 identity (25 fresh scalars)`, () => {
      for (let i = 0; i < 25; i++) {
        const material = randomBytes(curve.seedBytes);
        const kp = curve.keygen(material);
        // encode -> decode -> encode is idempotent...
        const decoded = curve.decodePoint(kp.publicKey);
        expect(bytesToHex(curve.encodePoint(decoded.x, decoded.y)), `#${i}`).toBe(
          bytesToHex(kp.publicKey)
        );
        // ...and 1 * P == P through the scalar-mult path.
        const identity = curve.scalarMultPoint(1n, decoded);
        expect(bytesToHex(curve.encodePoint(identity.x, identity.y)), `#${i} identity`).toBe(
          bytesToHex(kp.publicKey)
        );
        // keygen(pk.secretKey-derived) is reproducible via scalarBaseMult.
        const base = curve.scalarBaseMult(bytesToNumberBE(kp.secretKey));
        expect(bytesToHex(curve.encodePoint(base.x, base.y)), `#${i} base`).toBe(
          bytesToHex(kp.publicKey)
        );
      }
    });
  }
});
