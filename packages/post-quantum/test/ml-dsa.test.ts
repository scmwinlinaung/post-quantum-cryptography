// ML-DSA (FIPS 204) test gates:
//   1. NIST ACVP vectors: keyGen (75), sigGen (135: deterministic byte-exact,
//      hedged byte-exact via the vector's `rnd`), sigVer (90, incl. the
//      adversarial failures); internal-interface cases exercise the raw
//      (unformatted) message path;
//   2. roundtrips with fresh entropy + getPublicKey re-derivation;
//   3. adversarial: flipped sig/msg/context/pk -> verify false; malformed
//      signature lengths -> false (never throw); wrong lengths throw;
//   4. determinism: extraEntropy:false -> byte-identical signatures; hedged
//      default -> differs per call yet verifies; fixed extraEntropy ->
//      identical signatures.

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ml_dsa44, ml_dsa65, ml_dsa87, type MlDsa } from '../src/ml-dsa.js';
import { algorithms } from '../src/registry.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/acvp');
// Set by scripts/fetch-vectors.mjs --full (weekly sweep): exact-trim count
// pins below hold as floors instead.
const FULL = existsSync(resolve(VECTORS, '.full-sweep'));
const DSAS: Record<string, MlDsa> = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
};
const REGISTRY_NAMES: Record<string, string> = {
  'ML-DSA-44': 'ml-dsa44',
  'ML-DSA-65': 'ml-dsa65',
  'ML-DSA-87': 'ml-dsa87',
};

describe('ML-DSA ACVP vectors', () => {
  it('vector files exist', () => {
    expect(existsSync(resolve(VECTORS, 'ml-dsa-keygen.json')), 'run scripts/fetch-vectors.mjs').toBe(true);
    expect(existsSync(resolve(VECTORS, 'ml-dsa-siggen.json'))).toBe(true);
    expect(existsSync(resolve(VECTORS, 'ml-dsa-sigver.json'))).toBe(true);
  });

  it('keyGen: seed -> (pk, sk) matches ACVP for all 75 cases', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'ml-dsa-keygen.json'), 'utf8'));
    for (const c of cases) {
      const dsa = DSAS[c.set]!;
      const kp = dsa.keygen(hexToBytes(c.seed));
      expect(bytesToHex(kp.publicKey), `${c.set} pk`).toBe(c.pk);
      expect(bytesToHex(kp.secretKey), `${c.set} sk`).toBe(c.sk);
      expect(bytesToHex(dsa.getPublicKey(kp.secretKey)), `${c.set} gpk`).toBe(c.pk);
    }
  });

  it('sigGen: 135 cases byte-exact (det + hedged via rnd; internal + external)', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'ml-dsa-siggen.json'), 'utf8'));
    let internalCount = 0;
    let hedgedCount = 0;
    for (const c of cases) {
      const dsa = DSAS[c.set]!;
      const sk = hexToBytes(c.sk);
      const rnd = c.rnd === undefined || c.rnd === null ? false : hexToBytes(c.rnd);
      const sig = c.raw
        ? dsa.internal.sign(hexToBytes(c.msg), sk, { extraEntropy: rnd })
        : dsa.sign(hexToBytes(c.msg), sk, { extraEntropy: rnd, context: hexToBytes(c.ctx) });
      expect(bytesToHex(sig), `${c.set} det=${c.det} raw=${c.raw}`).toBe(c.sig);
      if (c.raw) internalCount++;
      if (!c.det) hedgedCount++;
    }
    // Trim kept one hedged group per set: never silently skip the hedged
    // path. (A --full sweep keeps every hedged group — pins hold as floors.)
    if (FULL) {
      expect(hedgedCount).toBeGreaterThanOrEqual(45);
      expect(internalCount).toBeGreaterThanOrEqual(45);
    } else {
      expect(hedgedCount).toBe(45); // one hedged group per set = 15 tests x 3
      expect(internalCount).toBe(45);
    }
  });

  it('sigVer: 90 cases incl. adversarial failures pass=false', () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'ml-dsa-sigver.json'), 'utf8'));
    let passed = 0;
    let failed = 0;
    for (const c of cases) {
      const dsa = DSAS[c.set]!;
      const valid = c.raw
        ? dsa.internal.verify(hexToBytes(c.sig), hexToBytes(c.msg), hexToBytes(c.pk))
        : dsa.verify(hexToBytes(c.sig), hexToBytes(c.msg), hexToBytes(c.pk), {
            context: hexToBytes(c.ctx),
          });
      expect(valid, `${c.set} raw=${c.raw}`).toBe(c.pass);
      c.pass ? passed++ : failed++;
    }
    expect(passed).toBe(18); // 6 valid per set
    expect(failed).toBe(72); // 24 adversarial per set
  });
});

describe('ML-DSA roundtrips and lengths', () => {
  for (const [setName, dsa] of Object.entries(DSAS)) {
    const row = algorithms.find((a) => a.name === REGISTRY_NAMES[setName])!;
    it(`${setName}: 25 roundtrips, lengths match registry (pk=${row.publicKeyLength})`, () => {
      expect(dsa.lengths.publicKey, 'registry pk').toBe(row.publicKeyLength);
      expect(dsa.lengths.secretKey, 'registry sk').toBe(row.secretKeyLength);
      expect(dsa.lengths.signature, 'registry sig').toBe(row.signatureLength);
      for (let i = 0; i < 25; i++) {
        const kp = dsa.keygen();
        expect(kp.publicKey.length, 'pk').toBe(dsa.lengths.publicKey);
        expect(kp.secretKey.length, 'sk').toBe(dsa.lengths.secretKey);
        const msg = randomBytes(1 + (i % 512));
        const sig = dsa.sign(msg, kp.secretKey);
        expect(sig.length, 'sig').toBe(dsa.lengths.signature);
        expect(dsa.verify(sig, msg, kp.publicKey), `roundtrip #${i}`).toBe(true);
      }
    });
  }
});

describe('ML-DSA determinism', () => {
  it('extraEntropy:false -> identical sigs; hedged default -> differs but verifies', () => {
    for (const dsa of Object.values(DSAS)) {
      const kp = dsa.keygen(randomBytes(32));
      const msg = randomBytes(100);
      const a = dsa.sign(msg, kp.secretKey, { extraEntropy: false });
      const b = dsa.sign(msg, kp.secretKey, { extraEntropy: false });
      expect(bytesToHex(a), 'deterministic').toBe(bytesToHex(b));
      const x = dsa.sign(msg, kp.secretKey); // hedged
      const y = dsa.sign(msg, kp.secretKey);
      expect(bytesToHex(x), 'hedged differs').not.toBe(bytesToHex(y));
      expect(dsa.verify(x, msg, kp.publicKey)).toBe(true);
      expect(dsa.verify(y, msg, kp.publicKey)).toBe(true);
      // Fixed extra entropy: identical across calls.
      const rnd = randomBytes(32);
      const p = dsa.sign(msg, kp.secretKey, { extraEntropy: rnd });
      const q = dsa.sign(msg, kp.secretKey, { extraEntropy: rnd });
      expect(bytesToHex(p)).toBe(bytesToHex(q));
    }
  });
});

describe('ML-DSA adversarial', () => {
  const dsa = ml_dsa65;

  it('flipped signature bytes -> verify false (never throws)', () => {
    const kp = dsa.keygen();
    const msg = randomBytes(64);
    const sig = dsa.sign(msg, kp.secretKey);
    for (const pos of [0, 1, 100, dsa.lengths.signature - 1]) {
      const bad = Uint8Array.from(sig);
      bad[pos] = bad[pos]! ^ 0x01;
      expect(dsa.verify(bad, msg, kp.publicKey), `flip@${pos}`).toBe(false);
    }
  });

  it('flipped msg / context / pk -> verify false', () => {
    const kp = dsa.keygen();
    const msg = randomBytes(64);
    const ctx = new Uint8Array([1, 2, 3]);
    const sig = dsa.sign(msg, kp.secretKey, { context: ctx });
    expect(dsa.verify(sig, msg, kp.publicKey, { context: ctx })).toBe(true);
    const badMsg = Uint8Array.from(msg);
    badMsg[0] = badMsg[0]! ^ 0x01;
    expect(dsa.verify(sig, badMsg, kp.publicKey, { context: ctx })).toBe(false);
    const badCtx = new Uint8Array([1, 2, 4]);
    expect(dsa.verify(sig, msg, kp.publicKey, { context: badCtx })).toBe(false);
    expect(dsa.verify(sig, msg, kp.publicKey)).toBe(false); // context omission
    const badPk = Uint8Array.from(kp.publicKey);
    badPk[100] = badPk[100]! ^ 0x01;
    expect(dsa.verify(sig, msg, badPk, { context: ctx })).toBe(false);
  });

  it('malformed signature lengths -> verify false (never throws)', () => {
    const kp = dsa.keygen();
    const msg = randomBytes(32);
    const sig = dsa.sign(msg, kp.secretKey);
    expect(dsa.verify(sig.subarray(0, sig.length - 1), msg, kp.publicKey)).toBe(false);
    expect(dsa.verify(new Uint8Array(0), msg, kp.publicKey)).toBe(false);
    // malformed KEY lengths throw (coder validation); malformed sigs return false
    expect(() => dsa.verify(sig, msg, kp.publicKey.subarray(0, dsa.lengths.publicKey - 1))).toThrow();
    // All-zero hint region / malformed hint structure -> false.
    const bad = Uint8Array.from(sig);
    for (let i = dsa.lengths.signature - dsa.lengths.secretKey; i < dsa.lengths.signature; i++) {
      bad[i] = 0xff;
    }
    expect(dsa.verify(bad, msg, kp.publicKey)).toBe(false);
  });

  it('wrong keygen seed length throws; context > 255 bytes throws', () => {
    const kp = dsa.keygen();
    expect(() => dsa.keygen(new Uint8Array(31))).toThrow();
    expect(() => dsa.keygen(new Uint8Array(33))).toThrow();
    expect(() => dsa.sign(new Uint8Array(1), kp.secretKey, { context: new Uint8Array(256) })).toThrow(
      /context/
    );
    // Unknown option keys are rejected (typo protection for JS callers;
    // TypeScript rejects these at compile time via excess property checks).
    expect(() => dsa.sign(new Uint8Array(1), kp.secretKey, { ctx: new Uint8Array(1) } as any)).toThrow();
    expect(() =>
      dsa.verify(new Uint8Array(10), new Uint8Array(1), kp.publicKey, { ctxt: new Uint8Array(1) } as any)
    ).toThrow();
  });
});
