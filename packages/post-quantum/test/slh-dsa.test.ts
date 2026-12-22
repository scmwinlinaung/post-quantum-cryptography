// SLH-DSA (FIPS 205) test gates:
//   1. NIST ACVP vectors across all 12 variants: keyGen (120, seed -> sk/pk),
//      sigGen (84: deterministic byte-exact, hedged byte-exact via the
//      vector's additionalRandomness; internal raw-message + external context
//      paths), sigVer (60, incl. the adversarial failures);
//   2. roundtrips with fresh entropy (scaled by variant class: s-variants
//      sign in seconds-minutes, f-variants are fast);
//   3. adversarial: flipped sig/msg/context/pk -> verify false; truncated,
//      empty and oversized signatures -> false (never throw); wrong lengths
//      throw; unknown option keys throw; context > 255 B rejected;
//   4. determinism: extraEntropy:false -> byte-identical signatures (opt_rand
//      = PK.seed per FIPS 205); fixed extraEntropy -> identical signatures;
//      hedged default -> differs per call yet verifies.
//
// The s-variants are inherently slow in pure JS (FORS + hypertree over
// 2^(h/d) leaves), so the slow tests carry generous vitest timeouts.

import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_sha2_192s, slh_dsa_sha2_192f,
  slh_dsa_sha2_256s, slh_dsa_sha2_256f,
  slh_dsa_shake_128s, slh_dsa_shake_128f, slh_dsa_shake_192s, slh_dsa_shake_192f,
  slh_dsa_shake_256s, slh_dsa_shake_256f,
  type SlhDsa,
} from '../src/slh-dsa.js';
import { algorithms } from '../src/registry.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/acvp');
// Set by scripts/fetch-vectors.mjs --full (weekly sweep): exact-trim count
// pins below hold as floors instead.
const FULL = existsSync(resolve(VECTORS, '.full-sweep'));
const SLH: Record<string, SlhDsa> = {
  'SLH-DSA-SHA2-128s': slh_dsa_sha2_128s,
  'SLH-DSA-SHA2-128f': slh_dsa_sha2_128f,
  'SLH-DSA-SHA2-192s': slh_dsa_sha2_192s,
  'SLH-DSA-SHA2-192f': slh_dsa_sha2_192f,
  'SLH-DSA-SHA2-256s': slh_dsa_sha2_256s,
  'SLH-DSA-SHA2-256f': slh_dsa_sha2_256f,
  'SLH-DSA-SHAKE-128s': slh_dsa_shake_128s,
  'SLH-DSA-SHAKE-128f': slh_dsa_shake_128f,
  'SLH-DSA-SHAKE-192s': slh_dsa_shake_192s,
  'SLH-DSA-SHAKE-192f': slh_dsa_shake_192f,
  'SLH-DSA-SHAKE-256s': slh_dsa_shake_256s,
  'SLH-DSA-SHAKE-256f': slh_dsa_shake_256f,
};
const REGISTRY_NAMES: Record<string, string> = {
  'SLH-DSA-SHA2-128s': 'slh-dsa-sha2-128s',
  'SLH-DSA-SHA2-128f': 'slh-dsa-sha2-128f',
  'SLH-DSA-SHA2-192s': 'slh-dsa-sha2-192s',
  'SLH-DSA-SHA2-192f': 'slh-dsa-sha2-192f',
  'SLH-DSA-SHA2-256s': 'slh-dsa-sha2-256s',
  'SLH-DSA-SHA2-256f': 'slh-dsa-sha2-256f',
  'SLH-DSA-SHAKE-128s': 'slh-dsa-shake-128s',
  'SLH-DSA-SHAKE-128f': 'slh-dsa-shake-128f',
  'SLH-DSA-SHAKE-192s': 'slh-dsa-shake-192s',
  'SLH-DSA-SHAKE-192f': 'slh-dsa-shake-192f',
  'SLH-DSA-SHAKE-256s': 'slh-dsa-shake-256s',
  'SLH-DSA-SHAKE-256f': 'slh-dsa-shake-256f',
};
const SETS = Object.keys(SLH);
// s-variants: minutes per sign in pure JS; f-variants: seconds.
const SLOW = 3_600_000; // 1 h ceiling for the heaviest s-variant tests on slow CI
const FAST = 600_000;

// The s-variant tests run multi-minute FULLY SYNCHRONOUS loops (a single
// sign call never awaits), which starve the worker's event loop: vitest
// posts an onTaskUpdate when a test starts, and if the response round trip
// has not been processed before the synchronous block begins, the update's
// 60 s internal RPC heartbeat fires mid-block ("Timeout calling
// onTaskUpdate") and fails the whole run even when every assertion passed.
// Pause briefly before AND after each test — long enough for the response
// to land and be processed on a loop turn that happens outside the block.
const yieldRpc = async () => {
  await new Promise((resolve) => setTimeout(resolve, 50));
};
beforeEach(yieldRpc);
afterEach(yieldRpc);

describe('SLH-DSA ACVP vectors', () => {
  it('vector files exist', () => {
    expect(existsSync(resolve(VECTORS, 'slh-dsa-keygen.json')), 'run scripts/fetch-vectors.mjs').toBe(true);
    expect(existsSync(resolve(VECTORS, 'slh-dsa-siggen.json'))).toBe(true);
    expect(existsSync(resolve(VECTORS, 'slh-dsa-sigver.json'))).toBe(true);
  });

  it('keyGen: seed -> (sk, pk) matches ACVP for all 120 cases', { timeout: SLOW }, () => {
    const cases = JSON.parse(readFileSync(resolve(VECTORS, 'slh-dsa-keygen.json'), 'utf8')) as any[];
    expect(cases.length).toBe(120);
    const seen = new Set<string>(cases.map((c: any) => c.set));
    expect([...seen].sort()).toEqual(SETS.slice().sort());
    for (const c of cases) {
      const inst = SLH[c.set]!;
      const seed = hexToBytes(c.skSeed + c.skPrf + c.pkSeed);
      const kp = inst.keygen(seed);
      expect(bytesToHex(kp.secretKey), `${c.set} sk`).toBe(c.sk);
      expect(bytesToHex(kp.publicKey), `${c.set} pk`).toBe(c.pk);
      // pk re-derivation from sk must reproduce the vector's pk.
      expect(bytesToHex(inst.getPublicKey(kp.secretKey)), `${c.set} gpk`).toBe(c.pk);
    }
  });

  for (const set of SETS) {
    it(`sigGen ${set}: byte-exact (det + hedged via rnd; internal + external)`, { timeout: set.endsWith('s') ? SLOW : FAST }, () => {
      const cases = JSON.parse(readFileSync(resolve(VECTORS, 'slh-dsa-siggen.json'), 'utf8')) as any[];
      const own = cases.filter((c) => c.set === set);
      // Trim kept 7 cases per set; a --full sweep keeps every consumed group.
      if (FULL) {
        expect(own.length, 'full sweep keeps at least the trim').toBeGreaterThanOrEqual(7);
      } else {
        expect(own.length, 'trim kept 7 cases per set').toBe(7);
      }
      let hedged = 0;
      let internal = 0;
      for (const c of own) {
        const inst = SLH[c.set]!;
        const sk = hexToBytes(c.sk);
        const msg = hexToBytes(c.msg);
        const opts: { extraEntropy: Uint8Array | false; context?: Uint8Array } = c.det
          ? { extraEntropy: false }
          : { extraEntropy: hexToBytes(c.rnd) };
        const sig = c.raw
          ? inst.internal.sign(msg, sk, { extraEntropy: opts.extraEntropy })
          : inst.sign(msg, sk, { ...opts, context: hexToBytes(c.ctx) });
        expect(bytesToHex(sig), `${c.set} det=${c.det} raw=${c.raw}`).toBe(c.sig);
        if (c.raw) internal++;
        if (!c.det) hedged++;
      }
      if (FULL) {
        expect(internal, 'internal-interface cases per set').toBeGreaterThanOrEqual(5);
        expect(hedged, 'hedged cases per set').toBeGreaterThanOrEqual(2);
      } else {
        expect(internal, 'internal-interface cases per set').toBe(5);
        expect(hedged, 'hedged cases per set').toBe(2);
      }
    });
  }

  for (const set of SETS) {
    it(`sigVer ${set}: adversarial failures agree with ACVP`, { timeout: set.endsWith('s') ? SLOW : FAST }, () => {
      const cases = JSON.parse(readFileSync(resolve(VECTORS, 'slh-dsa-sigver.json'), 'utf8')) as any[];
      const own = cases.filter((c) => c.set === set);
      if (FULL) {
        expect(own.length, 'full sweep keeps at least the trim').toBeGreaterThanOrEqual(5);
      } else {
        expect(own.length, 'trim kept 5 cases per set').toBe(5);
      }
      let valid = 0;
      for (const c of own) {
        const inst = SLH[c.set]!;
        const got = c.raw
          ? inst.internal.verify(hexToBytes(c.sig), hexToBytes(c.msg), hexToBytes(c.pk))
          : inst.verify(hexToBytes(c.sig), hexToBytes(c.msg), hexToBytes(c.pk), {
              context: hexToBytes(c.ctx),
            });
        expect(got, `${c.set} ${c.reason ?? ''}`).toBe(c.pass);
        if (c.pass) valid++;
      }
      if (FULL) {
        expect(valid).toBeGreaterThanOrEqual(2);
      } else {
        expect(valid).toBe(2); // trim keeps 2 valid + 3 adversarial per set
      }
    });
  }
});

describe('SLH-DSA roundtrips (fresh entropy)', () => {
  for (const set of SETS) {
    const rounds = set.endsWith('s') ? 1 : 2;
    it(`${set}: sign -> verify x${rounds}, wrong key/context rejected`, { timeout: set.endsWith('s') ? SLOW : FAST }, () => {
      const inst = SLH[set]!;
      const info = algorithms.find((a) => a.name === REGISTRY_NAMES[set])!;
      expect(info.implemented, `${set} must be flipped to implemented before shipping`).toBe(true);
      for (let i = 0; i < rounds; i++) {
        const kp = inst.keygen();
        expect(kp.publicKey.length).toBe(info.publicKeyLength);
        expect(kp.secretKey.length).toBe(info.secretKeyLength);
        const msg = randomBytes(32 + i);
        const sig = inst.sign(msg, kp.secretKey);
        expect(sig.length).toBe(info.signatureLength);
        expect(inst.verify(sig, msg, kp.publicKey)).toBe(true);
        expect(inst.verify(sig, randomBytes(40), kp.publicKey)).toBe(false);
        expect(inst.verify(sig, msg, kp.publicKey, { context: new Uint8Array([1, 2, 3]) })).toBe(false);
        // tampered signature byte
        const bad = Uint8Array.from(sig);
        bad[sig.length >> 1]! ^= 1;
        expect(inst.verify(bad, msg, kp.publicKey)).toBe(false);
        // wrong public key
        const other = inst.keygen();
        expect(inst.verify(sig, msg, other.publicKey)).toBe(false);
      }
    });
  }
});

describe('SLH-DSA adversarial (SLH-DSA-SHA2-128f)', () => {
  const inst = slh_dsa_sha2_128f;
  const kp = inst.keygen();
  const msg = new Uint8Array(33).fill(7);
  const sig = inst.sign(msg, kp.secretKey, { extraEntropy: false });

  it('wrong-length signatures return false, never throw', () => {
    expect(inst.verify(sig.subarray(1), msg, kp.publicKey)).toBe(false);
    expect(inst.verify(sig.subarray(0, sig.length - 1), msg, kp.publicKey)).toBe(false);
    expect(inst.verify(new Uint8Array(0), msg, kp.publicKey)).toBe(false);
    expect(inst.verify(Uint8Array.from({ length: sig.length + 1 }, () => 0), msg, kp.publicKey)).toBe(false);
  });

  it('unknown option keys throw (both interfaces, sign + verify)', () => {
    // @ts-expect-error — deliberate unknown option
    expect(() => inst.sign(msg, kp.secretKey, { unknown: 1 })).toThrow(TypeError);
    // @ts-expect-error
    expect(() => inst.verify(sig, msg, kp.publicKey, { unknown: 1 })).toThrow(TypeError);
    // internal interface accepts only extraEntropy
    // @ts-expect-error
    expect(() => inst.internal.sign(msg, kp.secretKey, { context: new Uint8Array(2) })).toThrow(TypeError);
  });

  it('context > 255 bytes rejected; internal interface takes none', () => {
    expect(() => inst.sign(msg, kp.secretKey, { context: new Uint8Array(256) })).toThrow(RangeError);
    expect(() => inst.verify(sig, msg, kp.publicKey, { context: new Uint8Array(256) })).toThrow(RangeError);
  });

  it('malformed inputs throw descriptive errors', () => {
    expect(() => inst.keygen(new Uint8Array(47))).toThrow();
    expect(() => inst.sign(msg, new Uint8Array(63))).toThrow();
    expect(() => inst.verify(sig, msg, new Uint8Array(31))).toThrow();
  });
});

describe('SLH-DSA determinism', () => {
  // One f-variant per hash family: deterministic (extraEntropy:false =>
  // opt_rand = PK.seed), fixed-entropy, and hedged-default behavior.
  for (const set of ['SLH-DSA-SHA2-128f', 'SLH-DSA-SHAKE-128f'] as const) {
    it(`${set}: false -> identical, fixed -> identical, hedged -> unique yet valid`, { timeout: FAST }, () => {
      const inst = SLH[set]!;
      const kp = inst.keygen();
      const msg = new Uint8Array(64).fill(0x5a);
      const n = kp.publicKey.length / 2;
      const fixed = new Uint8Array(n).fill(0x42);
      const detA = inst.sign(msg, kp.secretKey, { extraEntropy: false });
      const detB = inst.sign(msg, kp.secretKey, { extraEntropy: false });
      expect(bytesToHex(detA)).toBe(bytesToHex(detB));
      const fixA = inst.sign(msg, kp.secretKey, { extraEntropy: fixed });
      const fixB = inst.sign(msg, kp.secretKey, { extraEntropy: fixed });
      expect(bytesToHex(fixA)).toBe(bytesToHex(fixB));
      const hedgedA = inst.sign(msg, kp.secretKey);
      const hedgedB = inst.sign(msg, kp.secretKey);
      expect(bytesToHex(hedgedA)).not.toBe(bytesToHex(hedgedB));
      for (const s of [detA, fixA, hedgedA, hedgedB]) {
        expect(inst.verify(s, msg, kp.publicKey)).toBe(true);
      }
    });
  }
});
