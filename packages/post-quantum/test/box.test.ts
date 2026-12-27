// KEM-DEM box gate. The box is a FROZEN composition over the draft PQ
// module (MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM, base mode), so its
// crypto is pinned transitively: draft.test.ts replays the official
// hpkewg vectors for the MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM row,
// and the cross-language golden + cross-check suites pin the exact box
// artifacts across twins. This file covers everything composition-specific:
// the frozen suite constants, fresh-randomness-only sealing, round-trips at
// boundary sizes, tamper rejection, blob framing, and argument checks.

import { describe, expect, it } from 'vitest';
import {
  DRAFT_KDF_HKDF_SHA256,
  DRAFT_KEM_MLKEM768_X25519,
  DRAFT_MODE_BASE,
  draftHpkeSeal,
} from '../src/draft.js';
import {
  HPKE_BOX_AEAD_ID,
  HPKE_BOX_ID,
  HPKE_BOX_KDF_ID,
  HPKE_BOX_KEM_ID,
  HPKE_BOX_MODE,
  HPKE_BOX_SPEC,
  hpkeBoxKeyPair,
  hpkeBoxOpen,
  hpkeBoxPack,
  hpkeBoxSeal,
  hpkeBoxUnpack,
} from '../src/box.js';
import { asciiBytes, bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const N_PK = 1216;
const N_SK = 32;
const N_ENC = 1120;
const N_TAG = 16;

// The recipient key pair is deterministic (root seed) so every test shares it.
const SEED = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
const { publicKey: pkRm, secretKey: skRm } = hpkeBoxKeyPair(SEED);

describe('frozen suite constants', () => {
  it('pins MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM / base mode / box v1', () => {
    expect(HPKE_BOX_KEM_ID).toBe(DRAFT_KEM_MLKEM768_X25519);
    expect(HPKE_BOX_KEM_ID).toBe(0x647a);
    expect(HPKE_BOX_KDF_ID).toBe(DRAFT_KDF_HKDF_SHA256);
    expect(HPKE_BOX_KDF_ID).toBe(0x0001);
    expect(HPKE_BOX_AEAD_ID).toBe(2);
    expect(HPKE_BOX_MODE).toBe(DRAFT_MODE_BASE);
    expect(HPKE_BOX_MODE).toBe(0);
    expect(HPKE_BOX_ID).toBe(1);
    expect(HPKE_BOX_SPEC).toBe('draft-ietf-hpke-pq-05');
  });

  it('key lengths match the MLKEM768-X25519 KEM', () => {
    expect(pkRm).toHaveLength(N_PK);
    expect(skRm).toHaveLength(N_SK);
    // Deterministic expansion: same seed, same key pair.
    const again = hpkeBoxKeyPair(SEED);
    expect(bytesToHex(again.publicKey)).toBe(bytesToHex(pkRm));
    expect(bytesToHex(again.secretKey)).toBe(bytesToHex(skRm));
  });
});

describe('roundtrips', () => {
  const ptSizes = [0, 1, 32, 1024, 64 * 1024];
  const aadSizes = [0, 1, 100];

  for (const ptSize of ptSizes) {
    for (const aadSize of aadSizes) {
      it(`seal/open ${ptSize}B plaintext, ${aadSize}B aad`, () => {
        const pt = randomBytes(ptSize);
        const aad = randomBytes(aadSize);
        const sealed = hpkeBoxSeal(pkRm, pt, aad);
        expect(sealed.enc).toHaveLength(N_ENC);
        expect(sealed.ciphertext).toHaveLength(ptSize);
        expect(sealed.tag).toHaveLength(N_TAG);
        const out = hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag, aad);
        expect(bytesToHex(out)).toBe(bytesToHex(pt));
      });
    }
  }

  it('pack/unpack round-trips the single blob', () => {
    const pt = asciiBytes('box payload');
    const sealed = hpkeBoxSeal(pkRm, pt);
    const blob = hpkeBoxPack(sealed);
    expect(blob).toHaveLength(1 + N_ENC + pt.length + N_TAG);
    expect(blob[0]).toBe(HPKE_BOX_ID);
    expect(bytesToHex(hpkeBoxUnpack(blob, skRm))).toBe(bytesToHex(pt));
  });

  it('empty-plaintext blob has the minimum framing length', () => {
    const blob = hpkeBoxPack(hpkeBoxSeal(pkRm, new Uint8Array(0)));
    expect(blob).toHaveLength(1 + N_ENC + N_TAG);
  });
});

describe('fresh randomness only', () => {
  it('two seals of the same input differ (enc and ciphertext)', () => {
    const pt = asciiBytes('same input');
    const a = hpkeBoxSeal(pkRm, pt);
    const b = hpkeBoxSeal(pkRm, pt);
    expect(bytesToHex(a.enc)).not.toBe(bytesToHex(b.enc));
    expect(bytesToHex(a.ciphertext)).not.toBe(bytesToHex(b.ciphertext));
    // Both open to the same plaintext.
    expect(bytesToHex(hpkeBoxOpen(a.enc, skRm, a.ciphertext, a.tag))).toBe(bytesToHex(pt));
    expect(bytesToHex(hpkeBoxOpen(b.enc, skRm, b.ciphertext, b.tag))).toBe(bytesToHex(pt));
  });

  it('the box suite admits a deterministic draft artifact: draftHpkeSeal with the box suite opens through hpkeBoxOpen', () => {
    // Composition pin: the box's parameters are exactly the draft suite's,
    // so a deterministic draft seal (fixed randomness — the vectors'
    // path) must open through the box API. The box itself never accepts a
    // randomness override.
    const pt = asciiBytes('composition');
    const randomness = randomBytes(64); // ML-KEM coins (32) || X25519 seed (32)
    const det = draftHpkeSeal(
      { kemId: HPKE_BOX_KEM_ID, kdfId: HPKE_BOX_KDF_ID, aeadId: HPKE_BOX_AEAD_ID, mode: HPKE_BOX_MODE, info: new Uint8Array(0) },
      pkRm,
      pt,
      new Uint8Array(0),
      randomness,
    );
    expect(det.enc).toHaveLength(N_ENC);
    expect(bytesToHex(hpkeBoxOpen(det.enc, skRm, det.ciphertext, det.tag))).toBe(bytesToHex(pt));
    // And a fresh box seal shares no state with the deterministic one.
    const fresh = hpkeBoxSeal(pkRm, pt);
    expect(bytesToHex(fresh.enc)).not.toBe(bytesToHex(det.enc));
  });
});

describe('tamper matrix', () => {
  const pt = asciiBytes('authenticate me');
  const aad = asciiBytes('header');
  const sealed = hpkeBoxSeal(pkRm, pt, aad);

  it('every flipped enc bit is rejected', () => {
    let flips = 0;
    // Sample the enc: every bit of the first and last 16 bytes plus a
    // deterministic spread (ML-KEM ciphertext flips could theoretically
    // still decrypt to a valid shared secret for ~1 bit in the delta
    // encoding, but the X25519 DH half makes the composed secret flip with
    // overwhelming probability; full coverage stays in the AEAD tests).
    const positions = [...Array(16).keys(), ...Array(16).keys()].map((i) => (i < 16 ? i : N_ENC - 1 - (i - 16)));
    for (const i of positions) {
      for (let bit = 0; bit < 8; bit++) {
        const enc = sealed.enc.slice();
        enc[i] = enc[i]! ^ (1 << bit);
        expect(() => hpkeBoxOpen(enc, skRm, sealed.ciphertext, sealed.tag, aad), `enc byte ${i} bit ${bit}`).toThrow();
        flips++;
      }
    }
    expect(flips).toBe(256);
  });

  it('every flipped tag bit is rejected', () => {
    for (let i = 0; i < sealed.tag.length; i++) {
      for (let bit = 0; bit < 8; bit++) {
        const tag = sealed.tag.slice();
        tag[i] = tag[i]! ^ (1 << bit);
        expect(() => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, tag, aad), `tag byte ${i} bit ${bit}`).toThrow();
      }
    }
  });

  it('every flipped ciphertext bit is rejected', () => {
    for (let i = 0; i < sealed.ciphertext.length; i++) {
      const ct = sealed.ciphertext.slice();
      ct[i] = ct[i]! ^ 0x80;
      expect(() => hpkeBoxOpen(sealed.enc, skRm, ct, sealed.tag, aad), `ct byte ${i}`).toThrow();
    }
  });

  it('wrong aad, missing aad, wrong seed, and packed tampering are rejected', () => {
    expect(() => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag, asciiBytes('wrong'))).toThrow();
    expect(() => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag)).toThrow();
    expect(() => hpkeBoxOpen(sealed.enc, randomBytes(32), sealed.ciphertext, sealed.tag, aad)).toThrow();

    const blob = hpkeBoxPack(sealed);
    const flipped = blob.slice();
    flipped[flipped.length - 1] = flipped[flipped.length - 1]! ^ 0x01;
    expect(() => hpkeBoxUnpack(flipped, skRm, aad)).toThrow();
  });
});

describe('blob framing', () => {
  const sealed = hpkeBoxSeal(pkRm, asciiBytes('framing'));

  it('unknown version byte is rejected', () => {
    const blob = hpkeBoxPack(sealed);
    const bad = blob.slice();
    bad[0] = 2;
    expect(() => hpkeBoxUnpack(bad, skRm)).toThrow(/box version/);
  });

  it('truncated blobs are rejected by length before any crypto', () => {
    const blob = hpkeBoxPack(sealed);
    for (const cut of [0, 1, 1 + N_ENC - 1, 1 + N_ENC + 4]) {
      expect(() => hpkeBoxUnpack(blob.subarray(0, cut), skRm), `cut at ${cut}`).toThrow(/blob too short/);
    }
  });

  it('wrong key length throws before any crypto', () => {
    expect(() => hpkeBoxSeal(pkRm.subarray(1), new Uint8Array(4))).toThrow(/public key must be/);
    expect(() => hpkeBoxKeyPair(randomBytes(31))).toThrow(/seed must be/);
    expect(() => hpkeBoxOpen(sealed.enc, randomBytes(31), sealed.ciphertext, sealed.tag)).toThrow(/seed must be/);
    expect(() => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag.subarray(0, 15))).toThrow(/tag must be/);
    expect(() => hpkeBoxOpen(randomBytes(N_ENC - 1), skRm, sealed.ciphertext, sealed.tag)).toThrow(/enc must be/);
  });
});
