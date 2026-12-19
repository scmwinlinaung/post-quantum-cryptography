// Hash gate: the owned src/hash.ts SHA-3/SHAKE implementation (FIPS 202)
// against the official NIST CAVP ShortMsgKATs committed at the repo root
// (vectors/hashes). The same files drive the Dart twin's suite, so a green
// run on both sides proves the vectors agree with both implementations.
//
// Belt-and-braces: every KAT case is additionally asserted equal to
// @noble/hashes (devDependency, never shipped) so the two independent
// implementations are pinned to each other, not just to the vectors.
//
// One-shot APIs accept byte-aligned input only, so bit-level KAT cases are
// exercised by the Dart suite's raw sponge and skipped here.

import { readFileSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { sha3_256, sha3_384, sha3_512, shake128, shake256 } from '../src/hash.js';
import {
  sha3_256 as noble_sha3_256,
  sha3_384 as noble_sha3_384,
  sha3_512 as noble_sha3_512,
  shake128 as noble_shake128,
  shake256 as noble_shake256,
} from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/hashes');

interface KatCase {
  len: number; // message length in BITS
  msg: Uint8Array;
  expected: Uint8Array;
}

function parseKat(file: string): KatCase[] {
  const body = readFileSync(join(VECTORS, file), 'utf8');
  const cases: KatCase[] = [];
  let len = -1;
  let msg: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
  for (const raw of body.split('\n')) {
    const line = raw.trim();
    if (line.startsWith('Len =')) {
      len = parseInt(line.split('=')[1]!.trim(), 10);
    } else if (line.startsWith('Msg =')) {
      msg = hexToBytes(line.split('=')[1]!.trim());
    } else if (line.startsWith('MD =') || line.startsWith('Squeezed =')) {
      cases.push({ len, msg, expected: hexToBytes(line.split('=')[1]!.trim()) });
    }
  }
  return cases;
}

function runKat(
  file: string,
  hash: (msg: Uint8Array, opts?: { dkLen?: number }) => Uint8Array,
  noble: (msg: Uint8Array, opts?: { dkLen?: number }) => Uint8Array,
  outLen?: number,
) {
  const all = parseKat(file);
  // Byte-aligned cases only: the one-shot JS APIs have no bit-level entry
  // point. The Dart sponge suite covers the bit-level ones.
  const cases = all.filter((c) => c.len % 8 === 0);
  it(`${file} (${cases.length} byte-aligned of ${all.length} cases)`, () => {
    for (const { len, msg, expected } of cases) {
      const input = msg.subarray(0, len / 8) as Uint8Array<ArrayBuffer>;
      const out = outLen === undefined ? hash(input) : hash(input, { dkLen: outLen });
      expect(bytesToHex(out), `Len=${len}`).toBe(bytesToHex(expected));
      // Differential vs the reference implementation on the same input.
      const nobleOut = outLen === undefined ? noble(input) : noble(input, { dkLen: outLen });
      expect(bytesToHex(nobleOut), `noble Len=${len}`).toBe(bytesToHex(expected));
    }
  });
}

describe('NIST CAVP ShortMsgKATs (owned hash.ts vs vectors + noble)', () => {
  it('vectors present', () => {
    if (!existsSync(VECTORS)) throw new Error('run scripts/fetch-vectors.mjs first');
  });
  runKat('ShortMsgKAT_SHA3-256.txt', (m) => sha3_256(m), (m) => noble_sha3_256(m));
  runKat('ShortMsgKAT_SHA3-384.txt', (m) => sha3_384(m), (m) => noble_sha3_384(m));
  runKat('ShortMsgKAT_SHA3-512.txt', (m) => sha3_512(m), (m) => noble_sha3_512(m));
  runKat('ShortMsgKAT_SHAKE128.txt', (m, o) => shake128(m, o), (m, o) => noble_shake128(m, o), 512);
  runKat('ShortMsgKAT_SHAKE256.txt', (m, o) => shake256(m, o), (m, o) => noble_shake256(m, o), 512);
});

describe('owned hash.ts streaming semantics', () => {
  it('chunked absorb == one-shot across rate boundaries (136/168)', () => {
    const msg = new Uint8Array(700);
    for (let i = 0; i < msg.length; i++) msg[i] = (i * 7 + 3) & 0xff;
    for (const [xof, oneshot, dkLen] of [
      [shake128, noble_shake128, 64],
      [shake256, noble_shake256, 100],
    ] as const) {
      const splits = [[], [0], [1], [135, 1], [167, 1, 169], [136, 136], [300, 400]];
      for (const sizes of splits) {
        const h = xof.create({ dkLen });
        let off = 0;
        for (const size of sizes) {
          h.update(msg.subarray(off, off + size));
          off += size;
        }
        h.update(msg.subarray(off));
        expect(bytesToHex(h.digest()), `xof splits ${sizes}`).toBe(
          bytesToHex(oneshot(msg, { dkLen }))
        );
      }
    }
    for (const [sha, noble] of [
      [sha3_256, noble_sha3_256],
      [sha3_512, noble_sha3_512],
    ] as const) {
      const h = sha.create();
      h.update(msg.subarray(0, 135));
      h.update(msg.subarray(135, 136));
      h.update(msg.subarray(136));
      expect(bytesToHex(h.digest())).toBe(bytesToHex(noble(msg)));
    }
  });

  it('xofInto continues the same output stream', () => {
    const msg = new Uint8Array(50).fill(0xab);
    const stream = shake256.create({});
    stream.update(msg);
    const a = new Uint8Array(64);
    const b = new Uint8Array(64);
    stream.xofInto(a);
    stream.xofInto(b);
    const whole = new Uint8Array(128);
    noble_shake256.create({}).update(msg).xofInto(whole);
    expect(bytesToHex(a)).toBe(bytesToHex(whole.subarray(0, 64)));
    expect(bytesToHex(b)).toBe(bytesToHex(whole.subarray(64)));
    stream.destroy();
  });
});
