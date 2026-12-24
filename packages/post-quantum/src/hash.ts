// Keccak-f[1600] sponge and the FIPS 202 primitives SHA3-256/384/512 and
// SHAKE128/256 — owned pure-TypeScript implementation, a line-for-line twin
// of the Dart package's lib/src/hashes/keccak.dart (both are verified against
// the NIST CAVP known-answer tests and pinned to each other by the
// cross-language sweep).
//
// The public surface is call-compatible with the noble hashes API this
// package used previously (`.create()`, `.update()`, `.digest()`, `.xofInto()`,
// `.destroy()`, `.blockLen`, one-shot `shake256(msg, { dkLen })`), so the
// algorithm call sites are unchanged.
//
// Lanes are 64-bit BigInts (flat index = x + 5*y). JS Numbers cannot hold
// u64 lanes exactly; BigInt is unambiguous and the committed KATs gate
// correctness. Not constant-time.

import { concatBytes } from "./utils.js";

const MASK64 = (1n << 64n) - 1n;

/** Round constants for Keccak-f[1600]. */
const ROUND_CONSTANTS = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

/** Rho rotation offsets, flat-indexed (index = x + 5*y). */
const RHO_OFFSETS = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];

/** theta/rotl helper: 64-bit left rotation. `n` must be in 1..63. */
function rotl(v: bigint, n: number): bigint {
  if (n === 0) return v;
  return ((v << BigInt(n)) | (v >> BigInt(64 - n))) & MASK64;
}

// Permutation scratch. JS runs this code single-threaded, so module-level
// buffers are safe — and hoisting them out of keccakF1600 removes three
// allocations from the hottest function in the package (every SHA-3/SHAKE
// absorb/squeeze block runs the 24-round loop).
const SCRATCH_B = new BigUint64Array(25);
const SCRATCH_C = new BigUint64Array(5);
const SCRATCH_D = new BigUint64Array(5);
// 8-byte dump scratch for squeezes whose length isn't lane-aligned.
const SCRATCH_HEAD = new Uint8Array(8);
const SCRATCH_HEAD_VIEW = new DataView(SCRATCH_HEAD.buffer);

/** Applies the Keccak-p[1600] permutation to `state` in place: the full
 * 24-round Keccak-f1600 by default, or a round-reduced variant (TurboSHAKE
 * uses KP with 12 rounds, RFC 9861). Per the Keccak-p generalization, the
 * reduced permutation runs the LAST `rounds` round constants — RFC 9861's
 * KP table starts at 0x000000008000808b, the 13th entry of the 24. */
export function keccakF1600(state: BigUint64Array, rounds = 24): void {
  const b = SCRATCH_B;
  const c = SCRATCH_C;
  const d = SCRATCH_D;
  const roundOffset = 24 - rounds;
  for (let i = 0; i < rounds; i++) {
    const round = roundOffset + i;
    // theta
    for (let x = 0; x < 5; x++) {
      c[x] = state[x]! ^ state[x + 5]! ^ state[x + 10]! ^ state[x + 15]! ^ state[x + 20]!;
    }
    for (let x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5]! ^ rotl(c[(x + 1) % 5]!, 1);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] = (state[x + 5 * y]! ^ d[x]!) & MASK64;
      }
    }
    // rho + pi: B[y][(2x+3y) mod 5] = rot(A[x][y], r[x][y])
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const src = x + 5 * y;
        const nx = y;
        const ny = (2 * x + 3 * y) % 5;
        b[nx + 5 * ny] = rotl(state[src]!, RHO_OFFSETS[src]!);
      }
    }
    // chi
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        state[x + 5 * y] =
          (b[x + 5 * y]! ^ (~b[(x + 1) % 5 + 5 * y]! & b[(x + 2) % 5 + 5 * y]!)) & MASK64;
      }
    }
    // iota
    state[0] = (state[0]! ^ ROUND_CONSTANTS[round]!) & MASK64;
  }
}

/** Dump the state's head lanes little-endian into `view` covering `n` bytes. */
function dumpStateBytes(state: BigUint64Array, view: DataView, out: Uint8Array, n: number): void {
  const lanes = Math.floor(n / 8);
  for (let i = 0; i < lanes; i++) {
    view.setBigUint64(i * 8, state[i]!, true);
  }
  const rest = n - lanes * 8;
  if (rest > 0) {
    SCRATCH_HEAD_VIEW.setBigUint64(0, state[lanes]!, true);
    out.set(SCRATCH_HEAD.subarray(0, rest), lanes * 8);
  }
}

function computeDomainBits(domain: number): number {
  let bits = 0;
  for (let v = domain; v > 0; v >>= 1) bits++;
  return bits;
}

/**
 * Streaming sponge: absorb any number of byte chunks, then squeeze output of
 * arbitrary length. Create a fresh instance per message — instances are not
 * resettable by design.
 */
export class KeccakSponge {
  readonly rate: number;
  readonly domain: number;
  /** Permutation rounds: 24 (FIPS 202) or 12 (TurboSHAKE, RFC 9861). */
  private readonly rounds: number;
  readonly state = new BigUint64Array(25);
  private readonly buffer: Uint8Array;
  // Little-endian lane views — created once instead of per absorbed/squeezed block.
  private readonly bufferView: DataView;
  private readonly squeezeBufView: DataView;
  private bufferLen = 0;
  private finalized = false;
  // Squeezing position within the current output block, and whether the
  // next block dump needs a preceding permutation. absorbFinal already left
  // the state permuted, so the FIRST dump reads the head as-is; every later
  // block must permute first.
  private readonly squeezeBuf: Uint8Array;
  private squeezePos: number;
  private needsPermute = false;

  constructor(rateBytes: number, domainByte: number, rounds = 24) {
    // Byte-granular rates: TurboSHAKE256 absorbs 136-byte blocks like
    // SHAKE256; TurboSHAKE128 168 — both lane-aligned, but the sponge
    // tolerates any rate in range for future multi-rate constructions.
    if (rateBytes < 8 || rateBytes > 200) {
      throw new Error(`invalid rate ${rateBytes}`);
    }
    this.rate = rateBytes;
    this.domain = domainByte;
    this.rounds = rounds;
    this.laneBytes = rateBytes - (rateBytes % 8);
    this.buffer = new Uint8Array(rateBytes);
    this.bufferView = new DataView(this.buffer.buffer);
    this.squeezeBuf = new Uint8Array(rateBytes);
    this.squeezeBufView = new DataView(this.squeezeBuf.buffer);
    this.squeezePos = rateBytes;
  }

  /** Whole lanes of the rate (a non-lane-aligned rate has 1–7 tail bytes). */
  private readonly laneBytes: number;

  /** XORs one full rate block (lanes + any tail bytes) into the state and permutes. */
  private absorbPaddedBlock(): void {
    const state = this.state;
    const lanes = this.laneBytes / 8;
    for (let i = 0; i < lanes; i++) {
      state[i] = (state[i]! ^ this.bufferView.getBigUint64(i * 8, true)) & MASK64;
    }
    for (let j = this.laneBytes; j < this.rate; j++) {
      const lane = j >> 3;
      state[lane] =
        (state[lane]! ^ (BigInt(this.buffer[j]!) << BigInt((j & 7) * 8))) & MASK64;
    }
    keccakF1600(state, this.rounds);
  }

  /** Absorbs `data`. Must not be called after finalize. */
  update(data: Uint8Array): this {
    if (this.finalized) throw new Error('sponge is finalized');
    let offset = 0;
    while (offset < data.length) {
      const take = Math.min(this.rate - this.bufferLen, data.length - offset);
      this.buffer.set(data.subarray(offset, offset + take), this.bufferLen);
      this.bufferLen += take;
      offset += take;
      if (this.bufferLen === this.rate) {
        this.absorbPaddedBlock();
        this.bufferLen = 0;
      }
    }
    return this;
  }

  /**
   * Seals absorption with the multi-rate padding. `bits` is the number of
   * valid bits in `data`, MSB-first (defaults to 8 * data.length); partial
   * bytes merge the domain/pad bits at the exact bit position, matching the
   * NIST bit-level KAT cases (e.g. SHA3-256 Len=1085).
   */
  absorbFinal(data: Uint8Array, bits?: number): void {
    if (this.finalized) throw new Error('sponge is finalized');
    const bitLen = bits ?? data.length * 8;
    if (bitLen > data.length * 8 || bitLen < 0) {
      throw new Error(`bits=${bitLen} exceeds data length ${data.length}`);
    }
    const fullBytes = Math.floor(bitLen / 8);
    const rem = bitLen % 8;
    this.update(data.subarray(0, fullBytes));
    this.finalized = true;
    const domainBits = computeDomainBits(this.domain);
    const rate = this.rate;
    // Multi-rate padding (FIPS 202): domain byte (0x06 SHA-3, 0x1f SHAKE),
    // zeros, and a final 1 bit on the last byte of the rate block. With a
    // partial trailing byte the domain bits start at bit position `rem`.
    if (rem === 0) {
      this.buffer[this.bufferLen] = this.domain;
      for (let i = this.bufferLen + 1; i < rate; i++) this.buffer[i] = 0;
      this.buffer[rate - 1] = this.buffer[rate - 1]! | 0x80;
      this.absorbPaddedBlock();
      return;
    }
    // Partial byte: message bits are packed LSB-first; (0x06 << rem) places
    // the '0','1','1' domain bits at rem..rem+2, then zeros, then a final 1
    // on the last bit of the block.
    const partial = data[fullBytes]! & ((0xff >> (8 - rem)) & 0xff);
    const merged = partial | ((this.domain << rem) & 0xff);
    // Domain bits beyond bit 7 of the partial byte spill upward (SHA-3 has 3
    // significant domain bits, SHAKE 5).
    const spill = (this.domain >>> (8 - rem)) & 0xff;
    // When the domain bits end at (or past) the block's last bit there is no
    // free bit left for the pad's trailing '1', so it opens the next block:
    // [spill] + zeros + 0x80. Verified against the bit-level KAT cases
    // (e.g. SHA3-256 Len=1085, SHAKE Len=1339).
    const crosses = this.bufferLen === rate - 1 && rem + domainBits >= 8;
    if (crosses) {
      this.buffer[this.bufferLen] = merged;
      this.absorbPaddedBlock();
      this.buffer[0] = spill;
      for (let i = 1; i < rate; i++) this.buffer[i] = 0;
      this.buffer[rate - 1] = this.buffer[rate - 1]! | 0x80;
      this.absorbPaddedBlock();
      return;
    }
    this.buffer[this.bufferLen] = merged;
    if (this.bufferLen + 1 < rate) {
      this.buffer[this.bufferLen + 1] = spill;
      for (let i = this.bufferLen + 2; i < rate; i++) this.buffer[i] = 0;
    }
    this.buffer[rate - 1] = this.buffer[rate - 1]! | 0x80;
    this.absorbPaddedBlock();
  }

  /** Squeezes exactly `out.length` bytes, continuing the output stream. */
  squeezeInto(out: Uint8Array): void {
    if (!this.finalized) throw new Error('call absorbFinal before squeezing');
    let offset = 0;
    while (offset < out.length) {
      if (this.squeezePos === this.rate) {
        if (this.needsPermute) keccakF1600(this.state, this.rounds);
        this.needsPermute = true;
        dumpStateBytes(this.state, this.squeezeBufView, this.squeezeBuf, this.rate);
        this.squeezePos = 0;
      }
      const take = Math.min(this.rate - this.squeezePos, out.length - offset);
      out.set(this.squeezeBuf.subarray(this.squeezePos, this.squeezePos + take), offset);
      this.squeezePos += take;
      offset += take;
    }
  }

  /** Best-effort zeroization of buffered state. */
  clean(): void {
    this.state.fill(0n);
    this.buffer.fill(0);
    this.squeezeBuf.fill(0);
  }
}

/** Streaming hash instance (noble-hashes-compatible surface). */
export class Keccak {
  private readonly sponge: KeccakSponge;
  private readonly dkLen: number | undefined;
  /** Bytes absorbed per permutation: 136/104/72 (SHA-3), 168/136 (SHAKE). */
  readonly blockLen: number;
  private digested = false;

  constructor(blockLen: number, domainByte: number, dkLen?: number) {
    this.sponge = new KeccakSponge(blockLen, domainByte);
    this.blockLen = blockLen;
    this.dkLen = dkLen;
  }

  /** Absorbs `data`; chainable. */
  update(data: Uint8Array): this {
    this.sponge.update(data);
    return this;
  }

  /**
   * Fixed-output finish: returns `dkLen` bytes (SHA-3 widths or the XOF's
   * configured dkLen). The instance cannot absorb afterwards.
   */
  digest(): Uint8Array {
    if (this.dkLen === undefined) {
      throw new Error('xof: pass dkLen to create(), or use xofInto/squeeze');
    }
    if (this.digested) throw new Error('digest was already called');
    this.digested = true;
    const out = new Uint8Array(this.dkLen);
    this.sponge.absorbFinal(new Uint8Array(0));
    this.sponge.squeezeInto(out);
    this.sponge.clean();
    return out;
  }

  /** Squeezes exactly `buf.length` bytes from the unbounded XOF stream. */
  xofInto(buf: Uint8Array): Uint8Array {
    if (!this.digested) {
      this.digested = true;
      this.sponge.absorbFinal(new Uint8Array(0));
    }
    this.sponge.squeezeInto(buf);
    return buf;
  }

  /** Squeezes `bytes` into a fresh buffer. */
  squeeze(bytes: number): Uint8Array {
    return this.xofInto(new Uint8Array(bytes));
  }

  /** Best-effort zeroization (JS cannot guarantee it — see SECURITY.md). */
  destroy(): void {
    this.sponge.clean();
  }
}

// Sha3Fn's one-shot absorbs the concatenation of its messages — concatBytes
// with the single-message fast path folded in (was a local `first` copy).
function first(...msgs: Uint8Array[]): Uint8Array {
  if (msgs.length === 1) return msgs[0]!;
  return concatBytes(...msgs);
}

type Sha3Fn = {
  (...msgs: Uint8Array[]): Uint8Array;
  blockLen: number;
  create(): Keccak;
};

type ShakeFn = {
  // One-shot requires an output length: the runtime throws without dkLen, so
  // the type must not pretend the call is legal. Streaming via .create()
  // keeps dkLen optional (length is then required at digest() time).
  (msg: Uint8Array, opts: { dkLen: number }): Uint8Array;
  blockLen: number;
  create(opts?: { dkLen?: number }): Keccak;
};

function wrapSha3(blockLen: number, outLen: number): Sha3Fn {
  const fn = ((...msgs: Uint8Array[]) => {
    const h = new Keccak(blockLen, 0x06, outLen);
    h.update(first(...msgs));
    return h.digest();
  }) as Sha3Fn;
  fn.blockLen = blockLen;
  fn.create = () => new Keccak(blockLen, 0x06, outLen);
  return fn;
}

function wrapShake(blockLen: number, domainByte = 0x1f): ShakeFn {
  const fn = ((msg: Uint8Array, opts: { dkLen: number }) => {
    const h = new Keccak(blockLen, domainByte, opts.dkLen);
    h.update(msg);
    return h.digest();
  }) as ShakeFn;
  fn.blockLen = blockLen;
  fn.create = (o?: { dkLen?: number }) => new Keccak(blockLen, domainByte, o?.dkLen);
  return fn;
}

/** SHA3-256 over the concatenation of the messages. */
export const sha3_256: Sha3Fn = wrapSha3(136, 32);
/** SHA3-384 over the concatenation of the messages. */
export const sha3_384: Sha3Fn = wrapSha3(104, 48);
/** SHA3-512 over the concatenation of the messages. */
export const sha3_512: Sha3Fn = wrapSha3(72, 64);
/** SHAKE128 XOF (rate 168). One-shot with `shake128(msg, {dkLen})`. */
export const shake128: ShakeFn = wrapShake(168);
/** SHAKE256 XOF (rate 136). One-shot with `shake256(msg, {dkLen})`. */
export const shake256: ShakeFn = wrapShake(136);

// -------------------------------------------------------------- TurboSHAKE --
// TurboSHAKE (RFC 9861) is KangarooTwelve's leaf function: a Keccak sponge
// over the ROUND-REDUCED 12-round Keccak-p[1600] (KP), with the standard
// rates (128: 168 B like SHAKE128, 256: 136 B like SHAKE256) and a
// message-controlled domain byte D ∈ [0x01, 0x7f] replacing SHAKE's fixed
// 0x1f. Per RFC 9861 §5.1 the D byte integrates the first padding bit, so
// the pad is exactly `M || D || 0* || 0x80` — a plain FIPS 202 multi-rate
// pad with a different domain byte. RFC 9861 §5 KATs (D = 0x1f and others)
// pin the construction byte-for-byte.

/** One-shot TurboSHAKE per RFC 9861: `TurboSHAKE(M, D, L)`. The D byte is
 * absorbed as message data (its low bit doubles as the first pad bit per
 * §5.1) and the pad itself is the plain zero run + 0x80. */
function turboShake(msg: Uint8Array, rate: number, domain: number, dkLen: number): Uint8Array {
  // RFC 9861 §5.1: D ∈ [0x01, 0x7f] — nonzero (it carries the first pad
  // bit) and MSB-clear (it must leave room for the pad's trailing bit).
  if (domain < 0x01 || domain > 0x7f) {
    throw new Error(`turboShake: domain byte ${domain} outside [0x01, 0x7f]`);
  }
  const sponge = new KeccakSponge(rate, 0x00, 12);
  sponge.update(msg);
  sponge.update(Uint8Array.of(domain));
  sponge.absorbFinal(new Uint8Array(0));
  const out = new Uint8Array(dkLen);
  sponge.squeezeInto(out);
  sponge.clean();
  return out;
}

/** One-shot TurboSHAKE128 (rate 168, RFC 9861). Pass `{dkLen}`; the domain
 * byte defaults to 0x1f and must stay in [0x01, 0x7f]. */
export const turboShake128 = (
  msg: Uint8Array,
  opts: { dkLen: number; domain?: number }
): Uint8Array => turboShake(msg, 168, opts.domain ?? 0x1f, opts.dkLen);
/** One-shot TurboSHAKE256 (rate 136, RFC 9861). Pass `{dkLen}`; the domain
 * byte defaults to 0x1f and must stay in [0x01, 0x7f]. */
export const turboShake256 = (
  msg: Uint8Array,
  opts: { dkLen: number; domain?: number }
): Uint8Array => turboShake(msg, 136, opts.domain ?? 0x1f, opts.dkLen);
