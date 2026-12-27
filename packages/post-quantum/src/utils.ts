// Shared byte utilities. Hex, concatenation, XOR, constant-time comparison
// and best-effort wiping — the same semantics as the Dart twin so
// cross-language tests can rely on identical behavior.

/** Cryptographically secure random bytes (node:crypto or WebCrypto). */
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length !== b.length) {
    throw new Error(`xorBytes: length mismatch ${a.length} != ${b.length}`);
  }
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    const x = a[i]!;
    const y = b[i]!;
    out[i] = x ^ y;
  }
  return out;
}

/** Constant-time equality: always scans every byte regardless of input. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    const x = a[i]!;
    const y = b[i]!;
    diff |= x ^ y;
  }
  return diff === 0;
}

/**
 * Best-effort zeroization. JavaScript cannot reliably wipe memory (JIT
 * copies, GC moves), so treat this as a hint, not a guarantee. See
 * SECURITY.md at the repository root.
 */
export function wipe(bytes: Uint8Array): void {
  bytes.fill(0);
}

const HEX = '0123456789abcdef';

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) {
    out += HEX[b >> 4]! + HEX[b & 15]!;
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[\s_]/g, '').toLowerCase();
  if (clean.length % 2 !== 0) {
    throw new Error('hex string has odd length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hiHex = clean[2 * i]!;
    const loHex = clean[2 * i + 1]!;
    const hi = parseInt(hiHex, 16);
    const lo = parseInt(loHex, 16);
    if (Number.isNaN(hi) || Number.isNaN(lo)) {
      throw new Error(`invalid hex at offset ${2 * i}`);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

// ---- argument validation --------------------------------------------------

export function abytes(bytes: Uint8Array, length: number | undefined, title = 'bytes'): void {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error(`"${title}" expected Uint8Array, got ${typeof bytes}`);
  }
  if (length !== undefined && bytes.length !== length) {
    throw new Error(`"${title}" expected ${length} bytes, got ${bytes.length}`);
  }
}

export function anumber(n: unknown, title = 'number'): asserts n is number {
  if (typeof n !== 'number' || !Number.isSafeInteger(n)) {
    throw new Error(`"${title}" expected safe integer, got ${typeof n}`);
  }
}

export function asciiToBytes(ascii: string): Uint8Array {
  const out = new Uint8Array(ascii.length);
  for (let i = 0; i < ascii.length; i++) {
    const c = ascii.charCodeAt(i);
    if (c > 127) throw new Error('asciiToBytes: non-ASCII character');
    out[i] = c;
  }
  return out;
}

/** Detached copy. */
export function copyBytes(bytes: Uint8Array): Uint8Array {
  return bytes.slice();
}

/** Bigint from little-endian `bytes[start..end)` (was local in falcon/x25519). */
export function bytesToNumberLE(bytes: Uint8Array, start = 0, end = bytes.length): bigint {
  let r = 0n;
  for (let i = end - 1; i >= start; i--) r = (r << 8n) | BigInt(bytes[i]!);
  return r;
}

/** Bigint from big-endian bytes (was local in slh-dsa). */
export function bytesToNumberBE(bytes: Uint8Array): bigint {
  let r = 0n;
  for (const b of bytes) r = (r << 8n) | BigInt(b);
  return r;
}

/** Big-endian encoding of a u32 into exactly `length` bytes (was local in slh-dsa). */
export function numberToBytesBE(n: number, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = n;
  for (let i = length - 1; i >= 0; i--, v >>>= 8) out[i] = v & 0xff;
  return out;
}

/** I2OSP (RFC 8017 §4.1): big-endian encoding of a non-negative integer into
 * exactly `length` bytes. HPKE uses it for suite ids, labels and counters;
 * range-checked so a too-large value can never silently truncate. */
export function i2osp(value: number, length: number): Uint8Array {
  anumber(value, 'i2osp.value');
  anumber(length, 'i2osp.length');
  if (value < 0) throw new Error(`i2osp: negative value ${value}`);
  let max = 1;
  for (let i = 0; i < length; i++) max *= 256;
  if (value >= max) {
    throw new Error(`i2osp: value ${value} does not fit in ${length} byte(s)`);
  }
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--, v >>>= 8) out[i] = v & 0xff;
  return out;
}

/** Bytes of an ASCII string; HPKE's suite ids and labels are ASCII. */
export function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0x7f) throw new Error(`asciiBytes: non-ASCII char at ${i}`);
    out[i] = c;
  }
  return out;
}

/** Best-effort wipe of buffers, arrays of buffers, undefined and null. */
export function cleanBytes(...list: any[]): void {
  for (const item of list) {
    if (item === undefined || item === null) continue;
    // Any typed-array view (Uint8Array, Uint16Array, Int32Array, ...) — ML-DSA
    // keeps centered-representative polynomials in Int32Array.
    if (ArrayBuffer.isView(item) && !(item instanceof DataView)) (item as any).fill(0);
    else if (Array.isArray(item)) cleanBytes(...item);
  }
}

export function getMask(bits: number): number {
  anumber(bits, 'bits');
  if (bits <= 0 || bits > 32) throw new Error(`getMask: expected bits in [1..32], got ${bits}`);
  return bits === 32 ? 0xffffffff : ~(-1 << bits) >>> 0;
}

// ---- coders ---------------------------------------------------------------

/** Maps values of type A to bytes / bytes back to values of type B. */
export type Coder<A, B> = {
  encode: (from: A) => Uint8Array;
  decode: (to: Uint8Array) => B;
};

/** Per-coefficient coder (value -> value), e.g. FIPS 203 compress/decompress. */
export type CoefCoder = {
  encode: (from: number) => number;
  decode: (from: number) => number;
};

/** Coder with a statically known byte length. */
export type BytesCoderLen<B> = Coder<B, B> & { bytesLen: number };

/** Identity coder for a raw byte slice of fixed length (copies on decode). */
export function bytesCoder(n: number): BytesCoderLen<Uint8Array> {
  return {
    bytesLen: n,
    encode: (b: Uint8Array) => {
      abytes(b, n, 'bytesCoder');
      return Uint8Array.from(b);
    },
    decode: (b: Uint8Array) => {
      abytes(b, n, 'bytesCoder');
      return Uint8Array.from(b);
    },
  };
}

/** Concatenates coders (and raw byte-length numbers); encode takes an array. */
export function splitCoder(name: string, ...items: BytesCoderLen<any>[]): BytesCoderLen<any[]> {
  const bytesLen = items.reduce((acc, i) => acc + i.bytesLen, 0);
  return {
    bytesLen,
    encode: (from: any[]): Uint8Array => {
      if (from.length !== items.length) {
        throw new Error(`${name}: expected ${items.length} elements, got ${from.length}`);
      }
      const out = new Uint8Array(bytesLen);
      let pos = 0;
      for (let i = 0; i < items.length; i++) {
        const encoded = items[i]!.encode(from[i]);
        if (encoded.length !== items[i]!.bytesLen) {
          throw new Error(`${name}: coder ${i} encoded to wrong length`);
        }
        out.set(encoded, pos);
        pos += encoded.length;
      }
      return out;
    },
    decode: (to: Uint8Array): any[] => {
      abytes(to, bytesLen, name);
      const out: any[] = [];
      let pos = 0;
      for (const item of items) {
        out.push(item.decode(to.subarray(pos, pos + item.bytesLen)));
        pos += item.bytesLen;
      }
      return out;
    },
  };
}

/** Repeats one coder `count` times (vector of polynomials etc.). */
export function vecCoder<B>(coder: BytesCoderLen<B>, count: number): BytesCoderLen<B[]> {
  return splitCoder('vec', ...Array(count).fill(coder));
}

// ---- signature options (ML-DSA / SLH-DSA shared) ---------------------------

/** Verification options shared by the signature APIs. */
export type VerOpts = {
  /** Optional application-defined context string (<= 255 bytes). */
  context?: Uint8Array;
};
/** Signing options shared by the signature APIs. */
export type SigOpts = VerOpts & {
  /** Optional extra entropy, or `false` for deterministic (non-randomized) signing. */
  extraEntropy?: Uint8Array | false;
};

const SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze(['context', 'extraEntropy'] as const);
const VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(['context'] as const);

function checkOptKeys<T extends object>(opts: T, allowed: readonly string[]): T {
  if (opts instanceof Uint8Array) throw new TypeError('"opts" expected object, got Uint8Array');
  if (typeof opts !== 'object' || opts === null) {
    throw new TypeError('"opts" expected object');
  }
  const proto = Object.getPrototypeOf(opts);
  // Options are security parameters: restricting the bag to own properties prevents values
  // injected through Object.prototype from silently changing signing behavior.
  if (proto !== null && proto !== Object.prototype) {
    throw new TypeError('"opts" expected a plain object');
  }
  const normalized = Object.assign(Object.create(null), opts) as Record<string, unknown>;
  for (const [k, v] of Object.entries(normalized)) {
    if (v === undefined) continue; // present-but-undefined == omission
    if (!allowed.includes(k)) {
      throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(', '));
    }
  }
  return Object.freeze(normalized) as T;
}

/** Validates common verification options; unknown keys throw. */
export function validateVerOpts(opts: VerOpts = {}, allowed: readonly string[] = VER_OPT_KEYS): VerOpts {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== undefined) abytes(normalized.context, undefined, 'opts.context');
  return normalized;
}

/** Validates common signing options; unknown keys throw. */
export function validateSigOpts(
  opts: SigOpts = {},
  allowed: readonly string[] = SIG_OPT_KEYS
): SigOpts {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== undefined) abytes(normalized.context, undefined, 'opts.context');
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== undefined) {
    abytes(normalized.extraEntropy, undefined, 'opts.extraEntropy');
  }
  return normalized;
}

/**
 * Builds the domain-separated message payload for the pure sign/verify paths
 * (FIPS 204 §5.3): `0x00 || len(ctx) || ctx || msg`. Context length 255 is
 * valid; only longer is rejected.
 */
export function getMessage(msg: Uint8Array, ctx: Uint8Array = new Uint8Array(0)): Uint8Array {
  abytes(msg, undefined, 'msg');
  abytes(ctx, undefined, 'ctx');
  if (ctx.length > 255) throw new RangeError('context should be 255 bytes or less');
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
