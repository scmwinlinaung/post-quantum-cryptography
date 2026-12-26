// SHA-2 (FIPS 180-4): SHA-256 and SHA-512 — owned pure-TypeScript
// implementation, a line-for-line twin of the Dart package's
// lib/src/hashes/sha2.dart. SHA-512 works over hi/lo 32-bit word pairs
// (JS Numbers cannot hold u64 words exactly); SHA-256 over plain 32-bit
// words. Both are pinned by the committed CAVP/ACVP vectors and the
// cross-language golden fixtures.
//
// The public surface mirrors the owned hash.ts conventions plus the
// streaming hooks SLH-DSA's SHA2 contexts need: `.create()`, `.update()`,
// `.digest()`, `.digestInto()`, `.clone()`, `._cloneInto()`, `.destroy()`.
// Not constant-time.

// Round / IV constants are derived at import from the FIPS 180-4
// definitions — the first 32/64 fractional bits of the cube/square roots of
// the first primes — rather than shipped as literal tables, so the derivation
// itself is the checkable source. The digests are gated by the committed
// NIST ACVP groups and RFC 6234 vectors in the test suite.

/** floor(p^(1/3) * 2^bits) via integer Newton iteration (exact). */
function icbrt(p: number, bits: number): bigint {
  const n = BigInt(p) << BigInt(3 * bits); // p * 2^(3*bits): cbrt = cbrt(p) * 2^bits
  let y = BigInt(Math.ceil(Math.cbrt(p) * 2 ** 10)) << BigInt(bits - 10);
  let x: bigint;
  do {
    x = y;
    y = (2n * x + n / (x * x)) / 3n;
  } while (y < x);
  return x; // floor root
}

/** floor(p^(1/2) * 2^bits) via integer Newton iteration (exact). */
function isqrt(p: number, bits: number): bigint {
  const n = BigInt(p) << BigInt(2 * bits);
  let y = BigInt(Math.ceil(Math.sqrt(p) * 2 ** 10)) << BigInt(bits - 10);
  let x: bigint;
  do {
    x = y;
    y = (x + n / x) / 2n;
  } while (y < x);
  return x;
}

const _2_32 = 2 ** 32;
const _2_32n = BigInt(_2_32);

/** First 64 fractional bits (u32 each) of cube roots of first 80 primes. */
const SHA512_K = /* @__PURE__ */ (() => {
  const K = new Uint32Array(160);
  for (let p = 2, i = 0; i < 160; p++) {
    let d = 2;
    while (p % d) d++;
    if (d < p) continue; // smallest divisor > 1 is p itself for primes
    const root = icbrt(p, 64);
    K[i++] = Number(root / _2_32n);
    K[i++] = Number(root % _2_32n);
  }
  return K;
})();

/** First 32 fractional bits of cube roots of first 64 primes (SHA-256 K). */
const SHA256_K = /* @__PURE__ */ (() => {
  const K = new Int32Array(64); // Int32Array store wraps mod 2^32
  for (let p = 2, i = 0; i < 64; p++) {
    let d = 2;
    while (p % d) d++;
    if (d < p) continue;
    K[i++] = Number(icbrt(p, 32) % _2_32n);
  }
  return K;
})();

/** IVs: first 32/64 fractional bits of square roots of consecutive primes,
 * starting from the `skip`-th prime (0-based). SHA-256/SHA-512 use the first
 * eight primes; SHA-384 (FIPS 180-4 §5.3.3) uses the NINTH through
 * sixteenth primes. */
function sqrtIv(bits: number, words: number, skip = 0): Uint32Array {
  const iv = new Uint32Array(words);
  for (let p = 2, i = 0, seen = 0; i < words; p++) {
    let d = 2;
    while (p % d) d++;
    if (d < p) continue;
    if (seen++ < skip) continue;
    const root = isqrt(p, bits);
    if (bits === 32) iv[i++] = Number(root % _2_32n);
    else {
      iv[i++] = Number(root / _2_32n);
      iv[i++] = Number(root % _2_32n);
    }
  }
  return iv;
}

const SHA256_IV = /* @__PURE__ */ sqrtIv(32, 8);
const SHA512_IV = /* @__PURE__ */ sqrtIv(64, 16);
const SHA384_IV = /* @__PURE__ */ sqrtIv(64, 16, 8);

// ---------------------------------------------------------------- SHA-256 --

/** SHA-256 compression (RFC 6234 §6.2) over a 16-word rolling schedule. */
function sha256Compress(S: Int32Array, W: Int32Array): void {
  let A = S[0]!, B = S[1]!, C = S[2]!, D = S[3]!;
  let E = S[4]!, F = S[5]!, G = S[6]!, H = S[7]!;
  let T1 = 0, T2 = 0;
  for (let i = 0; i < 64; i++) {
    const j = i & 15;
    if (i >= 16) {
      const w = W[j]!;
      const w15 = W[(j + 1) & 15]!;
      const w2 = W[(j + 14) & 15]!;
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      W[j] = (w + s0 + W[(j + 9) & 15]! + s1) | 0;
    }
    const w = W[j]!;
    T1 = (((H + SHA256_K[i]!) | 0) + w + (G ^ (E & (F ^ G)))) | 0;
    T1 = (T1 + (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7)))) | 0;
    T2 =
      ((((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) +
        ((A & B) ^ (C & (A ^ B)))) |
      0;
    H = G;
    G = F;
    F = E;
    E = (D + T1) | 0;
    D = C;
    C = B;
    B = A;
    A = (T1 + T2) | 0;
  }
  S[0] = (A + S[0]!) | 0;
  S[1] = (B + S[1]!) | 0;
  S[2] = (C + S[2]!) | 0;
  S[3] = (D + S[3]!) | 0;
  S[4] = (E + S[4]!) | 0;
  S[5] = (F + S[5]!) | 0;
  S[6] = (G + S[6]!) | 0;
  S[7] = (H + S[7]!) | 0;
}

/** Streaming SHA-256. One-shot via `sha256(...msgs)`; instances single-use. */
export class Sha256 {
  readonly blockLen = 64;
  readonly outputLen = 32;
  private readonly S = new Int32Array(8);
  private readonly buffer = new Uint8Array(64);
  private bufferPos = 0;
  private totalLen = 0;
  private finished = false;

  constructor() {
    this.S.set(SHA256_IV);
  }

  update(data: Uint8Array): this {
    if (this.finished) throw new Error('sha256: digest was already called');
    let offset = 0;
    if (this.bufferPos > 0 && this.bufferPos + data.length >= this.blockLen) {
      // Fill the partial block first.
      const take = this.blockLen - this.bufferPos;
      this.buffer.set(data.subarray(0, take), this.bufferPos);
      sha256Compress(this.S, this.blockWords(this.buffer, 0));
      this.totalLen += this.blockLen;
      this.bufferPos = 0;
      offset = take;
    }
    while (offset + this.blockLen <= data.length) {
      sha256Compress(this.S, this.blockWords(data, offset));
      this.totalLen += this.blockLen;
      offset += this.blockLen;
    }
    if (offset < data.length) {
      this.buffer.set(data.subarray(offset), this.bufferPos);
      this.bufferPos += data.length - offset;
    }
    return this;
  }

  // Per-instance message-schedule scratch — reused across blocks instead of
  // a fresh Int32Array per 64-byte compression.
  private readonly W = new Int32Array(16);

  private blockWords(data: Uint8Array, start: number): Int32Array {
    const view = new DataView(data.buffer, data.byteOffset + start, this.blockLen);
    const W = this.W;
    for (let i = 0; i < 16; i++) W[i] = view.getInt32(i * 4, false);
    return W;
  }

  digestInto(out: Uint8Array): void {
    if (this.finished) throw new Error('sha256: digest was already called');
    if (out.length < this.outputLen) throw new Error('sha256: output buffer too small');
    this.finished = true;
    // Padding: 0x80, zeros, 64-bit big-endian bit length. FIPS 180-4 §5.1.1
    // requires the FULL 64-bit length — the high word is nonzero from 2^29
    // bytes (512 MiB) up. (bits stays an exact double below 2^53, i.e. for
    // every message up to 2^50 bytes.)
    this.buffer[this.bufferPos] = 0x80;
    const bits = (this.totalLen + this.bufferPos) * 8;
    const bitsHigh = Math.floor(bits / _2_32);
    const bitsLow = bits % _2_32;
    if (this.bufferPos + 9 > this.blockLen) {
      // Terminator does not fit: pad this block, compress, pad another.
      for (let i = this.bufferPos + 1; i < this.blockLen; i++) this.buffer[i] = 0;
      sha256Compress(this.S, this.blockWords(this.buffer, 0));
      this.buffer.fill(0);
      const view2 = new DataView(this.buffer.buffer);
      view2.setUint32(this.blockLen - 8, bitsHigh, false);
      view2.setUint32(this.blockLen - 4, bitsLow, false);
    } else {
      for (let i = this.bufferPos + 1; i < this.blockLen - 4; i++) this.buffer[i] = 0;
      const view = new DataView(this.buffer.buffer);
      view.setUint32(this.blockLen - 8, bitsHigh, false);
      view.setUint32(this.blockLen - 4, bitsLow, false);
    }
    sha256Compress(this.S, this.blockWords(this.buffer, 0));
    const outView = new DataView(out.buffer, out.byteOffset, out.byteLength);
    for (let i = 0; i < 8; i++) outView.setUint32(i * 4, this.S[i]! >>> 0, false);
  }

  digest(): Uint8Array {
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }

  _cloneInto(to?: Sha256): Sha256 {
    const t = to ?? new Sha256();
    t.S.set(this.S);
    t.buffer.set(this.buffer);
    t.bufferPos = this.bufferPos;
    t.totalLen = this.totalLen;
    t.finished = this.finished;
    return t;
  }

  clone(): Sha256 {
    return this._cloneInto();
  }

  /** Best-effort zeroization (JS cannot guarantee it — see SECURITY.md). */
  destroy(): void {
    this.S.fill(0);
    this.buffer.fill(0);
    this.bufferPos = 0;
  }
}

// ---------------------------------------------------------------- SHA-512 --

/** SHA-512 compression (RFC 6234 §6.4) over hi/lo u32 halves. */
function sha512Compress(S: Int32Array, Wh: Uint32Array, Wl: Uint32Array): void {
  let Ah = S[0]! | 0, Al = S[1]! | 0;
  let Bh = S[2]! | 0, Bl = S[3]! | 0;
  let Ch = S[4]! | 0, Cl = S[5]! | 0;
  let Dh = S[6]! | 0, Dl = S[7]! | 0;
  let Eh = S[8]! | 0, El = S[9]! | 0;
  let Fh = S[10]! | 0, Fl = S[11]! | 0;
  let Gh = S[12]! | 0, Gl = S[13]! | 0;
  let Hh = S[14]! | 0, Hl = S[15]! | 0;
  for (let i = 0; i < 80; i++) {
    const j = i & 15;
    if (i >= 16) {
      // W[j] += sigma0(W[j+1]) + W[j+9] + sigma1(W[j+14])
      const xh = Wh[(j + 1) & 15]!;
      const xl = Wl[(j + 1) & 15]!;
      const yh = Wh[(j + 14) & 15]!;
      const yl = Wl[(j + 14) & 15]!;
      const s0h = (xh >>> 1) ^ (xl << 31) ^ (xh >>> 8) ^ (xl << 24) ^ (xh >>> 7);
      const s0l = (xh << 31) ^ (xl >>> 1) ^ (xh << 24) ^ (xl >>> 8) ^ (xh << 25) ^ (xl >>> 7);
      const s1h = (yh >>> 19) ^ (yl << 13) ^ (yh << 3) ^ (yl >>> 29) ^ (yh >>> 6);
      const s1l = (yh << 13) ^ (yl >>> 19) ^ (yh >>> 29) ^ (yl << 3) ^ (yh << 26) ^ (yl >>> 6);
      const lo = Wl[(j + 9) & 15]! + Wl[j]! + (s0l >>> 0) + (s1l >>> 0);
      Wh[j] = Wh[(j + 9) & 15]! + Wh[j]! + s0h + s1h + ((lo / _2_32) | 0);
      Wl[j] = lo;
    }
    // Sigma1 = rotr 14 ^ rotr 18 ^ rotr 41
    const S1h = (Eh >>> 14) ^ (El << 18) ^ (Eh >>> 18) ^ (El << 14) ^ (Eh << 23) ^ (El >>> 9);
    const S1l = (Eh << 18) ^ (El >>> 14) ^ (Eh << 14) ^ (El >>> 18) ^ (Eh >>> 9) ^ (El << 23);
    const t1l =
      (Hl >>> 0) + SHA512_K[2 * i + 1]! + Wl[j]! +
      ((Gl ^ (El & (Fl ^ Gl))) >>> 0) + (S1l >>> 0);
    const T1h =
      Hh + SHA512_K[2 * i]! + Wh[j]! + (Gh ^ (Eh & (Fh ^ Gh))) + S1h;
    // Sigma0 = rotr 28 ^ rotr 34 ^ rotr 39
    const S0h = (Ah >>> 28) ^ (Al << 4) ^ (Ah << 30) ^ (Al >>> 2) ^ (Ah << 25) ^ (Al >>> 7);
    const S0l = (Ah << 4) ^ (Al >>> 28) ^ (Ah >>> 2) ^ (Al << 30) ^ (Ah >>> 7) ^ (Al << 25);
    const MAJh = (Ah & Bh) ^ (Ch & (Ah ^ Bh));
    const MAJl = (Al & Bl) ^ (Cl & (Al ^ Bl));
    Hh = Gh;
    Hl = Gl;
    Gh = Fh;
    Gl = Fl;
    Fh = Eh;
    Fl = El;
    const el = (Dl >>> 0) + t1l;
    Eh = (Dh + T1h + ((el / _2_32) | 0)) | 0;
    El = el | 0;
    Dh = Ch;
    Dl = Cl;
    Ch = Bh;
    Cl = Bl;
    Bh = Ah;
    Bl = Al;
    const al = t1l + (S0l >>> 0) + (MAJl >>> 0);
    Ah = (T1h + S0h + MAJh + ((al / _2_32) | 0)) | 0;
    Al = al | 0;
  }
  let l = (S[1]! >>> 0) + (Al >>> 0);
  S[0] = (S[0]! + Ah + ((l / _2_32) | 0)) | 0;
  S[1] = l | 0;
  l = (S[3]! >>> 0) + (Bl >>> 0);
  S[2] = (S[2]! + Bh + ((l / _2_32) | 0)) | 0;
  S[3] = l | 0;
  l = (S[5]! >>> 0) + (Cl >>> 0);
  S[4] = (S[4]! + Ch + ((l / _2_32) | 0)) | 0;
  S[5] = l | 0;
  l = (S[7]! >>> 0) + (Dl >>> 0);
  S[6] = (S[6]! + Dh + ((l / _2_32) | 0)) | 0;
  S[7] = l | 0;
  l = (S[9]! >>> 0) + (El >>> 0);
  S[8] = (S[8]! + Eh + ((l / _2_32) | 0)) | 0;
  S[9] = l | 0;
  l = (S[11]! >>> 0) + (Fl >>> 0);
  S[10] = (S[10]! + Fh + ((l / _2_32) | 0)) | 0;
  S[11] = l | 0;
  l = (S[13]! >>> 0) + (Gl >>> 0);
  S[12] = (S[12]! + Gh + ((l / _2_32) | 0)) | 0;
  S[13] = l | 0;
  l = (S[15]! >>> 0) + (Hl >>> 0);
  S[14] = (S[14]! + Hh + ((l / _2_32) | 0)) | 0;
  S[15] = l | 0;
}

/** Streaming SHA-512 over split u32 halves. Instances single-use.
 * SHA-384 shares this machinery (FIPS 180-4 §6.4): different IV (ninth
 * through sixteenth primes) and a 48-byte truncation. */
export class Sha512 {
  readonly blockLen = 128;
  readonly outputLen: number;
  protected readonly S = new Int32Array(16);
  protected readonly buffer = new Uint8Array(128);
  protected bufferPos = 0;
  protected totalLen = 0;
  protected finished = false;
  protected readonly algName: string;

  constructor(iv: Uint32Array = SHA512_IV, outputLen = 64, algName = 'sha512') {
    this.S.set(iv);
    this.outputLen = outputLen;
    this.algName = algName;
  }

  update(data: Uint8Array): this {
    if (this.finished) throw new Error(`${this.algName}: digest was already called`);
    let offset = 0;
    if (this.bufferPos > 0 && this.bufferPos + data.length >= this.blockLen) {
      const take = this.blockLen - this.bufferPos;
      this.buffer.set(data.subarray(0, take), this.bufferPos);
      this.compressBuffer(this.buffer, 0);
      this.totalLen += this.blockLen;
      this.bufferPos = 0;
      offset = take;
    }
    while (offset + this.blockLen <= data.length) {
      this.compressBuffer(data, offset);
      this.totalLen += this.blockLen;
      offset += this.blockLen;
    }
    if (offset < data.length) {
      this.buffer.set(data.subarray(offset), this.bufferPos);
      this.bufferPos += data.length - offset;
    }
    return this;
  }

  // Per-instance message-schedule scratch — reused across blocks instead of
  // fresh Uint32Arrays per 128-byte compression.
  private readonly Wh = new Uint32Array(16);
  private readonly Wl = new Uint32Array(16);

  private compressBuffer(data: Uint8Array, start: number): void {
    const view = new DataView(data.buffer, data.byteOffset + start, this.blockLen);
    const Wh = this.Wh;
    const Wl = this.Wl;
    for (let i = 0; i < 16; i++) {
      Wh[i] = view.getUint32(i * 8, false);
      Wl[i] = view.getUint32(i * 8 + 4, false);
    }
    sha512Compress(this.S, Wh, Wl);
  }

  digestInto(out: Uint8Array): void {
    if (this.finished) throw new Error(`${this.algName}: digest was already called`);
    if (out.length < this.outputLen) throw new Error(`${this.algName}: output buffer too small`);
    this.finished = true;
    const bits = (this.totalLen + this.bufferPos) * 8;
    const bitsLow = bits % _2_32;
    const bitsHigh = Math.floor(bits / _2_32) % _2_32;
    this.buffer[this.bufferPos] = 0x80;
    if (this.bufferPos + 17 > this.blockLen) {
      for (let i = this.bufferPos + 1; i < this.blockLen; i++) this.buffer[i] = 0;
      this.compressBuffer(this.buffer, 0);
      this.buffer.fill(0);
    } else {
      for (let i = this.bufferPos + 1; i < this.blockLen - 16; i++) this.buffer[i] = 0;
    }
    const view = new DataView(this.buffer.buffer);
    view.setUint32(this.blockLen - 16, 0, false);
    view.setUint32(this.blockLen - 12, 0, false);
    view.setUint32(this.blockLen - 8, bitsHigh, false);
    view.setUint32(this.blockLen - 4, bitsLow, false);
    this.compressBuffer(this.buffer, 0);
    const outView = new DataView(out.buffer, out.byteOffset, out.byteLength);
    for (let i = 0; i < this.outputLen / 4; i++) outView.setUint32(i * 4, this.S[i]! >>> 0, false);
  }

  digest(): Uint8Array {
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }

  _cloneInto(to?: Sha512): Sha512 {
    const t = to ?? new Sha512();
    t.S.set(this.S);
    t.buffer.set(this.buffer);
    t.bufferPos = this.bufferPos;
    t.totalLen = this.totalLen;
    t.finished = this.finished;
    return t;
  }

  clone(): Sha512 {
    return this._cloneInto();
  }

  destroy(): void {
    this.S.fill(0);
    this.buffer.fill(0);
    this.bufferPos = 0;
  }
}

/** Streaming SHA-384 (FIPS 180-4 §6.4): SHA-512 machinery over the
 * ninth-through-sixteenth-prime IV, output truncated to 48 bytes. */
export class Sha384 extends Sha512 {
  constructor() {
    super(SHA384_IV, 48, 'sha384');
  }
}

// ------------------------------------------------------------------- HMAC --

/** Minimal hash-function interface accepted by `hmac` and SLH-DSA contexts. */
export type Sha2HashFn = {
  /** Fresh streaming instance. */
  create(): Sha256 | Sha512;
  /** Bytes absorbed per compression round. */
  blockLen: number;
  /** Digest size in bytes. */
  outputLen: number;
};

/** HMAC (RFC 2104) over SHA-256 or SHA-512. Instances single-use. */
export class Hmac {
  private readonly iHash: Sha256 | Sha512;
  private readonly oHash: Sha256 | Sha512;
  private finished = false;

  constructor(hashFn: Sha2HashFn, key: Uint8Array) {
    const blockLen = hashFn.blockLen;
    let k = key;
    if (k.length > blockLen) k = hashFn.create().update(k).digest();
    const padded = new Uint8Array(blockLen);
    padded.set(k);
    const inner = new Uint8Array(blockLen);
    const outer = new Uint8Array(blockLen);
    for (let i = 0; i < blockLen; i++) {
      const b = padded[i]!;
      inner[i] = b ^ 0x36;
      outer[i] = b ^ 0x5c;
    }
    this.iHash = hashFn.create().update(inner);
    this.oHash = hashFn.create().update(outer);
  }

  update(data: Uint8Array): this {
    if (this.finished) throw new Error('hmac: digest was already called');
    this.iHash.update(data);
    return this;
  }

  digest(): Uint8Array {
    if (this.finished) throw new Error('hmac: digest was already called');
    this.finished = true;
    const inner = this.iHash.digest();
    return this.oHash.update(inner).digest();
  }

  destroy(): void {
    this.iHash.destroy();
    this.oHash.destroy();
  }
}

function hmacDigest(hashFn: Sha2HashFn, key: Uint8Array, ...msgs: Uint8Array[]): Uint8Array {
  const h = new Hmac(hashFn, key);
  for (const m of msgs) h.update(m);
  const out = h.digest();
  h.destroy();
  return out;
}

function hmacCreate(hashFn: Sha2HashFn, key: Uint8Array): Hmac {
  return new Hmac(hashFn, key);
}

type HmacFn = {
  (hashFn: Sha2HashFn, key: Uint8Array, ...msgs: Uint8Array[]): Uint8Array;
  create: (hashFn: Sha2HashFn, key: Uint8Array) => Hmac;
};

/** HMAC over a SHA-2 hash: `hmac(sha256, key, msg...)`. */
export const hmac: HmacFn = Object.assign(hmacDigest, { create: hmacCreate });

// ----------------------------------------------------------- one-shot API --

type Sha2Fn<T extends Sha256 | Sha512> = {
  (...msgs: Uint8Array[]): Uint8Array;
  blockLen: number;
  outputLen: number;
  create(): T;
};

function wrap<T extends Sha256 | Sha512>(make: () => T, blockLen: number, outputLen: number): Sha2Fn<T> {
  const fn = ((...msgs: Uint8Array[]) => {
    const h = make();
    for (const m of msgs) h.update(m);
    return h.digest();
  }) as Sha2Fn<T>;
  fn.blockLen = blockLen;
  fn.outputLen = outputLen;
  fn.create = make;
  return fn;
}

/** SHA-256 over the concatenation of the messages. */
export const sha256: Sha2Fn<Sha256> = wrap(() => new Sha256(), 64, 32);
/** SHA-512 over the concatenation of the messages. */
export const sha512: Sha2Fn<Sha512> = wrap(() => new Sha512(), 128, 64);
/** SHA-384 over the concatenation of the messages. */
export const sha384: Sha2Fn<Sha384> = wrap(() => new Sha384(), 128, 48);
