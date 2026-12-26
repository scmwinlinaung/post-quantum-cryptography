// COSE_Key (CBOR Object Signing and Encryption, RFC 9052) encoding for
// ML-DSA keys per RFC 9964 — the AKP (Algorithm Key Pair) key type. Owned
// pure-TypeScript implementation, the exact twin of the Dart package's
// lib/src/cose.dart.
//
// COSE_Key structure (RFC 9964 §7):
//   { 1: 7 (kty = AKP), 3: alg (-48/-49/-50 per set),
//     -1: publicKey (REQUIRED, bstr), [-2: seed (OPTIONAL, 32-byte bstr)] }
//
// Scope cut (documented): only CANONICAL CBOR is produced and accepted —
// definite lengths, shortest-form length encoding, integer labels. The RFC's
// own examples are canonical, so interop with conformant implementations is
// unaffected. ML-DSA seeds are returned but never expanded at decode time
// (RFC 9964 §7.3/7.4: expansion happens at first use).
//
// NOT constant-time (JS BigInt leaks timing — see SECURITY.md). Only public
// material and structural bytes flow through this module; seeds pass through
// without inspection.

import { abytes } from './utils.js';
import type { MlDsa } from './ml-dsa.js';

/** COSE kty value for AKP (Algorithm Key Pair) — RFC 9964 §8.1.2. */
export const COSE_KEY_TYPE_AKP = 7;
/** COSE alg values per parameter set — RFC 9964 §8.1.1 / IANA registry. */
export const COSE_ALG_ML_DSA_44 = -48;
export const COSE_ALG_ML_DSA_65 = -49;
export const COSE_ALG_ML_DSA_87 = -50;

const ML_DSA_ALG: Record<number, number> = { 44: -48, 65: -49, 87: -50 };
const ML_DSA_SEED_LEN = 32;

const COSE_LABEL_KTY = 1;
const COSE_LABEL_ALG = 3;
const COSE_LABEL_PUB = -1;
const COSE_LABEL_PRIV = -2;

// --------------------------------------------------- minimal canonical CBOR --

/** CBOR major type 0 (unsigned integer), shortest-form encoding. */
function cborUint(value: number): Uint8Array {
  if (value < 0) throw new Error('cbor: unsigned expected');
  if (value < 24) return new Uint8Array([value]);
  if (value <= 0xff) return new Uint8Array([0x18, value]);
  if (value <= 0xffff) return new Uint8Array([0x19, value >> 8, value & 0xff]);
  if (value <= 0xffffffff) {
    return new Uint8Array([0x1a, value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
  }
  throw new Error(`cbor: uint ${value} exceeds 32 bits`);
}

/** CBOR major type 2 (byte string), shortest-form definite length. */
function cborBytes(content: Uint8Array): Uint8Array {
  const head = cborUint(content.length);
  head[0]! |= 0x40; // major type 2
  return new Uint8Array([...head, ...content]);
}

/** CBOR major type 5 (map) head with the exact pair count. */
function cborMapHead(pairs: number): Uint8Array {
  const head = cborUint(pairs);
  head[0]! |= 0xa0; // major type 5
  return head;
}

/** Negative CBOR integer (major type 1): value = -1 - mag. */
function cborNegative(n: number): Uint8Array {
  if (n >= 0) throw new Error('cbor: negative expected');
  const mag = -1 - n; // magnitude
  const head = cborUint(mag);
  head[0]! |= 0x20; // major type 1
  return head;
}

// ------------------------------------------------------------------- API --

function mlDsaAlgFor(dsa: MlDsa): number {
  const pkLen = dsa.lengths.publicKey;
  if (pkLen === 1312) return ML_DSA_ALG[44]!;
  if (pkLen === 1952) return ML_DSA_ALG[65]!;
  if (pkLen === 2592) return ML_DSA_ALG[87]!;
  throw new Error(`ml-dsa: unknown publicKey length ${pkLen}`);
}

function mlDsaPkLenFor(dsa: MlDsa): number {
  return dsa.lengths.publicKey;
}

/**
 * RFC 9964 §7 COSE_Key for an ML-DSA key. `seed` is optional: AKP keys carry
 * `-1` (public key) always and `-2` (32-byte seed) only when supplied.
 */
export function mlDsaToCoseKey(dsa: MlDsa, publicKey: Uint8Array, seed?: Uint8Array): Uint8Array {
  const alg = mlDsaAlgFor(dsa);
  const pkLen = mlDsaPkLenFor(dsa);
  abytes(publicKey, pkLen, 'publicKey');
  if (seed !== undefined) abytes(seed, ML_DSA_SEED_LEN, 'seed');
  const pairs = seed !== undefined ? 4 : 3;
  const parts: Uint8Array[] = [cborMapHead(pairs)];
  parts.push(cborUint(COSE_LABEL_KTY), cborUint(COSE_KEY_TYPE_AKP));
  parts.push(cborUint(COSE_LABEL_ALG), cborNegative(alg));
  parts.push(cborNegative(COSE_LABEL_PUB), cborBytes(publicKey));
  if (seed !== undefined) parts.push(cborNegative(COSE_LABEL_PRIV), cborBytes(seed));
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const part of parts) {
    out.set(part, pos);
    pos += part.length;
  }
  return out;
}

export type DecodedCoseKey = {
  publicKey: Uint8Array;
  seed?: Uint8Array;
};

/**
 * RFC 9964 §7 COSE_Key decode. Rejects non-canonical CBOR (indefinite
 * lengths, non-shortest forms), unknown labels, wrong kty/alg, and wrong
 * key lengths. The seed is returned but never expanded here.
 */
export function mlDsaFromCoseKey(
  dsa: MlDsa,
  coseKey: Uint8Array
): DecodedCoseKey {
  const alg = mlDsaAlgFor(dsa);
  const pkLen = mlDsaPkLenFor(dsa);
  if (coseKey[0] === undefined || (coseKey[0]! & 0xe0) !== 0xa0) {
    throw new Error(`cose: expected a map (major type 5), got initial byte 0x${(coseKey[0] ?? 0).toString(16)}`);
  }
  return parseCoseMap(coseKey, alg, pkLen);
}

function parseCoseMap(buf: Uint8Array, alg: number, pkLen: number): DecodedCoseKey {
  // Map head.
  const headMinor = buf[0]! & 0x1f;
  if (headMinor === 31) throw new Error('cose: indefinite map length is not allowed');
  let pos = 1;
  let pairCount: number;
  if (headMinor < 24) {
    pairCount = headMinor;
  } else if (headMinor === 24) {
    pairCount = buf[1]!;
    pos = 2;
  } else if (headMinor === 25) {
    pairCount = (buf[1]! << 8) | buf[2]!;
    pos = 3;
  } else {
    throw new Error('cose: map head length form too large');
  }
  if (pairCount < 2) throw new Error('cose: COSE_Key map needs at least kty and alg');

  let kty: number | undefined;
  let algSeen: number | undefined;
  let publicKey: Uint8Array | undefined;
  let seed: Uint8Array | undefined;
  const seen = new Set<number>();

  const readInt = (b: Uint8Array, p: number): { value: number; next: number } => {
    const major = b[p]! >> 5;
    const minor = buf[p]! & 0x1f;
    if (major !== 0 && major !== 1) throw new Error('cose: label must be an integer');
    if (minor === 31) throw new Error('cose: indefinite length is not allowed');
    let n: number;
    let next: number;
    if (minor < 24) {
      n = minor;
      next = p + 1;
    } else if (minor === 24) {
      n = buf[p + 1]!;
      next = p + 2;
    } else if (minor === 25) {
      n = (buf[p + 1]! << 8) | buf[p + 2]!;
      next = p + 3;
    } else if (minor === 26) {
      n = ((buf[p + 1]! << 24) | (buf[p + 2]! << 16) | (buf[p + 3]! << 8) | buf[p + 4]!) | 0;
      next = p + 5;
    } else {
      throw new Error('cose: integer length form too large');
    }
    return major === 0 ? { value: n, next } : { value: -1 - n, next };
  };

  const readBstr = (b: Uint8Array, p: number): { content: Uint8Array; next: number } => {
    const major = b[p]! >> 5;
    const minor = buf[p]! & 0x1f;
    if (major !== 2) throw new Error('cose: expected a byte string');
    if (minor === 31) throw new Error('cose: indefinite length is not allowed');
    let len: number;
    let next: number;
    if (minor < 24) {
      len = minor;
      next = p + 1;
    } else if (minor === 24) {
      len = buf[p + 1]!;
      next = p + 2;
    } else if (minor === 25) {
      len = (buf[p + 1]! << 8) | buf[p + 2]!;
      next = p + 3;
    } else if (minor === 26) {
      len = ((buf[p + 1]! << 24) | (buf[p + 2]! << 16) | (buf[p + 3]! << 8) | buf[p + 4]!) | 0;
      next = p + 5;
    } else {
      throw new Error('cose: byte string length form too large');
    }
    // Shortest-form canonicality: each range has exactly one valid minor.
    if (len < 24 && minor !== len) throw new Error('cose: non-canonical length encoding');
    if (len >= 24 && len < 0x100 && minor !== 24) throw new Error('cose: non-canonical length encoding');
    if (len >= 0x100 && len < 0x10000 && minor !== 25) throw new Error('cose: non-canonical length encoding');
    const content = buf.subarray(next, next + len);
    if (content.length !== len) throw new Error('cose: truncated byte string');
    return { content, next: next + len };
  };

  for (let i = 0; i < pairCount; i++) {
    const label = readInt(buf, pos);
    pos = label.next;
    if (seen.has(label.value)) throw new Error(`cose: duplicate label ${label.value}`);
    seen.add(label.value);
    switch (label.value) {
      case COSE_LABEL_KTY: {
        const v = readInt(buf, pos);
        pos = v.next;
        if (v.value !== COSE_KEY_TYPE_AKP) throw new Error(`cose: kty ${v.value} is not AKP (7)`);
        kty = v.value;
        break;
      }
      case COSE_LABEL_ALG: {
        const v = readInt(buf, pos);
        pos = v.next;
        if (v.value !== alg) throw new Error(`cose: alg ${v.value} does not match the parameter set (${alg})`);
        algSeen = v.value;
        break;
      }
      case COSE_LABEL_PUB: {
        const r = readBstr(buf, pos);
        pos = r.next;
        if (r.content.length !== pkLen) {
          throw new Error(`cose: publicKey must be ${pkLen} bytes, got ${r.content.length}`);
        }
        publicKey = r.content;
        break;
      }
      case COSE_LABEL_PRIV: {
        const r = readBstr(buf, pos);
        pos = r.next;
        if (r.content.length !== ML_DSA_SEED_LEN) {
          throw new Error(`cose: seed must be ${ML_DSA_SEED_LEN} bytes, got ${r.content.length}`);
        }
        seed = r.content;
        break;
      }
      default:
        throw new Error(`cose: unknown COSE_Key label ${label.value}`);
    }
  }
  if (kty === undefined) throw new Error('cose: kty (1) is required');
  if (algSeen === undefined) throw new Error('cose: alg (3) is required');
  if (publicKey === undefined) throw new Error('cose: publicKey (-1) is required');

  const result: DecodedCoseKey = { publicKey };
  if (seed !== undefined) result.seed = seed;
  return result;
}
