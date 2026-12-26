// X.509 SubjectPublicKeyInfo and PKCS#8 OneAsymmetricKey encodings for
// ML-KEM (RFC 9935) and ML-DSA (RFC 9881), plus PEM armor (RFC 7468) and
// base64 (RFC 4648). Owned pure-TypeScript implementation — the exact twin
// of the Dart package's lib/src/x509.dart. Validated byte-exact against the
// RFC Appendix C example vectors (vectors/x509/), including the deliberately
// inconsistent "bad private key" negatives.
//
// Conventions (RFC 9935 §4 / RFC 9881 §6):
//  - AlgorithmIdentifier parameters MUST be absent — a present NULL or any
//    other parameters field rejects;
//  - the SPKI subjectPublicKey BIT STRING carries the raw key with an
//    unused-bits octet of 0x00 and no ASN.1 wrapping;
//  - the PKCS#8 privateKey OCTET STRING wraps a DER CHOICE dispatched by TAG
//    (never by length): context [0] 0x80 = 32/64-byte seed (RECOMMENDED),
//    OCTET STRING 0x04 = expandedKey, SEQUENCE 0x30 = both (seed then
//    expandedKey);
//  - OneAsymmetricKey version 0 or 1 both accepted (the RFCs' own examples
//    use version 0 with the optional [1] publicKey present);
//  - a 'both'-format key whose expandedKey does not match its seed is
//    malformed and MUST be rejected (RFC 9881 §8.2 / RFC 9935 §8.2) — the
//    check is always performed, there is no opt-out.
//
// DER details: lengths are definite and minimal (non-minimal long-form and
// the indefinite form 0x80 both reject); every level must consume its input
// exactly (no trailing bytes anywhere).
//
// NOT constant-time (JS BigInt leaks timing — see SECURITY.md). Encoding
// operates on public material and structure; imported private keys are
// wiped on consistency-check failure.

import type { MLKEM } from './ml-kem.js';
import type { MlDsa } from './ml-dsa.js';
import { abytes, cleanBytes, concatBytes } from './utils.js';

// ---------------------------------------------------------------- DER core --

/** DER length: minimal definite form. Returns encoded length bytes. */
function derLengthEncode(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  if (len < 0x100) return new Uint8Array([0x81, len]);
  if (len < 0x10000) return new Uint8Array([0x82, len >> 8, len & 0xff]);
  throw new Error(`der: length ${len} exceeds 65535`);
}

/** DER length reader: rejects the indefinite form and non-minimal encodings. */
function derLengthDecode(buf: Uint8Array, pos: number): { len: number; next: number } {
  const first = buf[pos];
  if (first === undefined) throw new Error('der: truncated length');
  if (first < 0x80) return { len: first, next: pos + 1 };
  const n = first & 0x7f;
  if (n === 0) throw new Error('der: indefinite length is not allowed');
  if (n > 4) throw new Error(`der: length byte count ${n} exceeds 4`);
  if (buf[pos + 1] === 0) throw new Error('der: non-minimal length encoding');
  let len = 0;
  for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 1 + i]!;
  // Minimal form: the first content byte must have its high bit set.
  if (len < 1 << (8 * (n - 1))) throw new Error('der: non-minimal length encoding');
  return { len, next: pos + 1 + n };
}

/** DER TLV reader: expects exactly `tag`, returns the content slice. */
function derExpectTag(buf: Uint8Array, pos: number, tag: number, what: string): { content: Uint8Array; next: number } {
  if (buf[pos] !== tag) {
    throw new Error(
      `${what}: expected DER tag 0x${tag.toString(16)}, got 0x${(buf[pos] ?? 0).toString(16)}`,
    );
  }
  const { len, next } = derLengthDecode(buf, pos + 1);
  if (pos + 1 + (next - (pos + 1)) + len > buf.length) throw new Error(`${what}: truncated DER`);
  return { content: buf.subarray(next, next + len), next: next + len };
}

const DER_TAG_OCTET = 0x04;
const DER_TAG_BIT = 0x03;

function derEncode(tag: number, content: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([tag]), derLengthEncode(content.length), content);
}

const derSeq = (content: Uint8Array) => derEncode(0x30, content);
const derOctet = (content: Uint8Array) => derEncode(0x04, content);

/** BIT STRING with a single unused-bits octet (0x00 — keys are byte-aligned). */
const derBitString = (content: Uint8Array) => derEncode(0x03, concatBytes(new Uint8Array([0]), content));

/** INTEGER (used only for the PKCS#8 version field, values 0/1). */
const derInteger = (value: number): Uint8Array => derEncode(0x02, new Uint8Array([value]));

/** OID from dotted arcs. First arc = 40 * a + b; multi-byte base-128 arcs. */
function derOid(dotted: string): Uint8Array {
  const arcs = dotted.split('.').map((a) => {
    const n = Number(a);
    if (!Number.isInteger(n) || n < 0) throw new Error(`der: invalid OID arc "${a}"`);
    return n;
  });
  if (arcs.length < 2) throw new Error('der: OID needs at least two arcs');
  const body: number[] = [];
  body.push(40 * arcs[0]! + arcs[1]!);
  for (const arc of arcs.slice(2)) {
    if (arc === 0) {
      body.push(0);
      continue;
    }
    const chunk: number[] = [];
    let v = arc;
    while (v > 0) {
      chunk.unshift(v & 0x7f);
      v >>= 7;
    }
    for (let i = 0; i < chunk.length - 1; i++) chunk[i]! |= 0x80;
    body.push(...chunk);
  }
  return derEncode(0x06, Uint8Array.from(body));
}

/** OID reader — returns the dotted form; used to compare against the map. */
function derOidDotted(content: Uint8Array): string {
  const arcs: number[] = [Math.floor(content[0]! / 40), content[0]! % 40];
  let v = 0;
  for (let i = 1; i < content.length; i++) {
    v = (v << 7) | (content[i]! & 0x7f);
    if (!(content[i]! & 0x80)) {
      arcs.push(v);
      v = 0;
    }
  }
  return arcs.join('.');
}

// -------------------------------------------------------------- base64/PEM --

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** RFC 4648 base64 encode (with canonical padding). */
export function base64Encode(bytes: Uint8Array): string {
  let out = '';
  let v = 0;
  let bits = 0;
  for (const b of bytes) {
    v = (v << 8) | b;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += B64_ALPHABET[(v >> bits) & 63];
    }
  }
  if (bits > 0) {
    out += B64_ALPHABET[(v << (6 - bits)) & 63];
  }
  while (out.length % 4 !== 0) out += '=';
  return out;
}

/** RFC 4648 base64 decode (strict: rejects non-alphabet, misplaced padding). */
export function base64Decode(text: string): Uint8Array {
  const clean = text.replace(/[\s]/g, '');
  if (clean.length % 4 !== 0) throw new Error('base64: length must be a multiple of 4');
  let body = clean;
  let padCount = 0;
  while (body.endsWith('=')) {
    body = body.slice(0, -1);
    padCount++;
    if (padCount > 2) throw new Error('base64: too much padding');
  }
  if (body.includes('=')) throw new Error('base64: misplaced padding');
  // Padding may only strip bits from the last character (max 2 six-bit
  // groups' worth): a body that decodes to a multiple of 3 bytes with
  // padding is over-padded.
  if (padCount > 0 && (body.length * 6) % 8 === 0) {
    throw new Error('base64: over-padded input');
  }
  const out: number[] = [];
  let v = 0;
  let bits = 0;
  for (const ch of body) {
    const val = B64_ALPHABET.indexOf(ch);
    if (val === -1) throw new Error(`base64: invalid character "${ch}"`);
    v = (v << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((v >> bits) & 0xff);
    }
  }
  // Leftover bits must be zero (canonical encoding).
  if (bits > 0 && (v & ((1 << bits) - 1)) !== 0) {
    throw new Error('base64: non-canonical trailing bits');
  }
  if (padCount > 0 && body.length * 6 - bits !== (body.length * 6) - padCount * 2) {
    // (unused — kept for clarity; canonicality enforced above)
  }
  return Uint8Array.from(out);
}

/** PEM armor per RFC 7468: `-----BEGIN label-----` + base64 + `-----END label-----`. */
export function pemEncode(label: string, der: Uint8Array): string {
  const b64 = base64Encode(der);
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

/** PEM dearmor: CRLF/LF and surrounding whitespace tolerant; label strict. */
export function pemDecode(pem: string, label = 'PUBLIC KEY'): Uint8Array {
  const begin = `-----BEGIN ${label}-----`;
  const end = `-----END ${label}-----`;
  const startIdx = pem.indexOf(begin);
  const endIdx = pem.indexOf(end);
  if (startIdx === -1 || endIdx === -1) {
    throw new Error(`pem: missing ${begin} / ${end} armor`);
  }
  const body = pem.slice(startIdx + begin.length, endIdx);
  if (pem.slice(0, startIdx).trim() !== '' || pem.slice(endIdx + end.length).trim() !== '') {
    throw new Error('pem: extra content outside armor');
  }
  return base64Decode(body);
}

// ------------------------------------------------------------------- OIDs --

const ML_KEM_OIDS: Record<number, string> = {
  512: '2.16.840.1.101.3.4.4.1',
  768: '2.16.840.1.101.3.4.4.2',
  1024: '2.16.840.1.101.3.4.4.3',
};
const ML_DSA_OIDS: Record<number, string> = {
  44: '2.16.840.1.101.3.4.3.17',
  65: '2.16.840.1.101.3.4.3.18',
  87: '2.16.840.1.101.3.4.3.19',
};

// ------------------------------------------------------------------ ML-KEM --

const ML_KEM_PK_LEN: Record<number, number> = { 512: 800, 768: 1184, 1024: 1568 };

function mlKemAlgorithmIdentifier(level: number): Uint8Array {
  return derSeq(derOid(ML_KEM_OIDS[level]!));
}

/** RFC 9935 §4 SubjectPublicKeyInfo for an ML-KEM encapsulation key. */
export function mlKemToSpki(kem: MLKEM, publicKey: Uint8Array): Uint8Array {
  const level = mlKemLevelOf(kem);
  abytes(publicKey, ML_KEM_PK_LEN[level], 'publicKey');
  const spki = derSeq(concatBytes(mlKemAlgorithmIdentifier(level), derBitString(publicKey)));
  return spki;
}

/** RFC 9935 §4 SPKI decode: returns the raw encapsulation key. */
export function mlKemFromSpki(kem: MLKEM, spki: Uint8Array): Uint8Array {
  const level = mlKemLevelOf(kem);
  const top = derExpectTag(spki, 0, 0x30, 'spki');
  if (top.next !== spki.length) throw new Error('spki: trailing bytes');
  const alg = derExpectTag(top.content, 0, 0x30, 'spki AlgorithmIdentifier');
  const oid = derExpectTag(alg.content, 0, 0x06, 'spki OID');
  if (oid.next !== alg.content.length) {
    throw new Error('spki: AlgorithmIdentifier parameters must be absent');
  }
  if (derOidDotted(oid.content) !== ML_KEM_OIDS[level]) {
    throw new Error(`spki: OID ${derOidDotted(oid.content)} does not match ML-KEM-${level}`);
  }
  const bs = derExpectTag(top.content, alg.next, DER_TAG_BIT, 'spki subjectPublicKey');
  if (bs.next !== top.content.length) throw new Error('spki: trailing bytes');
  if (bs.content[0] !== 0) throw new Error('spki: BIT STRING unused bits must be 0');
  const key = bs.content.subarray(1);
  abytes(key, ML_KEM_PK_LEN[level], 'publicKey');
  return key;
}

export type Pkcs8Form = 'seed' | 'expanded' | 'both';
export type Pkcs8Opts = {
  /** Private-key representation; 'seed' is the RFC RECOMMENDED form. */
  form?: Pkcs8Form;
  /** Include the optional [1] publicKey for consistency checking. */
  includePublicKey?: boolean;
};

export type DecodedPrivateKey = {
  form: Pkcs8Form;
  seed?: Uint8Array;
  expandedKey?: Uint8Array;
  publicKey?: Uint8Array;
};

/** Parameter-set level from the encapsulation-key length (registry sizes). */
function mlKemLevelOf(kem: MLKEM): number {
  const pkLen = kem.lengths.publicKey;
  if (pkLen === 800) return 512;
  if (pkLen === 1184) return 768;
  if (pkLen === 1568) return 1024;
  throw new Error(`ml-kem: unknown publicKey length ${pkLen}`);
}

/** Parameter-set level from the verification-key length (registry sizes). */
function mlDsaLevelOf(dsa: MlDsa): number {
  const pkLen = dsa.lengths.publicKey;
  if (pkLen === 1312) return 44;
  if (pkLen === 1952) return 65;
  if (pkLen === 2592) return 87;
  throw new Error(`ml-dsa: unknown publicKey length ${pkLen}`);
}

/** RFC 9935 §6/7 PKCS#8 OneAsymmetricKey for an ML-KEM private key. */
export function mlKemToPkcs8(
  kem: MLKEM,
  key: { seed?: Uint8Array; secretKey?: Uint8Array },
  opts?: Pkcs8Opts
): Uint8Array {
  const level = mlKemLevelOf(kem);
  const form = opts?.form ?? 'seed';
  const seedLen = 64;
  const expandedLen = kem.lengths.secretKey;
  let inner: Uint8Array;
  if (form === 'seed') {
    if (key.seed === undefined) throw new Error('pkcs8: form "seed" requires { seed }');
    abytes(key.seed, seedLen, 'seed');
    inner = derEncode(0x80, key.seed);
  } else if (form === 'expanded') {
    if (key.secretKey === undefined) throw new Error('pkcs8: form "expanded" requires { secretKey }');
    abytes(key.secretKey, expandedLen, 'secretKey');
    inner = derOctet(key.secretKey);
  } else {
    if (key.seed === undefined || key.secretKey === undefined) {
      throw new Error('pkcs8: form "both" requires both { seed, secretKey }');
    }
    abytes(key.seed, seedLen, 'seed');
    abytes(key.secretKey, expandedLen, 'secretKey');
    // Consistency is the RFC's MUST (RFC 9935 §8.2): the expandedKey must be
    // exactly what the seed derives.
    const derived = kem.keygen(key.seed);
    const matches = derived.secretKey.length === key.secretKey.length &&
      derived.secretKey.every((b, i) => b === key.secretKey![i]);
    if (!matches) {
      cleanBytes(derived.publicKey, derived.secretKey);
      throw new Error('pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    cleanBytes(derived.publicKey, derived.secretKey);
    inner = derSeq(concatBytes(derOctet(key.seed), derOctet(key.secretKey)));
  }
  const optionalPub =
    opts?.includePublicKey === true
      ? derEncode(0xa1, derBitString(key.secretKey !== undefined ? kem.getPublicKey!(key.secretKey) : kem.keygen(key.seed).publicKey))
      : new Uint8Array(0);
  const version = derInteger(0);
  const algId = mlKemAlgorithmIdentifier(level);
  const oneAsymmetricKey = derSeq(concatBytes(version, algId, derOctet(inner), optionalPub));
  return oneAsymmetricKey;
}

/** RFC 9935 §6/7 PKCS#8 decode. Throws on any malformed structure, unknown
 * tag, wrong OID, or a 'both' key whose expandedKey contradicts its seed. */
export function mlKemFromPkcs8(kem: MLKEM, pkcs8: Uint8Array): DecodedPrivateKey {
  const level = mlKemLevelOf(kem);
  const expandedLen = kem.lengths.secretKey;
  const pkLen = kem.lengths.publicKey;
  const top = derExpectTag(pkcs8, 0, 0x30, 'pkcs8');
  if (top.next !== pkcs8.length) throw new Error('pkcs8: trailing bytes');
  let pos = 0;
  const version = derExpectTag(top.content, pos, 0x02, 'pkcs8 version');
  const ver = version.content[0]!;
  if (version.content.length !== 1 || ver > 1) throw new Error(`pkcs8: unsupported version ${ver}`);
  pos = version.next;
  const alg = derExpectTag(top.content, pos, 0x30, 'pkcs8 AlgorithmIdentifier');
  const oid = derExpectTag(alg.content, 0, 0x06, 'pkcs8 OID');
  if (oid.next !== alg.content.length) {
    throw new Error('pkcs8: AlgorithmIdentifier parameters must be absent');
  }
  const dotted = derOidDotted(oid.content);
  if (dotted !== ML_KEM_OIDS[level]) {
    throw new Error(`pkcs8: OID ${dotted} does not match ML-KEM-${level}`);
  }
  pos = alg.next;
  const priv = derExpectTag(top.content, pos, DER_TAG_OCTET, 'pkcs8 privateKey');
  pos = priv.next;
  let publicKey: Uint8Array | undefined;
  if (pos < top.content.length) {
    const a1 = derExpectTag(top.content, pos, 0xa1, 'pkcs8 [1] publicKey');
    const bs = derExpectTag(a1.content, 0, DER_TAG_BIT, 'pkcs8 [1] BIT STRING');
    if (bs.content[0] !== 0) throw new Error('pkcs8: BIT STRING unused bits must be 0');
    publicKey = bs.content.subarray(1);
    abytes(publicKey, pkLen, 'publicKey');
    pos = a1.next;
  }
  if (pos !== top.content.length) throw new Error('pkcs8: trailing bytes');

  const choice = priv.content;
  let form: Pkcs8Form;
  let seed: Uint8Array | undefined;
  let expandedKey: Uint8Array | undefined;
  if (choice[0] === 0x80) {
    form = 'seed';
    const r = derExpectTag(choice, 0, 0x80, 'pkcs8 seed');
    if (r.next !== choice.length) throw new Error('pkcs8: seed trailing bytes');
    abytes(r.content, 64, 'seed');
    seed = r.content;
  } else if (choice[0] === 0x04) {
    form = 'expanded';
    const r = derExpectTag(choice, 0, 0x04, 'pkcs8 expandedKey');
    if (r.next !== choice.length) throw new Error('pkcs8: expandedKey trailing bytes');
    abytes(r.content, expandedLen, 'expandedKey');
    expandedKey = r.content;
  } else if (choice[0] === 0x30) {
    form = 'both';
    const seq = derExpectTag(choice, 0, 0x30, 'pkcs8 both');
    if (seq.next !== choice.length) throw new Error('pkcs8: both trailing bytes');
    const seedPart = derExpectTag(seq.content, 0, 0x04, 'pkcs8 both seed');
    abytes(seedPart.content, 64, 'seed');
    const expPart = derExpectTag(seq.content, seedPart.next, 0x04, 'pkcs8 both expandedKey');
    abytes(expPart.content, expandedLen, 'expandedKey');
    if (expPart.next !== seq.content.length) throw new Error('pkcs8: both trailing bytes');
    seed = seedPart.content;
    expandedKey = expPart.content;
  } else {
    throw new Error(`pkcs8: unknown privateKey CHOICE tag 0x${(choice[0] ?? 0).toString(16)}`);
  }

  // RFC 9935 §8.2 / RFC 5958 [1] consistency — always on, no opt-out.
  if (form === 'both') {
    const derived = kem.keygen(seed!);
    const matches =
      derived.secretKey.length === expandedKey!.length &&
      derived.secretKey.every((b, i) => b === expandedKey![i]);
    if (!matches) {
      cleanBytes(derived.publicKey, derived.secretKey, seed, expandedKey);
      throw new Error('pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    if (publicKey !== undefined) {
      const pkMatch =
        derived.publicKey.length === publicKey.length &&
        derived.publicKey.every((b, i) => b === publicKey[i]);
      if (!pkMatch) {
        cleanBytes(derived.publicKey, derived.secretKey, seed, expandedKey);
        throw new Error('pkcs8: [1] publicKey does not match the private key');
      }
    }
    cleanBytes(derived.publicKey, derived.secretKey);
  } else if (publicKey !== undefined && seed !== undefined) {
    const derived = kem.keygen(seed);
    const pkMatch =
      derived.publicKey.length === publicKey.length &&
      derived.publicKey.every((b, i) => b === publicKey[i]);
    cleanBytes(derived.publicKey, derived.secretKey);
    if (!pkMatch) {
      cleanBytes(seed, publicKey);
      throw new Error('pkcs8: [1] publicKey does not match the seed');
    }
  }
  const result: DecodedPrivateKey = { form };
  if (seed !== undefined) result.seed = seed;
  if (expandedKey !== undefined) result.expandedKey = expandedKey;
  if (publicKey !== undefined) result.publicKey = publicKey;
  return result;
}

// ------------------------------------------------------------------ ML-DSA --

const ML_DSA_PK_LEN: Record<number, number> = { 44: 1312, 65: 1952, 87: 2592 };
const ML_DSA_SEED_LEN = 32;

function mlDsaAlgorithmIdentifier(level: number): Uint8Array {
  return derSeq(derOid(ML_DSA_OIDS[level]!));
}

/** RFC 9881 §4 SubjectPublicKeyInfo for an ML-DSA public key. */
export function mlDsaToSpki(dsa: MlDsa, publicKey: Uint8Array): Uint8Array {
  const level = mlDsaLevelOf(dsa);
  abytes(publicKey, ML_DSA_PK_LEN[level], 'publicKey');
  return derSeq(concatBytes(mlDsaAlgorithmIdentifier(level), derBitString(publicKey)));
}

/** RFC 9881 §4 SPKI decode: returns the raw verification key. */
export function mlDsaFromSpki(dsa: MlDsa, spki: Uint8Array): Uint8Array {
  const level = mlDsaLevelOf(dsa);
  const top = derExpectTag(spki, 0, 0x30, 'spki');
  if (top.next !== spki.length) throw new Error('spki: trailing bytes');
  const alg = derExpectTag(top.content, 0, 0x30, 'spki AlgorithmIdentifier');
  const oid = derExpectTag(alg.content, 0, 0x06, 'spki OID');
  if (oid.next !== alg.content.length) {
    throw new Error('spki: AlgorithmIdentifier parameters must be absent');
  }
  if (derOidDotted(oid.content) !== ML_DSA_OIDS[level]) {
    throw new Error(`spki: OID ${derOidDotted(oid.content)} does not match ML-DSA-${level}`);
  }
  const bs = derExpectTag(top.content, alg.next, DER_TAG_BIT, 'spki subjectPublicKey');
  if (bs.next !== top.content.length) throw new Error('spki: trailing bytes');
  if (bs.content[0] !== 0) throw new Error('spki: BIT STRING unused bits must be 0');
  const key = bs.content.subarray(1);
  abytes(key, ML_DSA_PK_LEN[level], 'publicKey');
  return key;
}

/** RFC 9881 §5/6 PKCS#8 OneAsymmetricKey for an ML-DSA private key. */
export function mlDsaToPkcs8(
  dsa: MlDsa,
  key: { seed?: Uint8Array; secretKey?: Uint8Array },
  opts?: Pkcs8Opts
): Uint8Array {
  const level = mlDsaLevelOf(dsa);
  const form = opts?.form ?? 'seed';
  const expandedLen = dsa.lengths.secretKey;
  let inner: Uint8Array;
  if (form === 'seed') {
    if (key.seed === undefined) throw new Error('pkcs8: form "seed" requires { seed }');
    abytes(key.seed, ML_DSA_SEED_LEN, 'seed');
    inner = derEncode(0x80, key.seed);
  } else if (form === 'expanded') {
    if (key.secretKey === undefined) throw new Error('pkcs8: form "expanded" requires { secretKey }');
    abytes(key.secretKey, expandedLen, 'secretKey');
    inner = derOctet(key.secretKey);
  } else {
    if (key.seed === undefined || key.secretKey === undefined) {
      throw new Error('pkcs8: form "both" requires both { seed, secretKey }');
    }
    abytes(key.seed, ML_DSA_SEED_LEN, 'seed');
    abytes(key.secretKey, expandedLen, 'secretKey');
    // RFC 9881 §8.2 MUST: regenerate from the seed and compare bytewise.
    const derived = dsa.keygen(key.seed);
    const matches =
      derived.secretKey.length === key.secretKey.length &&
      derived.secretKey.every((b, i) => b === key.secretKey![i]);
    if (!matches) {
      cleanBytes(derived.publicKey, derived.secretKey);
      throw new Error('pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    cleanBytes(derived.publicKey, derived.secretKey);
    inner = derSeq(concatBytes(derOctet(key.seed), derOctet(key.secretKey)));
  }
  const optionalPub =
    opts?.includePublicKey === true
      ? derEncode(
          0xa1,
          derBitString(
            key.secretKey !== undefined ? dsa.getPublicKey(key.secretKey) : dsa.keygen(key.seed!).publicKey
          ),
        )
      : new Uint8Array(0);
  const version = derInteger(0);
  const algId = mlDsaAlgorithmIdentifier(level);
  const oneAsymmetricKey = derSeq(concatBytes(version, algId, derOctet(inner), optionalPub));
  return oneAsymmetricKey;
}

/** RFC 9881 §5/6 PKCS#8 decode. Enforces the §8.2 consistency check for
 * 'both' keys (regenerate from seed, compare bytewise; mismatch = malformed). */
export function mlDsaFromPkcs8(dsa: MlDsa, pkcs8: Uint8Array): DecodedPrivateKey {
  const level = mlDsaLevelOf(dsa);
  const expandedLen = dsa.lengths.secretKey;
  const pkLen = dsa.lengths.publicKey;
  const top = derExpectTag(pkcs8, 0, 0x30, 'pkcs8');
  if (top.next !== pkcs8.length) throw new Error('pkcs8: trailing bytes');
  let pos = 0;
  const version = derExpectTag(top.content, pos, 0x02, 'pkcs8 version');
  const ver = version.content[0]!;
  if (version.content.length !== 1 || ver > 1) throw new Error(`pkcs8: unsupported version ${ver}`);
  pos = version.next;
  const alg = derExpectTag(top.content, pos, 0x30, 'pkcs8 AlgorithmIdentifier');
  const oid = derExpectTag(alg.content, 0, 0x06, 'pkcs8 OID');
  if (oid.next !== alg.content.length) {
    throw new Error('pkcs8: AlgorithmIdentifier parameters must be absent');
  }
  const dotted = derOidDotted(oid.content);
  if (dotted !== ML_DSA_OIDS[level]) {
    throw new Error(`pkcs8: OID ${dotted} does not match ML-DSA-${level}`);
  }
  pos = alg.next;
  const priv = derExpectTag(top.content, pos, DER_TAG_OCTET, 'pkcs8 privateKey');
  pos = priv.next;
  let publicKey: Uint8Array | undefined;
  if (pos < top.content.length) {
    const a1 = derExpectTag(top.content, pos, 0xa1, 'pkcs8 [1] publicKey');
    const bs = derExpectTag(a1.content, 0, DER_TAG_BIT, 'pkcs8 [1] BIT STRING');
    if (bs.content[0] !== 0) throw new Error('pkcs8: BIT STRING unused bits must be 0');
    publicKey = bs.content.subarray(1);
    abytes(publicKey, pkLen, 'publicKey');
    pos = a1.next;
  }
  if (pos !== top.content.length) throw new Error('pkcs8: trailing bytes');

  const choice = priv.content;
  let form: Pkcs8Form;
  let seed: Uint8Array | undefined;
  let expandedKey: Uint8Array | undefined;
  if (choice[0] === 0x80) {
    form = 'seed';
    const r = derExpectTag(choice, 0, 0x80, 'pkcs8 seed');
    if (r.next !== choice.length) throw new Error('pkcs8: seed trailing bytes');
    abytes(r.content, ML_DSA_SEED_LEN, 'seed');
    seed = r.content;
  } else if (choice[0] === 0x04) {
    form = 'expanded';
    const r = derExpectTag(choice, 0, 0x04, 'pkcs8 expandedKey');
    if (r.next !== choice.length) throw new Error('pkcs8: expandedKey trailing bytes');
    abytes(r.content, expandedLen, 'expandedKey');
    expandedKey = r.content;
  } else if (choice[0] === 0x30) {
    form = 'both';
    const seq = derExpectTag(choice, 0, 0x30, 'pkcs8 both');
    if (seq.next !== choice.length) throw new Error('pkcs8: both trailing bytes');
    const seedPart = derExpectTag(seq.content, 0, 0x04, 'pkcs8 both seed');
    abytes(seedPart.content, ML_DSA_SEED_LEN, 'seed');
    const expPart = derExpectTag(seq.content, seedPart.next, 0x04, 'pkcs8 both expandedKey');
    abytes(expPart.content, expandedLen, 'expandedKey');
    if (expPart.next !== seq.content.length) throw new Error('pkcs8: both trailing bytes');
    seed = seedPart.content;
    expandedKey = expPart.content;
  } else {
    throw new Error(`pkcs8: unknown privateKey CHOICE tag 0x${(choice[0] ?? 0).toString(16)}`);
  }

  // RFC 9881 §8.2 MUST — regenerate via KeyGen_internal and compare bytewise.
  if (form === 'both') {
    const derived = dsa.keygen(seed!);
    const matches =
      derived.secretKey.length === expandedKey!.length &&
      derived.secretKey.every((b, i) => b === expandedKey![i]);
    if (!matches) {
      cleanBytes(derived.publicKey, derived.secretKey, seed, expandedKey);
      throw new Error('pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    if (publicKey !== undefined) {
      const pkMatch =
        derived.publicKey.length === publicKey.length &&
        derived.publicKey.every((b, i) => b === publicKey[i]);
      if (!pkMatch) {
        cleanBytes(derived.publicKey, derived.secretKey, seed, expandedKey);
        throw new Error('pkcs8: [1] publicKey does not match the private key');
      }
    }
    cleanBytes(derived.publicKey, derived.secretKey);
  } else if (publicKey !== undefined && seed !== undefined) {
    const derived = dsa.keygen(seed);
    const pkMatch =
      derived.publicKey.length === publicKey.length &&
      derived.publicKey.every((b, i) => b === publicKey[i]);
    cleanBytes(derived.publicKey, derived.secretKey);
    if (!pkMatch) {
      cleanBytes(seed, publicKey);
      throw new Error('pkcs8: [1] publicKey does not match the seed');
    }
  }
  const result: DecodedPrivateKey = { form };
  if (seed !== undefined) result.seed = seed;
  if (expandedKey !== undefined) result.expandedKey = expandedKey;
  if (publicKey !== undefined) result.publicKey = publicKey;
  return result;
}
