// Vendors official test vectors into vectors/ so both test suites read one
// committed source of truth. Offline after the first run; CI fetches only
// when files are missing (or with --force to refresh).
//
//   node scripts/fetch-vectors.mjs [--force] [--full]
//
// Without --full, ACVP sets are trimmed at fetch time to keep the repo lean
// while preserving every distinct case shape. With --full (the weekly
// vectors-full.yml sweep), count-based trims are dropped: every group the
// suites consume is kept (all hedged ML-DSA sigGen groups, every SLH-DSA
// sigGen/sigVer group of a consumed interface), and a marker file
// vectors/acvp/.full-sweep tells both suites to hold their exact-trim count
// pins only as floors. Shape filters never change (AFT-only hashes,
// hashAlg "none", pre-hash out of scope), so the suites parse both modes
// identically. Falcon files are verbatim complete sets in either mode.
//
// Phase 0: NIST CAVP ShortMsgKATs for SHA3-256/384/512 + SHAKE128/256
// (Keccak-team format, as also consumed by paulmillr/noble-hashes).
// Phase 1: NIST ACVP subsets (ML-KEM keyGen/encapDecap, ML-DSA keyGen/
// sigGen/sigVer, X25519 key agreement) + X-Wing/hybrid draft vectors.
// Phase 2: SLH-DSA ACVP subsets (same trim pipeline as Phase 1).
// Phase 3: Falcon round-3 fixtures, vendored verbatim (official round-3
// KATs, the reference fpr.h/fpr.c float core, PQClean NISTKATs and
// Deterministic-Falcon KATs) — nothing to trim, they are the complete sets.
// Phase 4: HPKE stack fixtures under vectors/hpke/ — RFC 9180 Appendix A
// suite vectors parsed from the authoritative RFC text, RFC 5869 HKDF
// Appendix A, RFC 8439 ChaCha20-Poly1305 sections (keystream⊕pt identity
// checks gate the hexdump parsing), OpenSSL-backed AES-ECB differentials
// (FIPS 197 C.1–C.3), verbatim Wycheproof AES-GCM + ChaCha20-Poly1305
// JSONs, and draft-ietf-hpke-pq vectors from hpkewg/hpke-pq.

import { createCipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const HASHES_DIR = join(ROOT, 'vectors', 'hashes');
const ACVP_DIR = join(ROOT, 'vectors', 'acvp');
const HYBRIDS_DIR = join(ROOT, 'vectors', 'hybrids');

const ACVP_BASE = 'https://raw.githubusercontent.com/paulmillr/acvp-vectors/main/acvp';
const HYBRID_BASE = 'https://raw.githubusercontent.com/paulmillr/noble-post-quantum/0.7.1/test/vectors/hybrids';

const force = process.argv.includes('--force');
const full = process.argv.includes('--full');

// Marker the suites read to relax exact-trim count pins into floors during a
// --full sweep. Written/cleared here so a mode switch can never leave a stale
// marker behind. (If a previous --full sweep left full-flavored vector files
// on disk, the suites' exact-count pins fail loudly — the marker is only the
// polite signal.)
const FULL_MARKER = join(ACVP_DIR, '.full-sweep');
if (full) {
  mkdirSync(ACVP_DIR, { recursive: true });
  writeFileSync(FULL_MARKER, 'full upstream vectors — suite count pins hold as floors\n');
} else if (existsSync(FULL_MARKER)) {
  rmSync(FULL_MARKER);
  console.log('cleared vectors/acvp/.full-sweep (committed trim mode)');
}

// ---------------------------------------------------------------- hashes --
const HASH_FILES = [
  'ShortMsgKAT_SHA3-256.txt',
  'ShortMsgKAT_SHA3-384.txt',
  'ShortMsgKAT_SHA3-512.txt',
  'ShortMsgKAT_SHAKE128.txt',
  'ShortMsgKAT_SHAKE256.txt',
];
const HASH_BASE = 'https://raw.githubusercontent.com/paulmillr/noble-hashes/main/test/vectors';

for (const name of HASH_FILES) {
  const dest = join(HASHES_DIR, name);
  if (!force && existsSync(dest)) {
    console.log(`exists  ${name}`);
    continue;
  }
  const res = await fetch(`${HASH_BASE}/${name}`);
  if (!res.ok) {
    throw new Error(`fetch failed for ${name}: HTTP ${res.status}`);
  }
  const body = await res.text();
  // SHA3 KATs carry "MD = <digest>"; SHAKE KATs carry "Squeezed = <xof>".
  if (!/^(MD|Squeezed) =/m.test(body)) {
    throw new Error(`fetched ${name} does not look like a ShortMsgKAT file`);
  }
  mkdirSync(HASHES_DIR, { recursive: true });
  writeFileSync(dest, body);
  const cases = body.split('\n').filter((l) => l.startsWith('Len =')).length;
  console.log(`fetched ${name} (${cases} cases)`);
}

// Sanity: the empty-message SHA3-256 known answer must be present.
{
  const kat = readFileSync(join(HASHES_DIR, 'ShortMsgKAT_SHA3-256.txt'), 'utf8');
  if (!/A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A/i.test(kat)) {
    throw new Error('fetched SHA3-256 KAT is missing the empty-message known answer');
  }
}

// SHA-2 + HMAC-SHA2: official NIST ACVP vectors from the paulmillr/
// acvp-vectors mirror of ACVP-Server (the legacy CAVP ShortMsg .rsp zips were
// removed from csrc.nist.gov). Kept as the AFT (Algorithm Function Test)
// groups only — the single MCT group carries chain-derived messages with no
// per-round input, and coverage comes from the noble differential + the
// cross-language sweep instead.
const ACVP2_BASE = 'https://raw.githubusercontent.com/paulmillr/acvp-vectors/main/acvp';
const SHA2_SETS = [
  ['SHA2-256-1.0', 'sha2-256.json'],
  ['SHA2-512-1.0', 'sha2-512.json'],
  ['HMAC-SHA2-256-2.0', 'hmac-sha2-256.json'],
  ['HMAC-SHA2-512-2.0', 'hmac-sha2-512.json'],
];
for (const [dir, name] of SHA2_SETS) {
  const dest = join(HASHES_DIR, name);
  if (!force && existsSync(dest)) {
    console.log(`exists  ${name}`);
    continue;
  }
  const res = await fetch(`${ACVP2_BASE}/${dir}/internalProjection.json.gz`);
  if (!res.ok) {
    throw new Error(`fetch failed for ${name}: HTTP ${res.status}`);
  }
  const doc = JSON.parse(gunzipSync(Buffer.from(await res.arrayBuffer())).toString('utf8'));
  const isHmac = doc.algorithm.startsWith('HMAC');
  const aft = [];
  for (const g of doc.testGroups) {
    if (g.testType !== 'AFT') continue; // skip MCT (chain-derived) and LDT (large-data stitching)
    for (const t of g.tests) {
      aft.push(isHmac
        ? { keyLen: t.keyLen, msgLen: t.msgLen, macLen: t.macLen, key: t.key, msg: t.msg, mac: t.mac }
        : { len: t.len, msg: t.msg, md: t.md });
    }
  }
  mkdirSync(HASHES_DIR, { recursive: true });
  writeFileSync(dest, JSON.stringify({ algorithm: doc.algorithm, aft }));
  console.log(`fetched ${name} (${aft.length} AFT cases)`);
}

// Sanity: EVERY fetched SHA-2 / HMAC-SHA-2 AFT case is recomputed with
// node:crypto as an independent oracle — a corrupted, truncated or
// mixed-up fetch cannot pass. (The ACVP-Server SHA2 distributions carry
// large-message AFT groups only, so a single "abc" known answer is not
// available in the trimmed set; full recomputation subsumes it.)
{
  for (const [name, algo] of [
    ['sha2-256.json', 'sha256'],
    ['sha2-512.json', 'sha512'],
  ]) {
    const kat = JSON.parse(readFileSync(join(HASHES_DIR, name), 'utf8'));
    for (const c of kat.aft) {
      const got = createHash(algo).update(Buffer.from(c.msg, 'hex')).digest('hex');
      if (got !== c.md.toLowerCase()) {
        throw new Error(`fetched ${name} case disagrees with node:crypto (len ${c.len})`);
      }
    }
    console.log(`sanity  ${name}: ${kat.aft.length} cases recompute with node:crypto`);
  }
  for (const [name, algo] of [
    ['hmac-sha2-256.json', 'sha256'],
    ['hmac-sha2-512.json', 'sha512'],
  ]) {
    const kat = JSON.parse(readFileSync(join(HASHES_DIR, name), 'utf8'));
    for (const c of kat.aft) {
      const full = createHmac(algo, Buffer.from(c.key, 'hex'))
        .update(Buffer.from(c.msg, 'hex'))
        .digest('hex');
      // ACVP MACs are truncated from the left to macLen bits.
      if (full.slice(0, c.macLen / 4) !== c.mac.toLowerCase()) {
        throw new Error(`fetched ${name} case disagrees with node:crypto (macLen ${c.macLen})`);
      }
    }
    console.log(`sanity  ${name}: ${kat.aft.length} cases recompute with node:crypto`);
  }
}

// ---------------------------------------------------- sha2-384 + turboshake --
// The ACVP-Server mirror carries no SHA2-384 distribution, so the SHA-384 /
// HMAC-SHA-384 fixtures are GENERATED here — deterministic literal inputs
// across the interesting length ladder plus the RFC 6234 known answers —
// with EVERY digest recomputed through node:crypto as the independent
// oracle (same pattern as the AES-ECB fixtures). TurboSHAKE KATs are parsed
// from RFC 9861 §5 (the official test-vector appendix, including the
// D ≠ 0x1f domain-byte cases).
{
  const mkMsg = (len) => Buffer.from({ length: len }, (_, i) => (i * 7 + 0x31) & 0xff);
  const lengths = [0, 1, 7, 8, 63, 64, 65, 127, 128, 129, 200, 255, 256, 511, 512, 513, 1000, 4096, 8768];
  const sha384 = lengths.map((len) => {
    const msg = mkMsg(len);
    return { len, msg: msg.toString('hex'), md: createHash('sha384').update(msg).digest('hex') };
  });
  // RFC 6234 §8.5 D.1: "abc" known answer, first in the fixture.
  sha384.unshift({
    len: 24,
    msg: Buffer.from('abc').toString('hex'),
    md: createHash('sha384').update('abc').digest('hex'),
  });
  writeFileSync(
    join(HASHES_DIR, 'sha2-384.json'),
    JSON.stringify({ algorithm: 'SHA2-384', source: 'generated; digests recomputed with node:crypto (no ACVP mirror for SHA2-384); includes RFC 6234 §8.5 D.1 "abc" known answer', aft: sha384 }, null, 1),
  );
  console.log(`generated sha2-384.json (${sha384.length} cases, node:crypto oracle)`);
  const hmac384 = [];
  for (const [keyLen, msgLen] of [[0, 0], [16, 24], [20, 8], [131, 54], [136, 152], [200, 130], [256, 300]]) {
    const key = mkMsg(keyLen === 0 ? 1 : keyLen).subarray(0, keyLen);
    const msg = mkMsg(msgLen);
    hmac384.push({
      keyLen: key.length * 8,
      msgLen: msgLen * 8,
      macLen: 384,
      key: key.toString('hex'),
      msg: msg.toString('hex'),
      mac: createHmac('sha384', key).update(msg).digest('hex'),
    });
  }
  writeFileSync(
    join(HASHES_DIR, 'hmac-sha2-384.json'),
    JSON.stringify({ algorithm: 'HMAC-SHA2-384', source: 'generated; MACs recomputed with node:crypto', aft: hmac384 }, null, 1),
  );
  console.log(`generated hmac-sha2-384.json (${hmac384.length} cases, node:crypto oracle)`);
  // RFC 9861 §5 TurboSHAKE KATs.
  const res = await fetch('https://www.rfc-editor.org/rfc/rfc9861.txt');
  if (!res.ok) throw new Error(`fetch failed for rfc9861.txt: HTTP ${res.status}`);
  const rfc = await res.text();
  const ptnLine = rfc.indexOf('TurboSHAKE128(M=`00`^0, D=`1F`, 32):');
  if (ptnLine === -1) throw new Error('rfc9861.txt: test-vector section not found (format drift)');
  const section = rfc.slice(ptnLine);
  const hex = (s) => s.replace(/[`\s]/g, '').toLowerCase();
  const parseMsg = (spec) => {
    let m = spec.match(/^`([0-9A-Fa-f\n ]+)`$/);
    if (m) return hex(m[1]);
    // `XX`^N — byte XX repeated N times (N=0 is the empty message).
    m = spec.match(/^`([0-9A-Fa-f]{2})`\^(\d+)$/);
    if (m) return m[1].repeat(parseInt(m[2], 10));
    m = spec.match(/^ptn\(17\*\*(\d+) bytes?\)$/);
    if (m) {
      const n = 17 ** parseInt(m[1], 10);
      const base = Array.from({ length: 251 }, (_, i) => i);
      const out = [];
      for (let i = 0; i < n; i++) out.push(base[i % 251]);
      return out.map((b) => b.toString(16).padStart(2, '0')).join('');
    }
    throw new Error(`rfc9861: unparseable message spec "${spec}"`);
  };
  const kat = [];
  const re = /TurboSHAKE(128|256)\(M=([^,]+), D=`([0-9A-Fa-f]{2})`, (\d+)\)(, last 32 bytes)?:\s+((?:`[0-9A-Fa-f \n]+`)+)/g;
  for (const m of section.matchAll(re)) {
    const size = m[1];
    const msg = parseMsg(m[2].trim());
    const domain = parseInt(m[3], 16);
    const outLen = parseInt(m[4], 10);
    const last32 = m[5] !== undefined;
    let full = hex(m[6]);
    kat.push({
      size: Number(size),
      msgLen: msg.length,
      domain,
      outLen,
      msg,
      // last-32 vectors carry only the final 32 bytes of the full output.
      ...(last32 ? { last32Digest: full } : { digest: full }),
    });
  }
  if (kat.length < 25) {
    throw new Error(`rfc9861: expected >= 25 parsed vectors, got ${kat.length} — parser out of sync`);
  }
  writeFileSync(
    join(HASHES_DIR, 'turboshake-rfc9861.json'),
    JSON.stringify({ algorithm: 'TurboSHAKE', source: 'RFC 9861 section 5 (official test vectors)', kat }, null, 1),
  );
  console.log(`fetched turboshake-rfc9861.json (${kat.length} cases from RFC 9861 §5)`);
}

// ------------------------------------------------------------------ ACVP --
// Trim rules keep the repo lean while preserving every distinct case shape:
//  - ML-KEM keyGen: all cases (seed d||z -> ek/dk).
//  - ML-KEM encapDecap: all encapsulation + decapsulation cases (25+10 per
//    set, incl. implicit-rejection reasons); keyCheck groups are skipped
//    because key validation is optional in FIPS 203 and out of scope.
//  - ML-DSA keyGen: all cases (seed -> pk/sk).
//  - ML-DSA sigGen: all deterministic groups + one hedged group per set,
//    hashAlg "none" only (pre-hash ML-DSA is out of scope); externalMu
//    groups skipped.
//  - ML-DSA sigVer: all groups incl. adversarial failures, hashAlg "none".
//  - SLH-DSA keyGen: all cases (skSeed||skPrf||pkSeed -> sk/pk).
//  - SLH-DSA sigGen: per set, deterministic internal (3) + deterministic
//    external (2, exercises the context prefix) + hedged internal (2, carries
//    additionalRandomness = opt_rand, so hedged signing is byte-exact too);
//    hashAlg "none"/preHash "pure" only (pre-hash SLH-DSA out of scope).
//  - SLH-DSA sigVer: per set, adversarial failures from the internal (3) and
//    external (2) groups; wrong-length signatures verify false as a value.
//  - X25519: all cases incl. invalid-peer negatives (testPassed false).
async function fetchAcvpGz(dir, file) {
  const res = await fetch(`${ACVP_BASE}/${dir}/${file}`);
  if (!res.ok) throw new Error(`fetch failed for ${dir}/${file}: HTTP ${res.status}`);
  return JSON.parse(gunzipSync(Buffer.from(await res.arrayBuffer())));
}

function hexLower(s) {
  return s.toLowerCase();
}

function trimMlKemKeyGen() {
  const d = acvp['ml-kem-keygen'];
  const out = [];
  for (const group of d.testGroups) {
    for (const t of group.tests) {
      out.push({
        set: group.parameterSet,
        d: hexLower(t.d),
        z: hexLower(t.z),
        ek: hexLower(t.ek),
        dk: hexLower(t.dk),
      });
    }
  }
  return out;
}

function trimMlKemEncapDecap() {
  const d = acvp['ml-kem-encap-decap'];
  const out = [];
  for (const group of d.testGroups) {
    if (group.function !== 'encapsulation' && group.function !== 'decapsulation') continue;
    for (const t of group.tests) {
      out.push({
        set: group.parameterSet,
        fn: group.function,
        ek: hexLower(t.ek),
        dk: hexLower(t.dk),
        m: t.m === undefined ? undefined : hexLower(t.m),
        c: hexLower(t.c),
        k: hexLower(t.k),
        reason: t.reason,
      });
    }
  }
  return out;
}

function trimMlDsaKeyGen() {
  const d = acvp['ml-dsa-keygen'];
  const out = [];
  for (const group of d.testGroups) {
    for (const t of group.tests) {
      out.push({
        set: group.parameterSet,
        seed: hexLower(t.seed),
        pk: hexLower(t.pk),
        sk: hexLower(t.sk),
      });
    }
  }
  return out;
}

function trimMlDsaSigGen() {
  const d = acvp['ml-dsa-siggen'];
  const out = [];
  const hedgedKept = new Set();
  for (const group of d.testGroups) {
    if (group.externalMu) continue; // out of scope (v1)
    // Keep every deterministic group; keep the first hedged group per
    // parameter set in trim mode (with its `rnd`, so hedged signing is still
    // byte-exact) — or every hedged group in --full mode.
    if (!group.deterministic && !full) {
      if (hedgedKept.has(group.parameterSet)) continue;
      hedgedKept.add(group.parameterSet);
    }
    for (const t of group.tests) {
      if (t.hashAlg !== 'none') continue; // pre-hash out of scope
      out.push({
        set: group.parameterSet,
        det: group.deterministic,
        // internal interface signs the raw bytes (no 0x00 || len || ctx prefix)
        raw: group.signatureInterface === 'internal',
        sk: hexLower(t.sk),
        pk: hexLower(t.pk),
        msg: hexLower(t.message),
        ctx: t.context === undefined ? '' : hexLower(t.context),
        // Hedged groups carry the RNG input, so hedged signing is asserted
        // byte-exactly too; deterministic groups have none.
        rnd: t.rnd === undefined ? undefined : hexLower(t.rnd),
        sig: hexLower(t.signature),
      });
    }
  }
  return out;
}

function trimMlDsaSigVer() {
  const d = acvp['ml-dsa-sigver'];
  const out = [];
  for (const group of d.testGroups) {
    for (const t of group.tests) {
      if (t.hashAlg !== 'none') continue; // pre-hash out of scope
      if (t.mu !== undefined) continue; // externalMu out of scope
      out.push({
        set: group.parameterSet,
        // internal interface verifies the raw bytes (no 0x00 || len || ctx prefix)
        raw: group.signatureInterface === 'internal',
        pk: hexLower(t.pk),
        msg: hexLower(t.message),
        ctx: t.context === undefined ? '' : hexLower(t.context),
        sig: hexLower(t.signature),
        pass: t.testPassed,
      });
    }
  }
  return out;
}

function trimX25519() {
  const d = acvp['x25519'];
  const out = [];
  for (const group of d.testGroups) {
    if (group.curve !== 'Curve25519') continue;
    for (const t of group.tests) {
      out.push({
        priv: hexLower(t.privateIut),
        pub: hexLower(t.publicServer),
        z: t.testPassed ? hexLower(t.z) : undefined,
        pass: t.testPassed,
      });
    }
  }
  return out;
}

function trimSlhKeyGen() {
  const d = acvp['slh-dsa-keygen'];
  const out = [];
  for (const group of d.testGroups) {
    for (const t of group.tests) {
      out.push({
        set: group.parameterSet,
        skSeed: hexLower(t.skSeed),
        skPrf: hexLower(t.skPrf),
        pkSeed: hexLower(t.pkSeed),
        sk: hexLower(t.sk),
        pk: hexLower(t.pk),
      });
    }
  }
  return out;
}

function trimSlhSigGen() {
  const d = acvp['slh-dsa-siggen'];
  const out = [];
  // Trim mode keeps the first group of each kind per set, capped per kind
  // (detInternal 3, detExternal 2, hedgedInternal 2); --full keeps every
  // group of the consumed kinds.
  const kept = new Set();
  const caps = full ? null : { detInternal: 3, detExternal: 2, hedgedInternal: 2 };
  for (const group of d.testGroups) {
    // "Pure" (no pre-hash) groups: external interface spells that 'pure',
    // internal spells it 'none'; 'preHash' groups are out of scope.
    if (group.preHash === 'preHash') continue;
    const kind = group.deterministic
      ? group.signatureInterface === 'internal'
        ? 'detInternal'
        : 'detExternal'
      : group.signatureInterface === 'internal'
        ? 'hedgedInternal'
        : undefined;
    if (kind === undefined) continue; // hedged external duplicates the context path
    const key = `${group.parameterSet}:${kind}`;
    if (!full) {
      if (kept.has(key)) continue;
      kept.add(key);
    }
    let n = 0;
    for (const t of group.tests) {
      if (caps && n >= caps[kind]) break;
      n++;
      out.push({
        set: group.parameterSet,
        det: group.deterministic,
        raw: group.signatureInterface === 'internal',
        sk: hexLower(t.sk),
        pk: hexLower(t.pk),
        msg: hexLower(t.message),
        ctx: t.context === undefined ? '' : hexLower(t.context),
        // Hedged groups carry opt_rand explicitly, so hedged signing is
        // asserted byte-exactly; deterministic groups have none (opt_rand is
        // PK.seed per FIPS 205).
        rnd: t.additionalRandomness === undefined ? undefined : hexLower(t.additionalRandomness),
        sig: hexLower(t.signature),
      });
    }
  }
  return out;
}

function trimSlhSigVer() {
  const d = acvp['slh-dsa-sigver'];
  const out = [];
  const seen = new Set();
  // Per set, 5 cases split across BOTH signature interfaces: the internal
  // group keeps 1 valid + 2 invalid, the external group 1 valid + 1 invalid
  // (totals: 2 valid + 3 adversarial). The groups lead with adversarial
  // tests, so the quotas are filled by scanning each group rather than
  // taking its first N tests — that head-first selection left several sets
  // with zero positive cases.
  const QUOTAS = {
    internal: { valid: 1, invalid: 2 },
    external: { valid: 1, invalid: 1 },
  };
  for (const group of d.testGroups) {
    if (group.preHash === 'preHash') continue; // pre-hash out of scope
    const kind = group.signatureInterface;
    if (kind !== 'internal' && kind !== 'external') continue;
    const key = `${group.parameterSet}:${kind}`;
    if (!full) {
      if (seen.has(key)) continue;
      seen.add(key);
    }
    const counts = { valid: 0, invalid: 0 };
    for (const t of group.tests) {
      const slot = t.testPassed ? 'valid' : 'invalid';
      if (!full && counts[slot] >= QUOTAS[kind][slot]) continue;
      counts[slot]++;
      out.push({
        set: group.parameterSet,
        raw: kind === 'internal',
        pk: hexLower(t.pk),
        msg: hexLower(t.message),
        ctx: t.context === undefined ? '' : hexLower(t.context),
        sig: hexLower(t.signature),
        pass: t.testPassed,
        reason: t.reason,
      });
    }
  }
  return out;
}

const ACVP_SPECS = [
  { file: 'ml-kem-keygen.json', dir: 'ML-KEM-keyGen-FIPS203', gz: 'internalProjection.json.gz', trim: trimMlKemKeyGen },
  { file: 'ml-kem-encap-decap.json', dir: 'ML-KEM-encapDecap-FIPS203', gz: 'internalProjection.json.gz', trim: trimMlKemEncapDecap },
  { file: 'ml-dsa-keygen.json', dir: 'ML-DSA-keyGen-FIPS204', gz: 'internalProjection.json.gz', trim: trimMlDsaKeyGen },
  { file: 'ml-dsa-siggen.json', dir: 'ML-DSA-sigGen-FIPS204', gz: 'internalProjection.json.gz', trim: trimMlDsaSigGen },
  { file: 'ml-dsa-sigver.json', dir: 'ML-DSA-sigVer-FIPS204', gz: 'internalProjection.json.gz', trim: trimMlDsaSigVer },
  { file: 'slh-dsa-keygen.json', dir: 'SLH-DSA-keyGen-FIPS205', gz: 'internalProjection.json.gz', trim: trimSlhKeyGen },
  { file: 'slh-dsa-siggen.json', dir: 'SLH-DSA-sigGen-FIPS205', gz: 'internalProjection.json.gz', trim: trimSlhSigGen },
  { file: 'slh-dsa-sigver.json', dir: 'SLH-DSA-sigVer-FIPS205', gz: 'internalProjection.json.gz', trim: trimSlhSigVer },
  { file: 'x25519.json', dir: 'XECDH-SSC-RFC7748', gz: 'internalProjection.json.gz', trim: trimX25519 },
];

const acvp = {};
for (const spec of ACVP_SPECS) {
  acvp[spec.file.replace('.json', '')] = await fetchAcvpGz(spec.dir, spec.gz);
}
for (const spec of ACVP_SPECS) {
  const key = spec.file.replace('.json', '');
  const dest = join(ACVP_DIR, spec.file);
  // --full implies force for the ACVP files: the weekly sweep must overwrite
  // the committed trims with the complete sets, never a no-op against them.
  if (force || full || !existsSync(dest)) {
    const trimmed = spec.trim(acvp[key]);
    if (trimmed.length === 0) {
      throw new Error(`trimmed ${spec.file} is empty — parser out of sync with ACVP format`);
    }
    mkdirSync(ACVP_DIR, { recursive: true });
    writeFileSync(dest, JSON.stringify(trimmed, null, 1));
    console.log(`fetched ${spec.dir} -> vectors/acvp/${spec.file} (${trimmed.length} cases${full ? ', full' : ''})`);
  } else {
    console.log(`exists  vectors/acvp/${spec.file}`);
  }
}

// --------------------------------------------------------------- hybrids --
const HYBRID_SPECS = [
  { file: 'mlkem768-x25519.json', src: 'test-vectors-MLKEM768X25519.json' },
  { file: 'mlkem768-p256.json', src: 'test-vectors-MLKEM768P256.json' },
  { file: 'mlkem1024-p384.json', src: 'test-vectors-MLKEM1024P384.json' },
];
mkdirSync(HYBRIDS_DIR, { recursive: true });
for (const spec of HYBRID_SPECS) {
  const dest = join(HYBRIDS_DIR, spec.file);
  if (force || !existsSync(dest)) {
    const res = await fetch(`${HYBRID_BASE}/${spec.src}`);
    if (!res.ok) throw new Error(`fetch failed for ${spec.src}: HTTP ${res.status}`);
    const cases = await res.json();
    const trimmed = cases.map((c) => ({
      seed: hexLower(c.seed),
      randomness: hexLower(c.randomness),
      pk: hexLower(c.pk),
      sk: hexLower(c.sk),
      ct: hexLower(c.ct),
      ss: hexLower(c.ss),
    }));
    writeFileSync(dest, JSON.stringify(trimmed, null, 1));
    console.log(`fetched ${spec.src} -> vectors/hybrids/${spec.file} (${trimmed.length} cases)`);
  } else {
    console.log(`exists  vectors/hybrids/${spec.file}`);
  }
}

// --------------------------------------------------------------------- x509 --
// RFC 9935 (ML-KEM in X.509) and RFC 9881 (ML-DSA in X.509) Appendix C
// examples — the official oracle for the key-encoding module: private keys
// in seed/expanded/both PKCS#8 forms, public keys in SPKI, and deliberately
// bad private keys (inconsistent seed vs expandedKey) for negative tests.
// All examples derive from the seed 000102...1e1f, so the DER contents are
// additionally cross-checkable against the package's own KeyGen_internal.
{
  const X509_DIR = join(ROOT, 'vectors', 'x509');
  mkdirSync(X509_DIR, { recursive: true });

  // Minimal DER walk used only to project fixture fields (fetch-time tool,
  // mirrors the x509 module's reader semantics).
  const derRead = (buf, pos, expectTag) => {
    const tag = buf[pos];
    if (tag !== expectTag) throw new Error(`der: expected tag 0x${expectTag.toString(16)}, got 0x${tag.toString(16)} at ${pos}`);
    const first = buf[pos + 1];
    let len, header;
    if (first < 0x80) { len = first; header = 2; }
    else if (first === 0x80) throw new Error('der: indefinite length not allowed');
    else {
      const n = first & 0x7f;
      if (n === 0 || n > 4 || buf[pos + 2] === 0) throw new Error('der: non-minimal length');
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i];
      if (len < (1 << (8 * (n - 1)))) throw new Error('der: non-minimal length');
      header = 2 + n;
    }
    if (pos + header + len > buf.length) throw new Error('der: truncated');
    return { content: buf.subarray(pos + header, pos + header + len), next: pos + header + len };
  };
  const oidToDotted = (content) => {
    const arcs = [Math.floor(content[0] / 40), content[0] % 40];
    let v = 0n;
    for (let i = 1; i < content.length; i++) {
      v = (v << 7n) | BigInt(content[i] & 0x7f);
      if (!(content[i] & 0x80)) { arcs.push(Number(v)); v = 0n; }
    }
    return arcs.join('.');
  };

  const parsePemBlocks = (txt, sectionStart) => {
    const blocks = [];
    const lines = txt.slice(txt.indexOf(sectionStart)).split('\n');
    let currentSection = '';
    let buf = [];
    let inPem = false;
    for (const raw of lines) {
      const line = raw.trim();
      const heading = line.match(/^(C\.\d+(?:\.\d+)*\.)\s+(.*)$/);
      if (heading && !inPem) currentSection = `${heading[1]} ${heading[2]}`;
      if (line.startsWith('-----BEGIN PRIVATE KEY-----') || line.startsWith('-----BEGIN PUBLIC KEY-----')) {
        inPem = true;
        buf = [line];
      } else if (inPem && (line.startsWith('-----END PRIVATE KEY-----') || line.startsWith('-----END PUBLIC KEY-----'))) {
        buf.push(line);
        blocks.push({ section: currentSection, pem: buf.join('\n') + '\n' });
        inPem = false;
      } else if (inPem) {
        buf.push(line);
      }
    }
    return blocks;
  };

  // Parse a PKCS#8 OneAsymmetricKey DER: {version, algId{oid}, privateKey OCTET
  // STRING {CHOICE 0x80 seed | 0x04 expanded | 0x30 SEQ{04 seed, 04 expanded}},
  // optional [1] BIT STRING publicKey}. Returns projected fixture fields.
  const parsePkcs8 = (der, expectPkLen, expectExpandedLen) => {
    const top = derRead(der, 0, 0x30);
    if (top.next !== der.length) throw new Error('pkcs8: trailing bytes');
    let pos = 0; const c = top.content;
    const version = derRead(c, pos, 0x02);
    const ver = version.content[0];
    pos = version.next;
    const alg = derRead(c, pos, 0x30);
    const oid = derRead(alg.content, 0, 0x06);
    if (oid.next !== alg.content.length) throw new Error('pkcs8: AlgorithmIdentifier parameters must be absent');
    pos = alg.next;
    const priv = derRead(c, pos, 0x04);
    pos = priv.next;
    let publicKey;
    if (pos < c.length) {
      // Optional [1] EXPLICIT: tag 0xA1 wraps a BIT STRING (unused-bits 0x00).
      const a1 = derRead(c, pos, 0xa1);
      const bs = derRead(a1.content, 0, 0x03);
      if (bs.content[0] !== 0) throw new Error('pkcs8: BIT STRING unused bits != 0');
      publicKey = bs.content.subarray(1);
      pos = a1.next;
    }
    if (pos !== c.length) throw new Error('pkcs8: inner trailing bytes');
    const choice = priv.content;
    let format, seed, expandedKey;
    // CHOICE dispatched by tag; every alternative is length-prefixed DER
    // ([0] 0x80 is context-specific PRIMITIVE — IMPLICIT OCTET STRING).
    if (choice[0] === 0x80) {
      format = 'seed';
      const r = derRead(choice, 0, 0x80);
      if (r.next !== choice.length) throw new Error('pkcs8: seed trailing bytes');
      seed = r.content;
      if (seed.length !== 64 && seed.length !== 32) throw new Error(`pkcs8: bad seed length ${seed.length}`);
    } else if (choice[0] === 0x04) {
      format = 'expanded';
      const r = derRead(choice, 0, 0x04);
      if (r.next !== choice.length) throw new Error('pkcs8: expandedKey trailing bytes');
      expandedKey = r.content;
      if (expandedKey.length !== expectExpandedLen) throw new Error(`pkcs8: expandedKey ${expandedKey.length} != ${expectExpandedLen}`);
    } else if (choice[0] === 0x30) {
      format = 'both';
      const seq = derRead(choice, 0, 0x30);
      if (seq.next !== choice.length) throw new Error('pkcs8: both-format trailing bytes');
      const inner = derRead(seq.content, 0, 0x04);
      seed = inner.content;
      const inner2 = derRead(seq.content, inner.next, 0x04);
      expandedKey = inner2.content;
      if (inner2.next !== seq.content.length) throw new Error('pkcs8: both-format trailing bytes');
      if (expandedKey.length !== expectExpandedLen) throw new Error(`pkcs8: expandedKey ${expandedKey.length} != ${expectExpandedLen}`);
    } else {
      throw new Error(`pkcs8: unknown CHOICE tag 0x${choice[0].toString(16)}`);
    }
    return { version: ver, oid: oidToDotted(oid.content), format, seed, expandedKey, publicKey };
  };

  const rfcX509 = async (rfcNumber, family, levels, expandedLens, pkLens, seedHexLen) => {
    const res = await fetch(`https://www.rfc-editor.org/rfc/rfc${rfcNumber}.txt`);
    if (!res.ok) throw new Error(`fetch failed for rfc${rfcNumber}.txt: HTTP ${res.status}`);
    const txt = await res.text();
    const pemBlocks = parsePemBlocks(txt, 'C.1.  Example Private Keys');
    if (pemBlocks.length < 12) throw new Error(`rfc${rfcNumber}: expected >= 12 PEM blocks, got ${pemBlocks.length}`);
    const levelByHeading = (s) => {
      const m = s.match(/C\.1\.(\d)\./);
      return levels[Number(m[1]) - 1];
    };
    const formatByHeading = (s) => {
      const m = s.match(/C\.1\.\d\.(\d)\./);
      return { 1: 'seed', 2: 'expanded', 3: 'both' }[Number(m[1])];
    };
    const privateKeys = [];
    const badKeys = [];
    for (const b of pemBlocks) {
      if (b.section.startsWith('C.4')) {
        // All C.4 negative examples are for the lowest security level
        // (ML-KEM-512 / ML-DSA-44 per the RFC prose). Record the CHOICE tag
        // so tests know each case's import-time contract: 'both'-format keys
        // fail the seed-consistency check at import; expanded-only mutated
        // keys parse at import and fail at first decapsulate (FIPS 203 §7.3).
        const badDer = Buffer.from(b.pem.match(/-----BEGIN PRIVATE KEY-----([\s\S]*?)-----END PRIVATE KEY-----/)[1].replace(/\s/g, ''), 'base64');
        // Walk to the CHOICE tag inside the privateKey OCTET STRING:
        // outer hdr + version TLV + algId TLV lands on the OCTET STRING,
        // whose first two bytes are its header — the next byte is the tag.
        // Use derRead (defined above) to walk properly at any depth.
        const outer = derRead(badDer, 0, 0x30);
        const ver = derRead(outer.content, 0, 0x02);
        const alg = derRead(outer.content, ver.next, 0x30);
        const priv = derRead(outer.content, alg.next, 0x04);
        const format = { 0x80: 'seed', 0x04: 'expanded', 0x30: 'both' }[priv.content[0]] ?? 'unknown';
        badKeys.push({
          section: b.section,
          level: levels[0],
          format,
          der: badDer.toString('hex'),
        });
        continue;
      }
      if (!/C\.1\.\d\.\d\./.test(b.section)) continue; // good private keys live in C.1.x.y sub-sections (Seed/Expanded/Both Format)
      const level = levelByHeading(b.section);
      const format = formatByHeading(b.section);
      const der = Buffer.from(b.pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, '').replace(/\s/g, ''), 'base64');
      const parsed = parsePkcs8(der, pkLens[levels.indexOf(level)], expandedLens[levels.indexOf(level)]);
      if (parsed.format !== format) throw new Error(`rfc${rfcNumber}: format heading ${format} != parsed ${parsed.format}`);
      const expectedOid = family === 'ML-KEM'
        ? `2.16.840.1.101.3.4.4.${levels.indexOf(level) + 1}`
        : `2.16.840.1.101.3.4.3.${17 + levels.indexOf(level)}`;
      if (parsed.oid !== expectedOid) throw new Error(`rfc${rfcNumber}: OID ${parsed.oid} != ${expectedOid}`);
      const seedHex = parsed.seed ? parsed.seed.toString('hex') : '';
      if (parsed.format === 'seed' || parsed.format === 'both') {
        // The RFC's fixed example seed is the incrementing byte pattern
        // 000102...<len-1> (64 B for ML-KEM, 32 B for ML-DSA).
        const pattern = Array.from({ length: seedHexLen }, (_, i) => i)
          .map((b) => b.toString(16).padStart(2, '0')).join('');
        if (seedHex !== pattern) throw new Error(`rfc${rfcNumber}: seed ${seedHex.slice(0, 24)} != incrementing pattern`);
      }
      privateKeys.push({
        level,
        format,
        oid: parsed.oid,
        seed: seedHex,
        expandedKey: parsed.expandedKey ? parsed.expandedKey.toString('hex') : '',
        privateKeyDer: der.toString('hex'),
        version: parsed.version,
      });
    }
    // Public keys: three sequential PEMs under C.2 (no sub-headings; the
    // prose names the parameter set). Order of appearance = levels order,
    // verified by the OID check below.
    const publicKeys = [];
    const pubBlocks = pemBlocks.filter((b) => b.section.startsWith('C.2'));
    for (const b of pubBlocks) {
      const idx = publicKeys.length;
      if (idx >= levels.length) throw new Error(`rfc${rfcNumber}: more public-key PEMs than parameter sets`);
      const level = levels[idx];
      const spkiDer = Buffer.from(b.pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, '').replace(/\s/g, ''), 'base64');
      const top = derRead(spkiDer, 0, 0x30);
      const alg = derRead(top.content, 0, 0x30);
      const oid = derRead(alg.content, 0, 0x06);
      const bs = derRead(top.content, alg.next, 0x03);
      if (bs.content[0] !== 0) throw new Error(`rfc${rfcNumber}: SPKI unused bits != 0`);
      const pk = bs.content.subarray(1);
      if (pk.length !== pkLens[levels.indexOf(level)]) throw new Error(`rfc${rfcNumber}: pk ${pk.length} != ${pkLens[levels.indexOf(level)]}`);
      const expectedOid = family === 'ML-KEM'
        ? `2.16.840.1.101.3.4.4.${idx + 1}`
        : `2.16.840.1.101.3.4.3.${17 + idx}`;
      const oidStr = oidToDotted(oid.content);
      if (oidStr !== expectedOid) throw new Error(`rfc${rfcNumber}: public OID ${oidStr} != ${expectedOid}`);
      publicKeys.push({
        level,
        oid: oidStr,
        publicKey: pk.toString('hex'),
        spkiDer: spkiDer.toString('hex'),
      });
    }
    if (privateKeys.length !== 9) {
      throw new Error(`rfc${rfcNumber}: expected 9 good private keys, got ${privateKeys.length}`);
    }
    if (publicKeys.length !== 3) {
      throw new Error(`rfc${rfcNumber}: expected 3 public keys, got ${publicKeys.length}`);
    }
    void badKeys;
    writeFileSync(
      join(X509_DIR, `rfc${rfcNumber}.json`),
      JSON.stringify({ algorithm: family, source: `RFC ${rfcNumber} Appendix C (official examples, seed 000102...1e1f)`, privateKeys, publicKeys }, null, 1),
    );
    console.log(`fetched rfc${rfcNumber}.json (${privateKeys.length} private + ${publicKeys.length} public keys)`);

    if (badKeys.length > 0) {
      writeFileSync(
        join(X509_DIR, `rfc${rfcNumber}-bad.json`),
        JSON.stringify({ algorithm: family, source: `RFC ${rfcNumber} Appendix C.4 (inconsistent keys — MUST be rejected)`, cases: badKeys }, null, 1),
      );
      console.log(`fetched rfc${rfcNumber}-bad.json (${badKeys.length} negative cases)`);
    }
  };

  // RFC 9935: ML-KEM-512/768/1024 — expandedKey 1632/2400/3168, pk 800/1184/1568, seed 64 B.
  // RFC 9881: ML-DSA-44/65/87 — expandedKey 2560/4032/4896, pk 1312/1952/2592, seed 32 B.
  await rfcX509(9935, 'ML-KEM', [512, 768, 1024], [1632, 2400, 3168], [800, 1184, 1568], 64);
  await rfcX509(9881, 'ML-DSA', [44, 65, 87], [2560, 4032, 4896], [1312, 1952, 2592], 32);
}

// ------------------------------------------------------------- wycheproof --
// Google's Project Wycheproof ECDH suites for the two NIST curves the CG
// hybrids use — the adversarial oracle for the new Weierstrass code (valid
// cases pin the arithmetic, invalid cases pin the input validation).
//
// The project moved from google/wycheproof to C2SP/wycheproof; the raw URLs
// below are the current canonical ones. Use the `_ecpoint` variants (raw
// SEC 1 points) — the plain ecdh_secpXXXr1_test.json files DER-encode public
// keys as SubjectPublicKeyInfo, which a point-based API cannot consume.
// Case counts at fetch time (kept as floors): P-256 330 valid / 1 acceptable
// / 24 invalid; P-384 771 valid / 1 acceptable / 18 invalid.
const WYCHE_DIR = join(ROOT, 'vectors', 'wycheproof');
const WYCHE_BASE = 'https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1';
const WYCHE_SPECS = [
  { file: 'ecdh-secp256r1-ecpoint.json', src: 'ecdh_secp256r1_ecpoint_test.json' },
  { file: 'ecdh-secp384r1-ecpoint.json', src: 'ecdh_secp384r1_ecpoint_test.json' },
];
mkdirSync(WYCHE_DIR, { recursive: true });
for (const spec of WYCHE_SPECS) {
  const dest = join(WYCHE_DIR, spec.file);
  if (force || !existsSync(dest)) {
    const res = await fetch(`${WYCHE_BASE}/${spec.src}`);
    if (!res.ok) throw new Error(`fetch failed for ${spec.src}: HTTP ${res.status}`);
    const upstream = await res.json();
    // Keep every case (the invalid set IS the point) but drop the prose and
    // the per-group envelope: one flat list of {tcId, comment, flags,
    // public, private, shared, result}, lowercase-hex verbatim from upstream.
    const trimmed = upstream.testGroups.flatMap((g) =>
      g.tests.map((t) => ({
        tcId: t.tcId,
        comment: t.comment,
        flags: t.flags,
        public: t.public.toLowerCase(),
        private: t.private.toLowerCase(),
        shared: (t.shared || '').toLowerCase(),
        result: t.result,
      }))
    );
    if (trimmed.length !== upstream.numberOfTests) {
      throw new Error(`wycheproof ${spec.src}: expected ${upstream.numberOfTests} cases, flattened ${trimmed.length}`);
    }
    writeFileSync(dest, JSON.stringify(trimmed, null, 1));
    console.log(`fetched ${spec.src} -> vectors/wycheproof/${spec.file} (${trimmed.length} cases)`);
  } else {
    console.log(`exists  vectors/wycheproof/${spec.file}`);
  }
}

// ------------------------------------------------------------------- hpke --
// HPKE stack fixtures (v0.6.0), all under vectors/hpke/ (+ Wycheproof under
// vectors/wycheproof/ where the suites already read it):
//   rfc9180/            RFC 9180 Appendix A suite vectors parsed from the
//                       authoritative RFC text (+ index.json)
//   hkdf/rfc5869.json   RFC 5869 Appendix A test cases (all hashes; the
//                       suites filter to SHA-256)
//   chacha20poly1305/rfc8439.json   RFC 8439 block/cipher/Poly1305/AEAD
//                       sections; the keystream⊕pt identities gate parsing
//   aes-gcm/aes_ecb_blocks.json     FIPS 197 C.1–C.3 constants (verified
//                       against OpenSSL at generation) + random differentials
//   hpke-pq/            draft-ietf-hpke-pq vectors from hpkewg/hpke-pq
//                       (+ index.json with replayability metadata)
// The raw RFC texts are committed under vectors/rfc/ so every parsed number
// is traceable to its source and offline re-parses stay byte-stable.
const HPKE_ROOT = join(ROOT, 'vectors', 'hpke');
const HPKE_RFC9180_DIR = join(HPKE_ROOT, 'rfc9180');
const HPKE_HKDF_DIR = join(HPKE_ROOT, 'hkdf');
const HPKE_CHACHA_DIR = join(HPKE_ROOT, 'chacha20poly1305');
const HPKE_GCM_DIR = join(HPKE_ROOT, 'aes-gcm');
const HPKE_PQ_DIR = join(HPKE_ROOT, 'hpke-pq');
const RFC_TXT_DIR = join(ROOT, 'vectors', 'rfc');
const RFC_BASE = 'https://www.rfc-editor.org/rfc';
const WYCHEPROOF_V1_BASE =
  'https://raw.githubusercontent.com/google/wycheproof/master/testvectors_v1';

async function fetchRfc(number) {
  const dest = join(RFC_TXT_DIR, `rfc${number}.txt`);
  if (!force && existsSync(dest)) return readFileSync(dest, 'utf8');
  const res = await fetch(`${RFC_BASE}/rfc${number}.txt`);
  if (!res.ok) throw new Error(`fetch failed for rfc${number}: HTTP ${res.status}`);
  const text = await res.text();
  if (!text.includes('Abstract')) throw new Error(`rfc${number} does not look like an RFC`);
  mkdirSync(RFC_TXT_DIR, { recursive: true });
  writeFileSync(dest, text);
  console.log(`fetched  rfc${number}.txt (${text.split('\n').length} lines)`);
  return text;
}

async function fetchWycheproofJson(name) {
  const res = await fetch(`${WYCHEPROOF_V1_BASE}/${name}`);
  if (!res.ok) throw new Error(`fetch failed for ${name}: HTTP ${res.status}`);
  const body = await res.text();
  const json = JSON.parse(body);
  if (json.testGroups === undefined) throw new Error(`${name} has no testGroups`);
  console.log(`fetched  ${name} (${json.testGroups.length} groups)`);
  return body;
}

// Field-record parser: RFC vector sections are blank-line-separated records;
// a record is a run of `field: value` entries whose hex may wrap onto more
// indented lines. Continuations append until the next `field:` or the end.
function parseRecords(lines) {
  const records = [];
  let current = null;
  for (const line of lines) {
    const field = line.match(/^\s{2,3}([A-Za-z_][\w ]*?):\s*(.*)$/);
    if (field) {
      if (current === null) records.push((current = {}));
      current[field[1]] = field[2].trim();
    } else if (current !== null && /^\s{2,3}\S/.test(line)) {
      const key = Object.keys(current).at(-1);
      current[key] += line.trim();
    } else if (line.trim() === '') {
      current = null;
    }
  }
  return records;
}

function recordHex(record, field) {
  const value = record[field];
  if (value === undefined) throw new Error(`missing field ${field} in ${JSON.stringify(record)}`);
  const h = value.replace(/ /g, '');
  if (!/^[0-9a-fA-F]*$/.test(h)) throw new Error(`field ${field} is not hex: ${value}`);
  return h.toLowerCase();
}

function parseRfc9180(text) {
  const lines = text.split('\n');
  // Suite sections are top-level headings "A.<n>.  <title>"; sub-sections
  // (A.<n>.<m>.) belong to the enclosing suite.
  const suiteStarts = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^A\.(\d+)\.  (\S.*)$/);
    if (m) suiteStarts.push({ n: Number(m[1]), title: m[2].trim(), start: i + 1 });
  }
  const suites = suiteStarts.map((s, idx) => {
    const end = idx + 1 < suiteStarts.length ? suiteStarts[idx + 1].start : lines.length;
    const body = lines.slice(s.start, end);
    const out = { section: `A.${s.n}.`, title: s.title };

    // Setup sections: A.<n>.<m>. headings partition Base/PSK/Auth/AuthPSK.
    const setupHeadings = [];
    for (let i = 0; i < body.length; i++) {
      const m = body[i].match(/^A\.\d+\.(\d+)\.  (\S.*)$/);
      if (m) setupHeadings.push({ sub: Number(m[1]), title: m[2].trim(), rel: i });
    }
    const setups = setupHeadings.map((h, idx) => {
      const endRel = idx + 1 < setupHeadings.length ? setupHeadings[idx + 1].rel : body.length;
      const part = body.slice(h.rel + 1, endRel);
      const records = parseRecords(part);
      const setup = { kind: h.title.replace(/ Setup Information.*/i, '').toLowerCase() };
      const hdr = records[0];
      setup.mode = Number(hdr['mode']);
      setup.kem_id = Number(hdr['kem_id']);
      setup.kdf_id = Number(hdr['kdf_id']);
      setup.aead_id = Number(hdr['aead_id']);
      for (const k of ['info', 'ikmE', 'pkEm', 'skEm', 'ikmR', 'pkRm', 'skRm', 'ikmS', 'pkSm', 'skSm', 'psk', 'psk_id', 'enc', 'shared_secret', 'key_schedule_context', 'secret', 'key', 'base_nonce', 'exporter_secret']) {
        if (hdr[k] !== undefined) setup[k] = recordHex(hdr, k);
      }
      // Sub-partitions inside a setup: Encryptions / Exported Values,
      // matched by title (numbering shifts in the Export-Only suite, where
      // Exported Values is the first sub-section).
      const partLines = part;
      const encIdx = partLines.findIndex((l) => /^A\.\d+\.\d+\.\d+\.\s+Encryptions$/.test(l.trim()));
      const expIdx = partLines.findIndex((l) => /^A\.\d+\.\d+\.\d+\.\s+Exported Values$/.test(l.trim()));
      const encLines = encIdx !== -1 ? partLines.slice(encIdx, expIdx !== -1 ? expIdx : partLines.length) : [];
      const expLines = expIdx !== -1 ? partLines.slice(expIdx) : [];
      setup.encryptions = [];
      for (const rec of parseRecords(encLines)) {
        if (rec['sequence number'] === undefined) continue;
        setup.encryptions.push({
          sequence: Number(rec['sequence number']),
          pt: recordHex(rec, 'pt'),
          aad: recordHex(rec, 'aad'),
          nonce: recordHex(rec, 'nonce'),
          ct: recordHex(rec, 'ct'),
        });
      }
      setup.exports = [];
      for (const rec of parseRecords(expLines)) {
        if (rec.L === undefined) continue;
        setup.exports.push({
          exporter_context: rec.exporter_context ?? '',
          L: Number(rec.L),
          exported_value: recordHex(rec, 'exported_value'),
        });
      }
      return setup;
    });
    return { ...out, setups };
  });
  return suites;
}

function parseRfc5869(text) {
  // "A.1.  Test Case 1" headings; `Field = 0x…` entries whose hex may wrap
  // on deeper-indented lines ending with "(N octets)" annotations.
  const cases = [];
  const lines = text.split('\n');
  let current = null;
  const fieldRe = /^\s{3}(Hash|IKM|salt|info|L|PRK|OKM)\s*=\s*(.*)$/;
  for (const line of lines) {
    const heading = line.match(/^A\.\d+\.\s+Test Case \d+$/);
    if (heading) {
      current = { name: heading[0].replace(/^A\.\d+\.\s+/, '').trim() };
      cases.push(current);
      continue;
    }
    if (current === null) continue;
    const field = line.match(fieldRe);
    if (field) {
      current[field[1]] = field[2].trim().replace(/\s*\(\d+ octets\)$/, '');
    } else if (/^\s{6,}\S/.test(line) && Object.keys(current).length > 0) {
      const key = Object.keys(current).at(-1);
      current[key] += ' ' + line.trim().replace(/\s*\(\d+ octets\)$/, '');
    }
  }
  for (const c of cases) {
    for (const k of Object.keys(c)) {
      if (k === 'name' || k === 'Hash') continue;
      if (k === 'L') { c.L = Number(c.L); continue; }
      if (/not provided/i.test(c[k])) { c[k] = ''; continue; }
      c[k] = c[k].replace(/^0x/, '').replace(/ /g, '').toLowerCase();
      if (!/^[0-9a-f]*$/.test(c[k])) throw new Error(`rfc5869: ${c.name} field ${k} is not hex: ${c[k]}`);
    }
  }
  return cases;
}

// RFC 8439: four vectors, each from its own section: ChaCha20 block function
// (§2.3.2), ChaCha20 cipher (§2.4.2), Poly1305 MAC (§2.5.2), AEAD
// construction (§2.8.2). Hex appears in three formats, each with its own
// parser: `xx:` bullets that wrap mid-byte onto indented lines, 16-per-row
// hexdumps with offset and ASCII columns, and colon-separated single lines.
// Section bodies are sliced from line-start headings — indexOf would hit the
// table of contents first.
const RFC8439_HEXDUMP_ROW = /^\s{1,5}\d{1,3}\s{2}((?:[0-9a-f]{2} ){1,16})/;

function grabSection(text, headingRe) {
  const lines = text.split('\n');
  const starts = [];
  for (let i = 0; i < lines.length; i++) {
    if (/^\d+(\.\d+)*\.  \S/.test(lines[i])) starts.push(i);
  }
  const start = starts.find((i) => headingRe.test(lines[i]));
  if (start === undefined) throw new Error(`rfc8439: no section matches ${headingRe}`);
  const end = starts.find((i) => i > start) ?? lines.length;
  return lines.slice(start, end);
}

function hexdumpAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: hexdump label ${labelRe} not found`);
  let h = '';
  for (const line of lines.slice(i + 1)) {
    const m = line.match(RFC8439_HEXDUMP_ROW);
    if (!m) break;
    h += m[1].replace(/ /g, '');
  }
  if (h === '') throw new Error(`rfc8439: no hexdump rows after ${labelRe}`);
  return h;
}

// `o  Key = 00:01:…` bullets whose hex wraps mid-byte onto indented
// continuation lines; the value ends at the first sentence boundary (".  ")
// or the next non-indented line. Stripping colons/spaces glues mid-byte
// wraps back together.
function bulletHexAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: bullet label ${labelRe} not found`);
  let h = '';
  for (let j = i; j < lines.length; j++) {
    const piece = j === i ? lines[j].slice(lines[j].search(/[=:]/) + 1) : lines[j];
    // Value ends at a sentence period (".  " mid-line or "." at line end).
    const cut = piece.search(/\.(?=\s|$)/);
    h += cut !== -1 ? piece.slice(0, cut) : piece;
    if (cut !== -1 || (j > i && !/^\s{5,}/.test(lines[j]))) break;
  }
  h = h.replace(/[:()\s]/g, '').toLowerCase();
  if (!/^[0-9a-f]*$/.test(h)) throw new Error(`rfc8439: bullet ${labelRe} is not hex: ${h}`);
  return h;
}

function tagAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: tag label ${labelRe} not found`);
  let raw = lines[i].slice(lines[i].indexOf(':') + 1).trim();
  if (raw === '') raw = (lines[i + 1] ?? '').trim();
  const h = raw.replace(/:/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(h)) throw new Error(`rfc8439: tag is not 16 bytes: ${raw}`);
  return h;
}

function colonLinesAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: label ${labelRe} not found`);
  let h = '';
  for (const line of lines.slice(i + 1)) {
    const t = line.trim();
    if (!/^[0-9a-f]{2}(:[0-9a-f]{2})*:?$/.test(t)) break;
    h += t.replace(/:/g, '');
  }
  if (h === '') throw new Error(`rfc8439: no colon-hex lines after ${labelRe}`);
  return h;
}

function parseRfc8439(text) {
  const block = grabSection(text, /^2\.3\.2\./);
  const cipher = grabSection(text, /^2\.4\.2\./);
  const poly = grabSection(text, /^2\.5\.2\./);
  const aead = grabSection(text, /^2\.8\.2\./);
  const fixedCommon = hexdumpAfter(aead, /^   32-bit fixed-common part:$/);
  const iv = hexdumpAfter(aead, /^   IV:$/);
  return {
    chacha20Block: {
      key: bulletHexAfter(block, / o  Key =/),
      nonce: bulletHexAfter(block, / o  Nonce =/),
      counter: Number(bulletHexAfter(block, / o  Block Count =/)),
      block: hexdumpAfter(block, /^  Serialized Block:$/),
    },
    chacha20: {
      key: bulletHexAfter(cipher, / o  Key =/),
      nonce: bulletHexAfter(cipher, / o  Nonce =/),
      counter: Number(bulletHexAfter(cipher, / o  Initial Counter =/)),
      pt: hexdumpAfter(cipher, /^  Plaintext Sunscreen:$/),
      ct: hexdumpAfter(cipher, /^  Ciphertext Sunscreen:$/),
      keystream: colonLinesAfter(cipher, /^   Keystream:$/),
    },
    poly1305: {
      key: bulletHexAfter(poly, / o  Key Material:/),
      msg: hexdumpAfter(poly, /^  Message to be Authenticated:$/),
      tag: tagAfter(poly, /^   Tag:/),
    },
    aead: {
      key: hexdumpAfter(aead, /^  Key:$/),
      // ChaCha20 AEAD nonce = 4-byte little-endian block counter + IV.
      fixedCommon,
      iv,
      nonce: fixedCommon + iv,
      aad: hexdumpAfter(aead, /^   AAD:$/),
      pt: hexdumpAfter(aead, /^  Plaintext:$/),
      otk: hexdumpAfter(aead, /^  Poly1305 Key:$/),
      ct: hexdumpAfter(aead, /^  Ciphertext:$/),
      keystream: colonLinesAfter(aead, /^   keystream bytes:$/),
      tag: tagAfter(aead, /^   Tag:/),
    },
  };
}

// Raw AES block-cipher differential. The FIPS 197 Appendix C worked examples
// are committed only after OpenSSL agrees with the official constants (a
// transcription from the standard can never silently survive), and every
// key size gets additional OpenSSL-backed random-block cases. GCM in both
// twins reduces to these blocks, so this pins the cipher core independently
// of the GHASH layer. Write-once: the random differential blocks make the
// fixture non-reproducible by design.
function aesEcbBlock(keyHex, ptHex) {
  const cipher = createCipheriv(`aes-${keyHex.length * 4}-ecb`, Buffer.from(keyHex, 'hex'), null);
  cipher.setAutoPadding(false); // raw block cipher, no PKCS#7
  const out = cipher.update(Buffer.from(ptHex, 'hex')).toString('hex') + cipher.final().toString('hex');
  cipher.destroy();
  return out.toLowerCase();
}

function makeAesEcbFixture() {
  const fipsCases = [
    {
      name: 'FIPS 197 C.1 AES-128',
      key: '000102030405060708090a0b0c0d0e0f',
      pt: '00112233445566778899aabbccddeeff',
      ct: '69c4e0d86a7b0430d8cdb78070b4c55a',
    },
    {
      name: 'FIPS 197 C.2 AES-192',
      key: '000102030405060708090a0b0c0d0e0f1011121314151617',
      pt: '00112233445566778899aabbccddeeff',
      ct: 'dda97ca4864cdfe06eaf70a0ec0d7191',
    },
    {
      name: 'FIPS 197 C.3 AES-256',
      key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      pt: '00112233445566778899aabbccddeeff',
      ct: '8ea2b7ca516745bfeafc49904b496089',
    },
  ];
  for (const c of fipsCases) {
    const actual = aesEcbBlock(c.key, c.pt);
    if (actual !== c.ct) {
      throw new Error(`aes-ecb: ${c.name} official constant disagrees with OpenSSL (${actual})`);
    }
    console.log(`checked  ${c.name} — OpenSSL agrees with the FIPS 197 constant`);
  }
  const cases = fipsCases.map((c) => ({ name: c.name, keySize: c.key.length * 4, key: c.key, pt: c.pt, ct: c.ct }));
  for (const keyLen of [16, 24, 32]) {
    for (let i = 0; i < 64; i++) {
      const key = randomBytes(keyLen).toString('hex');
      const pt = randomBytes(16).toString('hex');
      cases.push({
        name: `random AES-${keyLen * 8} #${i}`,
        keySize: keyLen * 8,
        key,
        pt,
        ct: aesEcbBlock(key, pt),
      });
    }
  }
  return cases;
}

{
  const rfc9180 = parseRfc9180(await fetchRfc(9180));
  if (rfc9180.length < 5 || rfc9180.some((s) => s.setups.length !== 4)) {
    throw new Error(`rfc9180 parse looks wrong: ${rfc9180.length} suites, setups per suite: ${rfc9180.map((s) => s.setups.length).join(',')}`);
  }
  mkdirSync(HPKE_RFC9180_DIR, { recursive: true });
  const index = [];
  for (const suite of rfc9180) {
    const file = `${suite.section.replace(/\./g, '-').toLowerCase()}.json`;
    const setups = suite.setups;
    const summary = `${suite.title} — modes ${setups.map((s) => s.mode).join(',')} (kem ${setups[0].kem_id}/kdf ${setups[0].kdf_id}/aead ${setups[0].aead_id}), ${setups.reduce((n, s) => n + s.encryptions.length, 0)} encryptions, ${setups.reduce((n, s) => n + s.exports.length, 0)} exports`;
    console.log(`parsed   ${suite.section} ${summary}`);
    writeFileSync(join(HPKE_RFC9180_DIR, file), JSON.stringify(suite, null, 2) + '\n');
    index.push({ section: suite.section, title: suite.title, file, mode: setups[0].mode, kem_id: setups[0].kem_id, kdf_id: setups[0].kdf_id, aead_id: setups[0].aead_id, setups: setups.map((s) => s.kind) });
  }
  writeFileSync(join(HPKE_RFC9180_DIR, 'index.json'), JSON.stringify(index, null, 2) + '\n');
  console.log(`wrote    ${rfc9180.length} HPKE suites + index.json`);

  const hkdf = parseRfc5869(await fetchRfc(5869));
  const hkdfSha256 = hkdf.filter((c) => c.Hash === 'SHA-256');
  if (hkdfSha256.length < 3) throw new Error(`rfc5869 parse looks wrong: ${hkdf.length} cases`);
  mkdirSync(HPKE_HKDF_DIR, { recursive: true });
  writeFileSync(join(HPKE_HKDF_DIR, 'rfc5869.json'), JSON.stringify(hkdf, null, 2) + '\n');
  console.log(`wrote    vectors/hpke/hkdf/rfc5869.json (${hkdf.length} cases)`);

  const rfc8439 = parseRfc8439(await fetchRfc(8439));
  // The RFC's own keystream ⊕ plaintext = ciphertext identity proves the
  // hexdump parsing is byte-correct before any implementation exists.
  const xorHex = (a, b) =>
    Buffer.from(a, 'hex').map((byte, i) => byte ^ parseInt(b.slice(i * 2, i * 2 + 2), 16)).toString('hex');
  if (xorHex(rfc8439.chacha20.keystream, rfc8439.chacha20.pt) !== rfc8439.chacha20.ct) {
    throw new Error('rfc8439 §2.4.2: keystream xor pt != ct — hexdump parse is wrong');
  }
  if (xorHex(rfc8439.aead.keystream, rfc8439.aead.pt) !== rfc8439.aead.ct) {
    throw new Error('rfc8439 §2.8.2: keystream xor pt != ct — hexdump parse is wrong');
  }
  if (rfc8439.aead.nonce.length !== 24 || rfc8439.aead.key.length !== 64 || rfc8439.aead.otk.length !== 64) {
    throw new Error('rfc8439 §2.8.2: key/nonce/OTK lengths look wrong');
  }
  if (rfc8439.chacha20Block.block.length !== 128 || rfc8439.poly1305.key.length !== 64 || rfc8439.poly1305.msg.length !== 68) {
    throw new Error('rfc8439: block/poly1305 lengths look wrong');
  }
  mkdirSync(HPKE_CHACHA_DIR, { recursive: true });
  writeFileSync(join(HPKE_CHACHA_DIR, 'rfc8439.json'), JSON.stringify(rfc8439, null, 2) + '\n');
  console.log(`wrote    vectors/hpke/chacha20poly1305/rfc8439.json (block + cipher + poly1305 + AEAD vectors)`);

  for (const name of ['aes_gcm_test.json', 'chacha20_poly1305_test.json']) {
    const dest = join(WYCHE_DIR, name);
    if (!force && existsSync(dest)) {
      console.log(`exists   vectors/wycheproof/${name}`);
      continue;
    }
    const body = await fetchWycheproofJson(name);
    mkdirSync(WYCHE_DIR, { recursive: true });
    writeFileSync(dest, body);
    console.log(`wrote    vectors/wycheproof/${name}`);
  }

  // draft-ietf-hpke-pq (official test vectors from the draft authors' repo,
  // hpkewg/hpke-pq). 13 suites, all mode 0: ML-KEM-512/768/1024 (kem
  // 0x40-42), MLKEM768-P256 (0x50), MLKEM1024-P384 (0x51), MLKEM768-X25519
  // (0x647a), plus classical DHKEM rows for SHAKE/TurboSHAKE KDF coverage
  // (P-256 0x10, P-384 0x11, X25519 0x20, X448 0x21). Each suite: setup
  // fields + 10 encryptions + 5 exports. The X448 row is vendored but marked
  // replayable: false (no X448 anywhere in this repo's dependency tree).
  const HPKE_PQ_BASE = 'https://raw.githubusercontent.com/hpkewg/hpke-pq/main/test-vectors.json';
  const pqDest = join(HPKE_PQ_DIR, 'test-vectors.json');
  let pqCases;
  if (!force && existsSync(pqDest)) {
    pqCases = JSON.parse(readFileSync(pqDest, 'utf8'));
    console.log('exists   vectors/hpke/hpke-pq/test-vectors.json');
  } else {
    const res = await fetch(HPKE_PQ_BASE);
    if (!res.ok) throw new Error(`fetch failed for hpke-pq vectors: HTTP ${res.status}`);
    pqCases = await res.json();
    mkdirSync(HPKE_PQ_DIR, { recursive: true });
    writeFileSync(pqDest, JSON.stringify(pqCases, null, 1));
    console.log(`wrote    vectors/hpke/hpke-pq/test-vectors.json (${pqCases.length} suites)`);
  }
  // Structural sanity on every run (committed fixture included): the draft
  // shape is stable, so drift must fail loudly.
  if (!Array.isArray(pqCases) || pqCases.length !== 13) {
    throw new Error(`hpke-pq: expected 13 suites, got ${Array.isArray(pqCases) ? pqCases.length : typeof pqCases}`);
  }
  for (const c of pqCases) {
    if (c.mode !== 0) throw new Error(`hpke-pq: suite kem=${c.kem_id} is not base mode`);
    if (!Array.isArray(c.encryptions) || c.encryptions.length !== 10) {
      throw new Error(`hpke-pq: suite kem=${c.kem_id} kdf=${c.kdf_id} has ${c.encryptions?.length} encryptions, expected 10`);
    }
    if (!Array.isArray(c.exports) || c.exports.length !== 5) {
      throw new Error(`hpke-pq: suite kem=${c.kem_id} kdf=${c.kdf_id} has ${c.exports?.length} exports, expected 5`);
    }
  }
  const expected = [
    [64, 1, 1], [65, 1, 1], [66, 2, 2], [80, 1, 1], [25722, 1, 3], [81, 2, 2],
    [16, 16, 1], [17, 17, 2], [32, 18, 3], [33, 19, 3],
    [80, 16, 2], [25722, 17, 3], [66, 19, 1],
  ];
  for (const [kem, kdf, aead] of expected) {
    if (!pqCases.some((c) => c.kem_id === kem && c.kdf_id === kdf && c.aead_id === aead)) {
      throw new Error(`hpke-pq: missing expected suite kem=${kem} kdf=${kdf} aead=${aead}`);
    }
  }
  // Index with replayability metadata for the test suites.
  const pqIndex = pqCases.map((c) => ({
    kem_id: c.kem_id,
    kdf_id: c.kdf_id,
    aead_id: c.aead_id,
    mode: c.mode,
    // No X448 in the dependency tree; every other suite replays byte-exact.
    replayable: c.kem_id !== 33,
    skipReason: c.kem_id === 33 ? 'DHKEM(X448) not implemented (no X448 in @winlinaung/post-quantum)' : null,
    encryptions: c.encryptions.length,
    exports: c.exports.length,
  }));
  writeFileSync(join(HPKE_PQ_DIR, 'index.json'), JSON.stringify(pqIndex, null, 1));
  console.log(`wrote    vectors/hpke/hpke-pq/index.json (${pqIndex.filter((i) => i.replayable).length} replayable of ${pqIndex.length})`);

  const ecbDest = join(HPKE_GCM_DIR, 'aes_ecb_blocks.json');
  if (!existsSync(ecbDest)) {
    mkdirSync(HPKE_GCM_DIR, { recursive: true });
    writeFileSync(ecbDest, JSON.stringify(makeAesEcbFixture(), null, 2) + '\n');
    console.log('wrote    vectors/hpke/aes-gcm/aes_ecb_blocks.json (FIPS 197 C.1-C.3 + OpenSSL differentials)');
  } else {
    console.log('exists   vectors/hpke/aes-gcm/aes_ecb_blocks.json (write-once: random differentials)');
  }
}

// ----------------------------------------------------------------- falcon --
// Falcon round-3 fixtures, verbatim from the noble-post-quantum 0.8.0 tag
// (the same pinned-raw approach as the hybrids section). Nothing is trimmed:
// the round-3 KATs are the complete official 100-case sets, and the PQClean /
// Deterministic-Falcon files are one / a few complete vectors each.
//
//   round3/falcon{512,1024}-KAT.rsp  official KATs; the .rsp `seed` seeds a
//                                    NIST AES256-CTR DRBG (katrng.c) whose
//                                    first 48-byte draw is the keygen seed and
//                                    whose later draws feed signing randomness
//   round3/fpr.{h,c}                 reference float core, the exact source
//                                    oracle for the u64 float-constant tables;
//                                    sha256-verified against the pins below
//                                    (recorded from the upstream round3 README)
//   pqclean/nistkat_out_*            PQClean NISTKATs (1 case/set; padded
//                                    variants prove the padded retry path)
//   algorand-det/falcon-det*-KAT.txt Deterministic Falcon KATs (algorand/
//                                    falcon), one lowercase-hex line per case
const FALCON_DIR = join(ROOT, 'vectors', 'falcon');
const FALCON_BASE =
  'https://raw.githubusercontent.com/paulmillr/noble-post-quantum/0.8.0/test/vectors/falcon';
// sha256 pins copied from noble-post-quantum 0.8.0 test/vectors/falcon/round3/
// README.md, which itself pins the NIST Falcon-Round3.zip archive
// (https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/
// round-3/submissions/Falcon-Round3.zip, sha256 fd58f045…62f44).
const FPR_SHA256 = {
  'fpr.h': 'f1ee79aa9cb59c6ac901820b95bcce9d32b9a2d845d26e94489bb3e05073ab84',
  'fpr.c': '98bb71888ccc8a7095d6af8785c6563ee9d8dbdfc383dc2c47edf2725a346043',
};
// Per-set expectations: [pk bytes, sk bytes, max compressed-s bytes, logn].
const FALCON_SETS = {
  512: { pk: 897, sk: 1281, maxS2: 711, logn: 9 },
  1024: { pk: 1793, sk: 2305, maxS2: 1421, logn: 10 },
};

// Parses a NIST-style `key = value` .rsp/.nistkat file into per-case records.
function parseRsp(text) {
  const cases = [];
  let cur = null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '') {
      if (cur) {
        cases.push(cur);
        cur = null;
      }
      continue;
    }
    if (line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq < 0) throw new Error('malformed rsp line (no "="): ' + line.slice(0, 40));
    if (!cur) cur = {};
    cur[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
  }
  if (cur) cases.push(cur);
  return cases;
}

// Checks one KAT case's framing. Compact containers are
//   sm = len(2) || nonce(40) || msg || hdr(1) || s2   (len counts hdr + s2);
// padded containers are the fixed-length detached signature followed by the
// message: sm = hdr(0x30+logn) || nonce(40) || s2 padded to 625/1239 || msg.
function checkFalconCase(set, t, padded) {
  const { pk, sk, maxS2, logn } = FALCON_SETS[set];
  if (t.seed.length !== 96) throw new Error(`falcon${set}: seed is not 48 bytes`);
  if (t.pk.length !== pk * 2) throw new Error(`falcon${set}: pk is not ${pk} bytes`);
  if (t.sk.length !== sk * 2) throw new Error(`falcon${set}: sk is not ${sk} bytes`);
  const mlen = Number(t.mlen);
  if (t.msg.length !== mlen * 2) throw new Error(`falcon${set}: mlen/msg mismatch`);
  const smlen = Number(t.smlen);
  if (t.sm.length !== smlen * 2) throw new Error(`falcon${set}: smlen/sm mismatch`);
  if (padded) {
    const sigLen = set === 512 ? 666 : 1280; // 1 hdr + 40 nonce + 625/1239 payload
    if (smlen !== sigLen + mlen) throw new Error(`falcon${set} padded: smlen != ${sigLen} + msg`);
    const hdrHex = t.sm.slice(0, 2).toLowerCase();
    if (hdrHex !== (0x30 + logn).toString(16)) {
      throw new Error(`falcon${set} padded: unexpected sig header ${hdrHex}`);
    }
    // The payload tail is zero padding down to the fixed width.
    const tail = t.sm.slice((sigLen - 4) * 2, sigLen * 2);
    if (!/^0+$/.test(tail)) throw new Error(`falcon${set} padded: payload tail is not zero padding`);
    return;
  }
  const inner = parseInt(t.sm.slice(0, 4), 16); // len(hdr + s2)
  if (inner !== smlen - mlen - 42) throw new Error(`falcon${set}: sm length prefix mismatch`);
  const s2len = inner - 1;
  const hdrHex = t.sm.slice((42 + mlen) * 2, (42 + mlen) * 2 + 2).toLowerCase();
  if (hdrHex !== (0x20 + logn).toString(16)) {
    throw new Error(`falcon${set}: unexpected sig header ${hdrHex}`);
  }
  if (s2len > maxS2) throw new Error(`falcon${set}: s2 exceeds the ${maxS2}-byte ceiling`);
}

const FALCON_SPECS = [
  { file: 'round3/falcon512-KAT.rsp', kind: 'rsp', set: 512, cases: 100, padded: false },
  { file: 'round3/falcon1024-KAT.rsp', kind: 'rsp', set: 1024, cases: 100, padded: false },
  { file: 'round3/fpr.h', kind: 'fpr', name: 'fpr.h' },
  { file: 'round3/fpr.c', kind: 'fpr', name: 'fpr.c' },
  { file: 'pqclean/nistkat_out_falcon-512_clean', kind: 'rsp', set: 512, cases: 1, padded: false },
  { file: 'pqclean/nistkat_out_falcon-1024_clean', kind: 'rsp', set: 1024, cases: 1, padded: false },
  {
    file: 'pqclean/nistkat_out_falcon-padded-512_clean',
    kind: 'rsp',
    set: 512,
    cases: 1,
    padded: true,
  },
  {
    file: 'pqclean/nistkat_out_falcon-padded-1024_clean',
    kind: 'rsp',
    set: 1024,
    cases: 1,
    padded: true,
  },
  { file: 'algorand-det/falcon-det512-KAT.txt', kind: 'det', set: 512, cases: 32 },
  { file: 'algorand-det/falcon-det1024-KAT.txt', kind: 'det', set: 1024, cases: 16 },
];
mkdirSync(FALCON_DIR, { recursive: true });
for (const spec of FALCON_SPECS) {
  const dest = join(FALCON_DIR, spec.file);
  if (!force && existsSync(dest)) {
    console.log(`exists  vectors/falcon/${spec.file}`);
    continue;
  }
  const res = await fetch(`${FALCON_BASE}/${spec.file}`);
  if (!res.ok) throw new Error(`fetch failed for falcon/${spec.file}: HTTP ${res.status}`);
  const body = await res.text();
  if (spec.kind === 'fpr') {
    const digest = createHash('sha256').update(body).digest('hex');
    if (digest !== FPR_SHA256[spec.name]) {
      throw new Error(`fetched falcon/${spec.file} sha256 ${digest} does not match the pin`);
    }
    console.log(`fetched ${spec.file} (sha256 verified vs round-3 archive pin)`);
  } else if (spec.kind === 'rsp') {
    const cases = parseRsp(body);
    if (cases.length !== spec.cases) {
      throw new Error(`fetched falcon/${spec.file} has ${cases.length} cases, expected ${spec.cases}`);
    }
    for (const t of cases) checkFalconCase(spec.set, t, spec.padded);
    console.log(
      `fetched ${spec.file} (${cases.length} case${cases.length > 1 ? 's' : ''}, ` +
        `${spec.padded ? 'padded, ' : ''}framing verified)`
    );
  } else {
    const lines = body.trim().split('\n');
    if (lines.length !== spec.cases) {
      throw new Error(`fetched falcon/${spec.file} has ${lines.length} lines, expected ${spec.cases}`);
    }
    const hdr = (0x30 + FALCON_SETS[spec.set].logn | 0x80).toString(16).padStart(2, '0') + '00';
    for (const l of lines) {
      if (!/^[0-9a-f]+$/.test(l) || !l.startsWith(hdr)) {
        throw new Error(`fetched falcon/${spec.file} line fails det-format check`);
      }
    }
    console.log(`fetched ${spec.file} (${lines.length} det signatures, framing verified)`);
  }
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, body);
}

// Provenance record for humans (and the suites' table-parity test preamble).
{
  const readme = join(FALCON_DIR, 'README.md');
  if (force || !existsSync(readme)) {
    writeFileSync(
      readme,
      `# Falcon test vectors

Vendored by \`scripts/fetch-vectors.mjs\` from the noble-post-quantum 0.8.0 tag
(test/vectors/falcon), which pins everything back to the official round-3
sources. Files are stored verbatim; fetch-time sanity checks parse the KAT
framing and sha256-verify the reference float core.

- \`round3/falcon{512,1024}-KAT.rsp\` — official round-3 KATs (100 cases per
  set). Each case's 48-byte \`seed\` instantiates the NIST AES256-CTR DRBG from
  the submission's \`katrng.c\`: the first 48-byte draw is the keygen seed,
  later draws feed signing randomness (40-byte nonce, 48-byte sampler seed,
  then the encoding stream).
- \`round3/fpr.h\`, \`round3/fpr.c\` — the reference implementation's float core
  (Thomas Pornin), the exact source oracle for every u64 float-constant table
  (fpr_gm_tab, fpr_inv_sigma, fpr_sigma_min, fpr_bnorm_max). Vendored sha256:
  - fpr.h  \`${FPR_SHA256['fpr.h']}\`
  - fpr.c  \`${FPR_SHA256['fpr.c']}\`
- \`pqclean/nistkat_out_falcon-*.txt\` — PQClean clean-implementation NISTKATs
  (one per set). The padded variants exercise the padded encoder's resampling
  path end-to-end.
- \`algorand-det/falcon-det{512,1024}-KAT.txt\` — Deterministic Falcon
  (github.com/algorand/falcon) signatures, one lowercase-hex line per case:
  header (0x30+logn | 0x80), salt-version byte 0x00, then the compressed s2.

Upstream NIST archive:
https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Falcon-Round3.zip
(sha256 fd58f0454f6bfb4713734e60b2d2d75d96fbae62d5180fceeef1039df5362f44;
internal paths Falcon/falcon-round3/Reference_Implementation/falcon{512,1024}/
falcon{512,1024}int/fpr.{h,c}).
`
    );
    console.log('wrote   vectors/falcon/README.md (provenance)');
  }
}

console.log('vectors OK');
