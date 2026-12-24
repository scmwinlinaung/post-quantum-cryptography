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

import { createHash, createHmac } from 'node:crypto';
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
