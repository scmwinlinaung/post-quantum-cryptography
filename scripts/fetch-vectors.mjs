// Vendors official test vectors into vectors/ so both test suites read one
// committed source of truth. Offline after the first run; CI fetches only
// when files are missing (or with --force to refresh).
//
//   node scripts/fetch-vectors.mjs [--force]
//
// Phase 0: NIST CAVP ShortMsgKATs for SHA3-256/384/512 + SHAKE128/256
// (Keccak-team format, as also consumed by paulmillr/noble-hashes).
// Phase 1: NIST ACVP subsets (ML-KEM keyGen/encapDecap, ML-DSA keyGen/
// sigGen/sigVer, X25519 key agreement) + X-Wing/hybrid draft vectors,
// trimmed at fetch time to keep the repo lean.
// Later phases append: SLH-DSA, Falcon round-3, PQClean NISTKATs.

import { mkdirSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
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
    // Keep every deterministic group; keep only the first hedged group per
    // parameter set (with its `rnd`, so hedged signing is still byte-exact).
    if (!group.deterministic) {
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

const ACVP_SPECS = [
  { file: 'ml-kem-keygen.json', dir: 'ML-KEM-keyGen-FIPS203', gz: 'internalProjection.json.gz', trim: trimMlKemKeyGen },
  { file: 'ml-kem-encap-decap.json', dir: 'ML-KEM-encapDecap-FIPS203', gz: 'internalProjection.json.gz', trim: trimMlKemEncapDecap },
  { file: 'ml-dsa-keygen.json', dir: 'ML-DSA-keyGen-FIPS204', gz: 'internalProjection.json.gz', trim: trimMlDsaKeyGen },
  { file: 'ml-dsa-siggen.json', dir: 'ML-DSA-sigGen-FIPS204', gz: 'internalProjection.json.gz', trim: trimMlDsaSigGen },
  { file: 'ml-dsa-sigver.json', dir: 'ML-DSA-sigVer-FIPS204', gz: 'internalProjection.json.gz', trim: trimMlDsaSigVer },
  { file: 'x25519.json', dir: 'XECDH-SSC-RFC7748', gz: 'internalProjection.json.gz', trim: trimX25519 },
];

const acvp = {};
for (const spec of ACVP_SPECS) {
  acvp[spec.file.replace('.json', '')] = await fetchAcvpGz(spec.dir, spec.gz);
}
for (const spec of ACVP_SPECS) {
  const key = spec.file.replace('.json', '');
  const dest = join(ACVP_DIR, spec.file);
  if (force || !existsSync(dest)) {
    const trimmed = spec.trim(acvp[key]);
    if (trimmed.length === 0) {
      throw new Error(`trimmed ${spec.file} is empty — parser out of sync with ACVP format`);
    }
    mkdirSync(ACVP_DIR, { recursive: true });
    writeFileSync(dest, JSON.stringify(trimmed, null, 1));
    console.log(`fetched ${spec.dir} -> vectors/acvp/${spec.file} (${trimmed.length} cases)`);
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

console.log('vectors OK');
