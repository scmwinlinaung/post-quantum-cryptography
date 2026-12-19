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

import { createHash, createHmac } from 'node:crypto';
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
  // Counters enforce the per-set trim: deterministic internal, deterministic
  // external, hedged internal — the first group of each kind per set only.
  const kept = new Set();
  const caps = { detInternal: 3, detExternal: 2, hedgedInternal: 2 };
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
    if (kept.has(key)) continue;
    kept.add(key);
    let n = 0;
    for (const t of group.tests) {
      if (n >= caps[kind]) break;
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
    if (seen.has(key)) continue;
    seen.add(key);
    const counts = { valid: 0, invalid: 0 };
    for (const t of group.tests) {
      const slot = t.testPassed ? 'valid' : 'invalid';
      if (counts[slot] >= QUOTAS[kind][slot]) continue;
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
