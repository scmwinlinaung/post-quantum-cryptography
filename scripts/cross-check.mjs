// Cross-language differential check: proves the Dart and TypeScript packages
// produce byte-identical results on identical inputs.
//
//   node scripts/cross-check.mjs
//
// Direction 1: JS generates deterministic cases (seeded PRNG), Dart computes,
//              JS verifies Dart's answers against the TS twin.
// Direction 2: JS computes with the TS twin, Dart verifies via
//              tool/cross_check.dart verify (independent recompute + assert).
//
// Coverage: SHA-3/SHAKE hash streams, plus ML-KEM, X25519, X-Wing, ML-DSA,
// SLH-DSA and Falcon keygen/encapsulate/decapsulate/sign/verify ops (vs the
// TS twin's built dist), and the key encodings (RFC 9964 COSE_Key, RFC 9935 /
// RFC 9881 SPKI + PKCS#8, RFC 7468 PEM). Every hash/XOF here is the twin's
// OWNED implementation (src/hash.ts). Deterministic seeds only — failures are
// reproducible byte-for-byte.

import { execSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DART_PKG = join(ROOT, 'packages', 'post_quantum_cryptography');
const TS_DIST = join(ROOT, 'packages', 'post-quantum', 'dist', 'index.js');

// The TS twin is imported from its built dist; rebuild it so the check can
// never validate stale code.
execSync('npm run build', { cwd: join(ROOT, 'packages', 'post-quantum'), stdio: 'inherit' });
const ts = await import(pathToFileURL(TS_DIST).href);

// Deterministic PRNG so failures are reproducible byte-for-byte.
function mulberry32(seed) {
  let a = seed | 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const SEED = 0x5051; // fixed, printed on failure
const rand = mulberry32(SEED);
const randomBytes = (n) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = Math.floor(rand() * 256);
  return out;
};

const hex = (u8) => Buffer.from(u8).toString('hex');

// --- Case set ----------------------------------------------------------------
const CASES = [];
let n = 0;

// Hash streams with varied chunk splits that straddle the 136/168-byte
// Keccak rate boundaries (TS impl vs the Dart twin).
{
  const addCase = (algo, totalLen, outLen, splits) => {
    const msg = randomBytes(totalLen);
    const chunks = [];
    let off = 0;
    for (const size of splits) {
      chunks.push(msg.subarray(off, Math.min(off + size, totalLen)));
      off += size;
    }
    if (off < totalLen) chunks.push(msg.subarray(off));
    CASES.push({
      name: `case${n++}-${algo}-${totalLen}`,
      algo,
      outLen,
      chunks: chunks.map(hex),
    });
  };
  const straddle = (total) => [1, 167, 168, 169, 3, total - 508]; // sums to total
  addCase('sha3-256', 700, undefined, straddle(700));
  addCase('sha3-384', 700, undefined, straddle(700));
  addCase('sha3-512', 700, undefined, straddle(700));
  addCase('shake128', 700, 32, straddle(700));
  addCase('shake256', 700, 64, straddle(700));
  addCase('sha3-256', 136, undefined, [135, 1]);
  addCase('sha3-256', 136, undefined, [1, 134, 1]);
  addCase('sha3-512', 72, undefined, [71, 1]);
  addCase('shake256', 600, 1000, [0, 136, 0, 168, 296]);
  addCase('sha3-384', 1, undefined, [1]);
  addCase('sha3-512', 0, undefined, [0]);
}

// SHA-2 streams straddling the 64/128-byte block boundaries, plus HMAC with
// long keys (> blockLen: exercises the hash-then-pad path) and short keys.
{
  const addSha2 = (algo, totalLen, splits) => {
    const msg = randomBytes(totalLen);
    const chunks = [];
    let off = 0;
    for (const size of splits) {
      chunks.push(msg.subarray(off, Math.min(off + size, totalLen)));
      off += size;
    }
    if (off < totalLen) chunks.push(msg.subarray(off));
    CASES.push({ name: `case${n++}-${algo}-${totalLen}`, algo, chunks: chunks.map(hex) });
  };
  addSha2('sha256', 300, [1, 63, 64, 65, 3, 104]);
  addSha2('sha512', 300, [1, 127, 128, 3, 41]);
  addSha2('sha256', 64, [63, 1]);
  addSha2('sha512', 128, [127, 1]);
  for (const algo of ['hmac-sha256', 'hmac-sha512']) {
    const keyLen = algo.endsWith('256') ? 200 : 130; // > blockLen: hash-first path
    CASES.push({
      name: `case${n++}-${algo}-longkey`,
      algo,
      key: hex(randomBytes(keyLen)),
      chunks: [hex(randomBytes(64)), hex(randomBytes(200))],
    });
    CASES.push({
      name: `case${n++}-${algo}-shortkey`,
      algo,
      key: hex(randomBytes(16)),
      chunks: [hex(randomBytes(1))],
    });
  }
}

const KEMS = { 'ml-kem512': ts.ml_kem512, 'ml-kem768': ts.ml_kem768, 'ml-kem1024': ts.ml_kem1024 };
const DSAS = { 'ml-dsa44': ts.ml_dsa44, 'ml-dsa65': ts.ml_dsa65, 'ml-dsa87': ts.ml_dsa87 };

// ML-KEM: 2 seeds per set (clean + modified-ct rejection chain).
for (const [algo, kem] of Object.entries(KEMS)) {
  for (let i = 0; i < 2; i++) {
    const seed = randomBytes(64);
    const m = randomBytes(32);
    CASES.push({
      name: `case${n++}-${algo}-keygen`,
      algo: `${algo}-keygen`,
      seed: hex(seed),
      m: hex(m),
      ...(i === 1 ? { flip: 333 } : {}),
    });
  }
}

// X25519: pk derivation + two-party agreement in both directions.
{
  const a = randomBytes(32);
  const b = randomBytes(32);
  const pkA = ts.x25519.getPublicKey(a);
  const pkB = ts.x25519.getPublicKey(b);
  CASES.push({ name: `case${n++}-x25519-pk`, algo: 'x25519-pk', sk: hex(a) });
  CASES.push({ name: `case${n++}-x25519-dh-ab`, algo: 'x25519-dh', sk: hex(a), pk: hex(pkB) });
  CASES.push({ name: `case${n++}-x25519-dh-ba`, algo: 'x25519-dh', sk: hex(b), pk: hex(pkA) });
}

// ML-DSA: 2 seeds per set (deterministic + fixed-entropy signing), each with
// valid and corrupted verification.
for (const [algo, dsa] of Object.entries(DSAS)) {
  for (let i = 0; i < 2; i++) {
    const seed = randomBytes(32);
    const msg = randomBytes(Math.floor(rand() * 100) + 1);
    const ctx = i === 0 ? new Uint8Array(0) : randomBytes(Math.floor(rand() * 50) + 1);
    const rnd = randomBytes(32);
    CASES.push({
      name: `case${n++}-${algo}-sign${i === 0 ? '-det' : '-rnd'}`,
      algo: `${algo}-keygen`,
      seed: hex(seed),
      msg: hex(msg),
      ctx: hex(ctx),
      ...(i === 1 ? { rnd: hex(rnd) } : {}),
    });
  }
}

// Key encodings (RFC 9964 COSE_Key / RFC 9935 + RFC 9881 SPKI & PKCS#8 /
// RFC 7468 PEM): whole encodings are compared byte-for-byte and decode-back
// fields pin the parsers. Keys come from the same deterministic seeds as the
// sign cases; ML-DSA seeds are carried verbatim (never expanded at decode).
for (const [algo, dsa] of Object.entries(DSAS)) {
  const seed = randomBytes(32);
  CASES.push({ name: `case${n++}-${algo}-cose`, algo: `${algo}-cose`, seed: hex(seed) });
  CASES.push({ name: `case${n++}-${algo}-x509`, algo: `${algo}-x509`, seed: hex(seed) });
}
for (const [algo, kem] of Object.entries(KEMS)) {
  CASES.push({
    name: `case${n++}-${algo}-x509`,
    algo: `${algo}-x509`,
    seed: hex(randomBytes(64)), // d || z
  });
}

// X-Wing: 2 seeds (each checks decap and the tampered ML-KEM half rejection).
for (let i = 0; i < 2; i++) {
  CASES.push({
    name: `case${n++}-xwing-keygen`,
    algo: 'xwing-keygen',
    seed: hex(randomBytes(32)),
    randomness: hex(randomBytes(64)),
  });
}

// CG hybrids: 2 seeds per set (each checks decap and the tampered ML-KEM half
// rejection — the curve half must stay valid, invalid points throw).
const CG_HYBRIDS = {
  'ml-kem768-p256': ts.ml_kem768_p256,
  'ml-kem1024-p384': ts.ml_kem1024_p384,
};
for (const [algo, inst] of Object.entries(CG_HYBRIDS)) {
  for (let i = 0; i < 2; i++) {
    CASES.push({
      name: `case${n++}-${algo}-keygen`,
      algo: `${algo}-keygen`,
      seed: hex(randomBytes(32)),
      randomness: hex(randomBytes(inst.lengths.msgRand)),
    });
  }
}

// SLH-DSA: one f-variant per hash category (SHA-2-128 all-SHA256, SHA-2-192
// SHA-512 lanes, SHAKE) — fixed-entropy + deterministic signing, valid and
// corrupted verification. s-variants are ACVP-covered; cross-check stays fast.
const SLHS = {
  'slh-dsa-sha2-128f': ts.slh_dsa_sha2_128f,
  'slh-dsa-sha2-192f': ts.slh_dsa_sha2_192f,
  'slh-dsa-shake-128f': ts.slh_dsa_shake_128f,
};
for (const [algo, inst] of Object.entries(SLHS)) {
  CASES.push({
    name: `case${n++}-${algo}-sign`,
    algo: `${algo}-keygen`,
    seed: hex(randomBytes(inst.lengths.seed)),
    msg: hex(randomBytes(Math.floor(rand() * 100) + 1)),
    ctx: hex(randomBytes(8)),
    rnd: hex(randomBytes(inst.lengths.signRand)),
  });
}

// Falcon: keygen+sign chain on both security levels (the NTRU solve is the
// implementation-specific part — twins agreeing on the same seed is the point
// of these cases), plus sk-driven sign cases on all four parameter sets using
// the round-3 KAT secret keys (padded sets share the compact keys; signing
// with the padded instance pins the padded encoding cross-language).
const FALCONS = {
  'falcon-512': ts.falcon512,
  'falcon-1024': ts.falcon1024,
  'falcon-padded-512': ts.falcon512padded,
  'falcon-padded-1024': ts.falcon1024padded,
};
const falconKatSk = (file) =>
  readFileSync(join(ROOT, 'vectors', 'falcon', file), 'utf8').match(/^sk = ([0-9a-fA-F]+)$/m)[1].toLowerCase();
{
  const katSk = {
    'falcon-512': falconKatSk('round3/falcon512-KAT.rsp'),
    'falcon-1024': falconKatSk('round3/falcon1024-KAT.rsp'),
  };
  for (const set of ['falcon-512', 'falcon-1024']) {
    CASES.push({
      name: `case${n++}-${set}-keygen`,
      algo: `${set}-keygen`,
      seed: hex(randomBytes(48)),
      msg: hex(randomBytes(33)),
      rnd: hex(randomBytes(48)),
    });
  }
  for (const set of ['falcon-512', 'falcon-1024', 'falcon-padded-512', 'falcon-padded-1024']) {
    CASES.push({
      name: `case${n++}-${set}-sign`,
      algo: `${set}-sign`,
      sk: katSk[set.replace('padded-', '')],
      msg: hex(randomBytes(57)),
      rnd: hex(randomBytes(48)),
    });
  }
}

// --- Compute -----------------------------------------------------------------
// The TS twin computes each case; inputs are shared verbatim with Dart.
function tsCompute(c) {
  switch (c.algo) {
    case 'sha3-256':
    case 'sha3-384':
    case 'sha3-512':
    case 'shake128':
    case 'shake256':
      return { digest: hex(HASHES[c.algo](c.chunks.map((h) => Uint8Array.from(Buffer.from(h, 'hex'))), c.outLen)) };
    case 'ml-kem512-keygen':
    case 'ml-kem768-keygen':
    case 'ml-kem1024-keygen': {
      const kem = KEMS[c.algo.replace('-keygen', '')];
      const kp = kem.keygen(Buffer.from(c.seed, 'hex'));
      const r = kem.encapsulate(kp.publicKey, Buffer.from(c.m, 'hex'));
      const out = {
        ek: hex(kp.publicKey),
        dk: hex(kp.secretKey),
        c: hex(r.cipherText),
        K: hex(r.sharedSecret),
      };
      if (c.flip !== undefined) {
        const bad = Uint8Array.from(r.cipherText);
        bad[c.flip] = bad[c.flip] ^ 0x01;
        out.Krej = hex(kem.decapsulate(bad, kp.secretKey));
      } else {
        out.Kdecap = hex(kem.decapsulate(r.cipherText, kp.secretKey));
      }
      return out;
    }
    case 'x25519-pk':
      return { pk: hex(ts.x25519.getPublicKey(Buffer.from(c.sk, 'hex'))) };
    case 'x25519-dh':
      return {
        ss: hex(ts.x25519.getSharedSecret(Buffer.from(c.sk, 'hex'), Buffer.from(c.pk, 'hex'))),
      };
    case 'ml-dsa44-keygen':
    case 'ml-dsa65-keygen':
    case 'ml-dsa87-keygen': {
      const dsa = DSAS[c.algo.replace('-keygen', '')];
      const ctx = Buffer.from(c.ctx, 'hex');
      const rnd = c.rnd === undefined ? false : Buffer.from(c.rnd, 'hex');
      const kp = dsa.keygen(Buffer.from(c.seed, 'hex'));
      const msg = Buffer.from(c.msg, 'hex');
      const sig = dsa.sign(msg, kp.secretKey, { context: ctx, extraEntropy: rnd });
      const ok = dsa.verify(sig, msg, kp.publicKey, { context: ctx });
      const badSig = Uint8Array.from(sig);
      badSig[badSig.length >> 1] = badSig[badSig.length >> 1] ^ 0x01;
      const okBad = dsa.verify(badSig, msg, kp.publicKey, { context: ctx });
      return { pk: hex(kp.publicKey), sk: hex(kp.secretKey), sig: hex(sig), ok: `${ok}`, okBad: `${okBad}` };
    }
    case 'ml-dsa44-cose':
    case 'ml-dsa65-cose':
    case 'ml-dsa87-cose': {
      const dsa = DSAS[c.algo.replace('-cose', '')];
      const seedBuf = Buffer.from(c.seed, 'hex');
      const kp = dsa.keygen(seedBuf);
      const coseBuf = ts.mlDsaToCoseKey(dsa, kp.publicKey, seedBuf);
      const bare = ts.mlDsaToCoseKey(dsa, kp.publicKey);
      const d1 = ts.mlDsaFromCoseKey(dsa, coseBuf);
      const d2 = ts.mlDsaFromCoseKey(dsa, bare);
      return {
        cose: hex(coseBuf),
        coseBare: hex(bare),
        pubBack: hex(d1.publicKey),
        seedBack: hex(d1.seed),
        pubBackBare: hex(d2.publicKey),
      };
    }
    case 'ml-dsa44-x509':
    case 'ml-dsa65-x509':
    case 'ml-dsa87-x509': {
      const dsa = DSAS[c.algo.replace('-x509', '')];
      const seedBuf = Buffer.from(c.seed, 'hex');
      const kp = dsa.keygen(seedBuf);
      const spki = ts.mlDsaToSpki(dsa, kp.publicKey);
      const pkcs8Seed = ts.mlDsaToPkcs8(dsa, { seed: seedBuf });
      const pkcs8Both = ts.mlDsaToPkcs8(dsa, { seed: seedBuf, secretKey: kp.secretKey }, { form: 'both' });
      const pkcs8BothPk = ts.mlDsaToPkcs8(dsa, { seed: seedBuf, secretKey: kp.secretKey }, { form: 'both', includePublicKey: true });
      const dSeed = ts.mlDsaFromPkcs8(dsa, pkcs8Seed);
      const dBoth = ts.mlDsaFromPkcs8(dsa, pkcs8BothPk);
      return {
        spki: hex(spki),
        spkiPub: hex(ts.mlDsaFromSpki(dsa, spki)),
        pemPub: ts.pemEncode('PUBLIC KEY', spki),
        pemPubBack: hex(ts.mlDsaFromSpki(dsa, ts.pemDecode(ts.pemEncode('PUBLIC KEY', spki)))),
        pkcs8Seed: hex(pkcs8Seed),
        pkcs8SeedPem: ts.pemEncode('PRIVATE KEY', pkcs8Seed),
        seedBack: hex(dSeed.seed),
        pkcs8Both: hex(pkcs8Both),
        pkcs8BothPk: hex(pkcs8BothPk),
        bothForm: dBoth.form,
        bothSeed: hex(dBoth.seed),
        bothSk: hex(dBoth.expandedKey),
        bothPk: hex(dBoth.publicKey),
      };
    }
    case 'ml-kem512-x509':
    case 'ml-kem768-x509':
    case 'ml-kem1024-x509': {
      const kem = KEMS[c.algo.replace('-x509', '')];
      const seedBuf = Buffer.from(c.seed, 'hex');
      const kp = kem.keygen(seedBuf);
      const spki = ts.mlKemToSpki(kem, kp.publicKey);
      const pkcs8Seed = ts.mlKemToPkcs8(kem, { seed: seedBuf });
      const pkcs8Expanded = ts.mlKemToPkcs8(kem, { secretKey: kp.secretKey }, { form: 'expanded' });
      const pkcs8BothPk = ts.mlKemToPkcs8(kem, { seed: seedBuf, secretKey: kp.secretKey }, { form: 'both', includePublicKey: true });
      const dSeed = ts.mlKemFromPkcs8(kem, pkcs8Seed);
      const dExp = ts.mlKemFromPkcs8(kem, pkcs8Expanded);
      const dBoth = ts.mlKemFromPkcs8(kem, pkcs8BothPk);
      return {
        spki: hex(spki),
        spkiPub: hex(ts.mlKemFromSpki(kem, spki)),
        pkcs8Seed: hex(pkcs8Seed),
        seedBack: hex(dSeed.seed),
        pkcs8Expanded: hex(pkcs8Expanded),
        expandedSk: hex(dExp.expandedKey),
        pkcs8BothPk: hex(pkcs8BothPk),
        bothForm: dBoth.form,
        bothSeed: hex(dBoth.seed),
        bothSk: hex(dBoth.expandedKey),
        bothPk: hex(dBoth.publicKey),
      };
    }
    case 'xwing-keygen': {
      const kp = ts.ml_kem768_x25519.keygen(Buffer.from(c.seed, 'hex'));
      const r = ts.ml_kem768_x25519.encapsulate(kp.publicKey, Buffer.from(c.randomness, 'hex'));
      const bad = Uint8Array.from(r.cipherText);
      bad[5] = bad[5] ^ 0x08;
      return {
        pk: hex(kp.publicKey),
        sk: hex(kp.secretKey),
        ct: hex(r.cipherText),
        ss: hex(r.sharedSecret),
        ssDecap: hex(ts.ml_kem768_x25519.decapsulate(r.cipherText, kp.secretKey)),
        ssRej: hex(ts.ml_kem768_x25519.decapsulate(bad, kp.secretKey)),
      };
    }
    case 'ml-kem768-p256-keygen':
    case 'ml-kem1024-p384-keygen': {
      const kem = CG_HYBRIDS[c.algo.replace('-keygen', '')];
      const kp = kem.keygen(Buffer.from(c.seed, 'hex'));
      const r = kem.encapsulate(kp.publicKey, Buffer.from(c.randomness, 'hex'));
      const bad = Uint8Array.from(r.cipherText);
      bad[5] = bad[5] ^ 0x08;
      return {
        pk: hex(kp.publicKey),
        sk: hex(kp.secretKey),
        ct: hex(r.cipherText),
        ss: hex(r.sharedSecret),
        ssDecap: hex(kem.decapsulate(r.cipherText, kp.secretKey)),
        ssRej: hex(kem.decapsulate(bad, kp.secretKey)),
      };
    }
    case 'sha256':
    case 'sha512':
      return {
        digest: hex(hashStream(c.algo === 'sha256' ? ts.sha256 : ts.sha512,
          c.chunks.map((h) => Uint8Array.from(Buffer.from(h, 'hex'))))),
      };
    case 'hmac-sha256':
    case 'hmac-sha512': {
      const hf = c.algo.endsWith('256') ? ts.sha256 : ts.sha512;
      const key = Buffer.from(c.key, 'hex');
      return {
        digest: hex(ts.hmac(hf, key, ...c.chunks.map((h) => Uint8Array.from(Buffer.from(h, 'hex'))))),
      };
    }
    case 'slh-dsa-sha2-128f-keygen':
    case 'slh-dsa-sha2-192f-keygen':
    case 'slh-dsa-shake-128f-keygen': {
      const inst = SLHS[c.algo.replace('-keygen', '')];
      const kp = inst.keygen(Buffer.from(c.seed, 'hex'));
      const msg = Buffer.from(c.msg, 'hex');
      const ctx = Buffer.from(c.ctx, 'hex');
      const sigHedged = inst.sign(msg, kp.secretKey, {
        context: ctx,
        extraEntropy: Buffer.from(c.rnd, 'hex'),
      });
      const sig = inst.sign(msg, kp.secretKey, { context: ctx, extraEntropy: false });
      const ok = inst.verify(sig, msg, kp.publicKey, { context: ctx });
      const badSig = Uint8Array.from(sig);
      badSig[badSig.length >> 1] = badSig[badSig.length >> 1] ^ 0x01;
      const okBad = inst.verify(badSig, msg, kp.publicKey, { context: ctx });
      return {
        pk: hex(kp.publicKey),
        sk: hex(kp.secretKey),
        sig: hex(sig),
        sigHedged: hex(sigHedged),
        ok: `${ok}`,
        okBad: `${okBad}`,
      };
    }
    case 'falcon-512-keygen':
    case 'falcon-1024-keygen':
    case 'falcon-512-sign':
    case 'falcon-1024-sign':
    case 'falcon-padded-512-sign':
    case 'falcon-padded-1024-sign': {
      const inst = FALCONS[c.algo.replace(/-(keygen|sign)$/, '')];
      let sk;
      let pk;
      if (c.sk !== undefined) {
        sk = Buffer.from(c.sk, 'hex');
        pk = inst.getPublicKey(sk);
      } else {
        const kp = inst.keygen(Buffer.from(c.seed, 'hex'));
        pk = kp.publicKey;
        sk = kp.secretKey;
      }
      const msg = Buffer.from(c.msg, 'hex');
      const rnd = Buffer.from(c.rnd, 'hex');
      const sigRnd = inst.sign(msg, sk, { extraEntropy: rnd });
      const sig = inst.sign(msg, sk, { extraEntropy: false });
      const ok = inst.verify(sig, msg, pk);
      const badSig = Uint8Array.from(sig);
      badSig[badSig.length >> 1] = badSig[badSig.length >> 1] ^ 0x01;
      const okBad = inst.verify(badSig, msg, pk);
      const garbage = new Uint8Array(sig.length).fill(0xa5);
      const okGarbage = inst.verify(garbage, msg, pk);
      return {
        pk: hex(pk),
        sk: hex(sk),
        sig: hex(sig),
        sigRnd: hex(sigRnd),
        ok: `${ok}`,
        okBad: `${okBad}`,
        okGarbage: `${okGarbage}`,
      };
    }
    default:
      throw new Error(`unknown algo ${c.algo}`);
  }
}

const HASHES = {
  'sha3-256': (chunks) => hashStream(ts.sha3_256, chunks),
  'sha3-384': (chunks) => hashStream(ts.sha3_384, chunks),
  'sha3-512': (chunks) => hashStream(ts.sha3_512, chunks),
  'shake128': (chunks, outLen) => xofStream(ts.shake128, chunks, outLen),
  'shake256': (chunks, outLen) => xofStream(ts.shake256, chunks, outLen),
};
function hashStream(h, chunks) {
  let acc = h.create();
  for (const c of chunks) acc = acc.update(c);
  return acc.digest();
}
function xofStream(h, chunks, outLen) {
  let acc = h.create({ dkLen: outLen });
  for (const c of chunks) acc = acc.update(c);
  return acc.digest();
}

// --- Directions --------------------------------------------------------------
const tmp = mkdtempSync(join(tmpdir(), 'pq-crosscheck-'));
const inputPath = join(tmp, 'input.json');
const dartOutPath = join(tmp, 'dart.json');
const jsOutPath = join(tmp, 'js.json');
writeFileSync(inputPath, JSON.stringify({ cases: CASES }));

function runDart(mode, outPath) {
  const res = spawnSync('dart', ['run', 'tool/cross_check.dart', mode, inputPath, outPath], {
    cwd: DART_PKG,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (res.status !== 0) {
    throw new Error(`dart ${mode} failed:\n${res.stdout}${res.stderr}`);
  }
  return res.stdout;
}

try {
  // Direction 1: Dart computes, JS (TS twin) verifies.
  runDart('compute', dartOutPath);
  const dart = JSON.parse(readFileSync(dartOutPath, 'utf8')).results;

  const jsResults = CASES.map((c) => ({ name: c.name, out: tsCompute(c) }));
  let mismatches = 0;
  for (let i = 0; i < CASES.length; i++) {
    if (dart[i].name !== CASES[i].name) throw new Error('result order diverged');
    for (const [field, value] of Object.entries(jsResults[i].out)) {
      if (dart[i].out[field] !== value) {
        console.error(`MISMATCH ${CASES[i].name}.${field}:\n  dart: ${dart[i].out[field]}\n  js:   ${value}`);
        mismatches++;
      }
    }
  }
  writeFileSync(jsOutPath, JSON.stringify({ results: jsResults }));

  // Direction 2: JS computes (already done), Dart verifies.
  const out = runDart('verify', jsOutPath);
  process.stdout.write(out);

  if (mismatches > 0) {
    console.error(`cross-check FAILED: ${mismatches} mismatch(es) — PRNG seed ${SEED}`);
    process.exitCode = 1;
  } else {
    console.log(`cross-check: ${CASES.length} cases agree in both directions (hashes, ML-KEM, X25519, ML-DSA, X-Wing, CG hybrids, SLH-DSA, Falcon, COSE/X.509 key encodings)`);
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
