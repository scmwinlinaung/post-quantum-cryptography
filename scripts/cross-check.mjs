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
// RFC 9881 SPKI + PKCS#8, RFC 7468 PEM); HKDF, ChaCha20 (block + cipher),
// Poly1305, ChaCha20-Poly1305, AES (ECB block + GCM); full RFC 9180 HPKE
// sessions in every mode/AEAD, draft-ietf-hpke-pq PQ sessions, and the
// KEM-DEM box (deterministic artifacts + fresh-seal opens). Every hash/XOF
// here is the twin's OWNED implementation (src/hash.ts). Deterministic seeds
// only — failures are reproducible byte-for-byte.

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
const unhex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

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

// HKDF with empty, short, and long salts (the salt=HashLen-zeros path).
{
  const add = (algo, extra) => CASES.push({ name: `case${n++}-${algo}`, algo, ...extra });
  add('hkdf-extract', { hash: 'sha256', salt: hex(randomBytes(0)), ikm: hex(randomBytes(32)) });
  add('hkdf-extract', { hash: 'sha256', salt: hex(randomBytes(13)), ikm: hex(randomBytes(80)) });
  add('hkdf-extract', { hash: 'sha256', salt: hex(randomBytes(32)), ikm: hex(randomBytes(1)) });
  add('hkdf-expand', { hash: 'sha256', prk: hex(randomBytes(32)), info: hex(randomBytes(0)), len: 32 });
  add('hkdf-expand', { hash: 'sha256', prk: hex(randomBytes(32)), info: hex(randomBytes(70)), len: 82 });
  add('hkdf-expand', { hash: 'sha256', prk: hex(randomBytes(32)), info: hex(randomBytes(10)), len: 255 * 32 });
}

// ChaCha20 block + cipher at counter edges; Poly1305 at padding edges.
{
  const key = hex(randomBytes(32));
  const nonce = hex(randomBytes(12));
  CASES.push({ name: `case${n++}-chacha20-block`, algo: 'chacha20-block', key, counter: 0, nonce });
  CASES.push({ name: `case${n++}-chacha20-block`, algo: 'chacha20-block', key, counter: 1, nonce });
  CASES.push({ name: `case${n++}-chacha20-block`, algo: 'chacha20-block', key, counter: 0xffffffff, nonce });
  CASES.push({
    name: `case${n++}-chacha20`,
    algo: 'chacha20',
    key,
    counter: 2,
    nonce,
    data: hex(randomBytes(200)),
  });
  for (const len of [0, 1, 15, 16, 17, 63, 64, 65, 300]) {
    CASES.push({ name: `case${n++}-poly1305`, algo: 'poly1305', key: hex(randomBytes(32)), msg: hex(randomBytes(len)) });
  }
}

// AEAD seal/open at block/padding edges for every key size.
for (const algo of ['chacha-seal', 'gcm-seal']) {
  for (const keyLen of algo === 'gcm-seal' ? [16, 24, 32] : [32]) {
    for (const [ptLen, aadLen] of [[0, 0], [1, 0], [16, 21], [17, 5], [63, 0], [300, 12]]) {
      const key = hex(randomBytes(keyLen));
      const nonce = hex(randomBytes(12));
      const pt = hex(randomBytes(ptLen));
      const aad = hex(randomBytes(aadLen));
      CASES.push({ name: `case${n++}-${algo}`, algo, key, nonce, pt, aad });
      const ref = ts[algo === 'gcm-seal' ? 'aesGcmSeal' : 'chacha20poly1305Seal'](unhex(key), unhex(nonce), unhex(pt), unhex(aad));
      CASES.push({
        name: `case${n++}-${algo.replace('seal', 'open')}`,
        algo: algo.replace('seal', 'open'),
        key,
        nonce,
        ct: hex(ref.ciphertext),
        aad,
        tag: hex(ref.tag),
      });
    }
  }
}

// AES forward cipher blocks for every key size.
for (const keyLen of [16, 24, 32]) {
  CASES.push({
    name: `case${n++}-aes-ecb`,
    algo: 'aes-ecb',
    key: hex(randomBytes(keyLen)),
    block: hex(randomBytes(16)),
  });
}

// RFC 9180 §7.1.3 DeriveKeyPair.
for (let i = 0; i < 3; i++) {
  CASES.push({ name: `case${n++}-derive-keypair`, algo: 'derive-keypair', ikm: hex(randomBytes(32)) });
}

// Full HPKE sessions: every mode × real AEAD, plus Export-Only per mode.
// Four messages with sequence-relevant sizes, three export contexts, and a
// corrupted-tag open on the last message (both platforms must throw).
{
  const MODES = [0, 1, 2, 3]; // base, psk, auth, authpsk
  const AEADS = [1, 2, 3, 0xffff];
  for (const mode of MODES) {
    for (const aead of AEADS) {
      const psk = mode === 1 || mode === 3 ? hex(randomBytes(32)) : undefined;
      const pskId = mode === 1 || mode === 3 ? hex(randomBytes(8)) : undefined;
      const skSm = mode === 2 || mode === 3 ? hex(randomBytes(32)) : undefined;
      const info = hex(randomBytes(10));
      const skRm = hex(randomBytes(32));
      const skEm = hex(randomBytes(32));
      // Export-Only (0xffff) cannot seal — its sessions carry exports only.
      const msgs = aead === 0xffff ? [] : [0, 1, 16, 255].map((ptLen) => ({
        pt: hex(randomBytes(ptLen)),
        aad: hex(randomBytes(ptLen === 0 ? 0 : 5)),
      }));
      const exports = [
        { ctx: hex(randomBytes(0)), L: 32 },
        { ctx: hex(randomBytes(1)), L: 64 },
        { ctx: hex(randomBytes(8)), L: 16 },
      ];
      CASES.push({
        name: `case${n++}-hpke-m${mode}-a${aead}`,
        algo: 'hpke-session',
        mode,
        aead,
        skRm,
        skEm,
        skSm,
        psk,
        pskId,
        info,
        msgs,
        exports,
        // corrupt the last message's tag; its open must throw on both sides
        ...(msgs.length > 0 ? { flip: msgs.length - 1 } : {}),
      });
    }
  }
}

// Draft PQ sessions (draft-ietf-hpke-pq): one deterministic session per
// replayable vector suite (randomness = the vector's ikmE, receiver key
// derived from ikmR via draft DeriveKeyPair) plus a PSK case — enough
// cross-language pinning without re-running the (keygen-heavy) ML-KEM
// decapsulations dozens of times.
{
  const DRAFT_SUITES = [
    [0x0040, 0x0001, 1], [0x0041, 0x0001, 1], [0x0042, 0x0002, 2],
    [0x0050, 0x0001, 1], [0x647a, 0x0001, 3], [0x0051, 0x0002, 2],
    [0x0010, 0x0010, 1], [0x0011, 0x0011, 2], [0x0020, 0x0012, 3],
    [0x0050, 0x0010, 2], [0x647a, 0x0011, 3], [0x0042, 0x0013, 1],
  ];
  const vectors = JSON.parse(readFileSync(join(ROOT, 'vectors', 'hpke', 'hpke-pq', 'test-vectors.json'), 'utf8'));
  for (const [kemId, kdfId, aeadId] of DRAFT_SUITES) {
    const v = vectors.find((s) => s.kem_id === kemId && s.kdf_id === kdfId && s.aead_id === aeadId);
    if (!v) throw new Error(`cross-check: missing vector suite ${kemId}/${kdfId}/${aeadId}`);
    const aead = { 1: 1, 2: 2, 3: 3 }[aeadId];
    const info = hex(randomBytes(10));
    const msgs = [0, 1, 16, 255].map((ptLen) => ({
      pt: hex(randomBytes(ptLen)),
      aad: hex(randomBytes(ptLen === 0 ? 0 : 5)),
    }));
    CASES.push({
      name: `case${n++}-draft-m0-k${kemId}-f${kdfId}-a${aeadId}`,
      algo: 'draft-session',
      kemId,
      kdfId,
      aead,
      mode: 0,
      info,
      // deterministic: vector ikmR -> receiver key, vector ikmE -> encap randomness
      ikmR: v.ikmR,
      randomness: v.ikmE,
      pkRm: v.pkRm,
      encExpected: v.enc,
      ssExpected: v.shared_secret,
      msgs,
      exports: [
        { ctx: hex(randomBytes(0)), L: 32 },
        { ctx: hex(randomBytes(8)), L: 64 },
      ],
      flip: msgs.length - 1,
    });
  }
  // PSK draft session on ML-KEM-768 (self-consistent; the draft set has no
  // official PSK vectors). Deterministic randomness throughout — a
  // "fresh randomness" case cannot be shared through the case file.
  {
    const info = hex(randomBytes(12));
    CASES.push({
      name: `case${n++}-draft-m1-psk`,
      algo: 'draft-session',
      kemId: 0x0041,
      kdfId: 0x0001,
      aead: 1,
      mode: 1,
      info,
      ikmR: hex(randomBytes(32)),
      randomness: hex(randomBytes(32)),
      psk: hex(randomBytes(32)),
      pskId: hex(randomBytes(8)),
      msgs: [0, 5, 64].map((ptLen) => ({
        pt: hex(randomBytes(ptLen)),
        aad: hex(randomBytes(3)),
      })),
      exports: [{ ctx: hex(randomBytes(4)), L: 32 }],
      flip: 2,
    });
  }
}

// KEM-DEM box (frozen suite MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM):
// deterministic artifacts go through draftHpkeSeal with the box suite and a
// fixed 64-byte randomness; the fresh-seal case only compares the opened
// plaintext (fresh randomness means enc/ct/tag differ per platform by design).
{
  for (let i = 0; i < 2; i++) {
    const seed = hex(randomBytes(32));
    CASES.push({ name: `case${n++}-box-keypair`, algo: 'box-keypair', seed });
  }
  for (let i = 0; i < 2; i++) {
    const seed = hex(randomBytes(32));
    const randomness = hex(randomBytes(64)); // ML-KEM coins (32) || X25519 seed (32)
    const pt = hex(randomBytes(Math.floor(rand() * 100) + 1));
    const aad = hex(randomBytes(i === 0 ? 0 : 17));
    CASES.push({ name: `case${n++}-box-seal`, algo: 'box-seal', seed, randomness, pt, aad });
    CASES.push({ name: `case${n++}-box-pack`, algo: 'box-pack', seed, randomness, pt, aad });
    CASES.push({ name: `case${n++}-box-fresh-open`, algo: 'box-fresh-open', seed, pt, aad });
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
    case 'hkdf-extract':
      return { prk: hex(ts.hkdfExtract(ts.sha256, unhex(c.salt), unhex(c.ikm))) };
    case 'hkdf-expand':
      return { okm: hex(ts.hkdfExpand(ts.sha256, unhex(c.prk), unhex(c.info), c.len)) };
    case 'chacha20-block':
      return { block: hex(ts.chacha20Block(unhex(c.key), c.counter, unhex(c.nonce))) };
    case 'chacha20':
      return { ct: hex(ts.chacha20(unhex(c.key), c.counter, unhex(c.nonce), unhex(c.data))) };
    case 'poly1305':
      return { tag: hex(ts.poly1305(unhex(c.key), unhex(c.msg))) };
    case 'chacha-seal': {
      const r = ts.chacha20poly1305Seal(unhex(c.key), unhex(c.nonce), unhex(c.pt), unhex(c.aad));
      return { ct: hex(r.ciphertext), tag: hex(r.tag) };
    }
    case 'chacha-open': {
      const r = ts.chacha20poly1305Open(unhex(c.key), unhex(c.nonce), unhex(c.ct), unhex(c.tag), unhex(c.aad));
      return { pt: hex(r) };
    }
    case 'gcm-seal': {
      const r = ts.aesGcmSeal(unhex(c.key), unhex(c.nonce), unhex(c.pt), unhex(c.aad));
      return { ct: hex(r.ciphertext), tag: hex(r.tag) };
    }
    case 'gcm-open': {
      const r = ts.aesGcmOpen(unhex(c.key), unhex(c.nonce), unhex(c.ct), unhex(c.tag), unhex(c.aad));
      return { pt: hex(r) };
    }
    case 'aes-ecb':
      return { out: hex(ts.aesEncryptBlock(unhex(c.key), unhex(c.block))) };
    case 'derive-keypair': {
      const kp = ts.deriveKeyPair(unhex(c.ikm));
      return { sk: hex(kp.secretKey), pk: hex(kp.publicKey) };
    }
    case 'hpke-session': {
      const senderParams = {
        kemId: ts.KEM_DH_X25519,
        kdfId: ts.KDF_HKDF_SHA256,
        aeadId: c.aead,
        mode: c.mode,
        info: unhex(c.info ?? ''),
        psk: c.psk !== undefined ? unhex(c.psk) : undefined,
        pskId: c.pskId !== undefined ? unhex(c.pskId) : undefined,
        skSm: c.skSm !== undefined ? unhex(c.skSm) : undefined,
      };
      const session = ts.newSenderContext(senderParams, ts.x25519.getPublicKey(unhex(c.skRm)), unhex(c.skEm));
      const out = { enc: hex(session.enc) };

      const sealedCts = [];
      const sealedTags = [];
      c.msgs.forEach((m, i) => {
        const sealed = session.context.seal(unhex(m.pt), unhex(m.aad));
        out[`msg${i}`] = hex(ts.concatBytes(sealed.ciphertext, sealed.tag));
        sealedCts.push(sealed.ciphertext);
        sealedTags.push(sealed.tag);
      });

      const receiverParams = {
        kemId: ts.KEM_DH_X25519,
        kdfId: ts.KDF_HKDF_SHA256,
        aeadId: c.aead,
        mode: c.mode,
        info: unhex(c.info ?? ''),
        psk: c.psk !== undefined ? unhex(c.psk) : undefined,
        pskId: c.pskId !== undefined ? unhex(c.pskId) : undefined,
        pkSm: c.skSm !== undefined ? ts.x25519.getPublicKey(unhex(c.skSm)) : undefined,
      };
      const receiver = ts.newReceiverContext(receiverParams, session.enc, unhex(c.skRm));
      c.msgs.forEach((m, i) => {
        let ct = sealedCts[i];
        let tag = sealedTags[i];
        let corrupted = false;
        if (c.flip !== undefined && c.flip === i) {
          tag = tag.slice();
          tag[0] = tag[0] ^ 0x01;
          corrupted = true;
        }
        try {
          receiver.open(ct, tag, unhex(m.aad));
          if (corrupted) throw new Error('corrupted message opened on the TS side');
          out[`open${i}`] = 'ok';
        } catch (err) {
          if (!corrupted) throw err;
          out[`open${i}`] = 'throws';
        }
      });

      c.exports.forEach((x, i) => {
        out[`exp${i}`] = hex(session.context.export(unhex(x.ctx), x.L));
        out[`rexp${i}`] = hex(receiver.export(unhex(x.ctx), x.L));
      });
      return out;
    }
    case 'draft-session': {
      const params = {
        kemId: c.kemId,
        kdfId: c.kdfId,
        aeadId: c.aead,
        mode: c.mode,
        info: unhex(c.info ?? ''),
        psk: c.psk !== undefined ? unhex(c.psk) : undefined,
        pskId: c.pskId !== undefined ? unhex(c.pskId) : undefined,
      };
      const { publicKey: pkRm, secretKey: skRm } = ts.draftDeriveKeyPair(c.kemId, unhex(c.ikmR));
      const out = { pk: hex(pkRm), sk: hex(skRm) };
      // One coherent deterministic path for every draft session: vector
      // cases seal to the vector pkRm (the standalone vector replay in the
      // test suites already pins enc/ss against the draft authors' data, so
      // the cross-language pin here is the AEAD/export layer). PSK cases
      // seal to the ikmR-derived key. Randomness always travels in the case.
      const sealPk = c.pkRm !== undefined ? unhex(c.pkRm) : pkRm;
      const sender = ts.draftNewSenderContext(params, sealPk, unhex(c.randomness));
      const receiver = ts.draftNewReceiverContext(params, sender.enc, skRm);
      out.enc = hex(sender.enc);
      c.msgs.forEach((m, i) => {
        const sealed = sender.context.seal(unhex(m.pt), unhex(m.aad));
        out[`msg${i}`] = hex(ts.concatBytes(sealed.ciphertext, sealed.tag));
        let tag = sealed.tag;
        let corrupted = false;
        if (c.flip !== undefined && c.flip === i) {
          tag = tag.slice();
          tag[0] = tag[0] ^ 0x01;
          corrupted = true;
        }
        try {
          const opened = receiver.open(sealed.ciphertext, tag, unhex(m.aad));
          if (corrupted) throw new Error('corrupted message opened on the TS side');
          out[`open${i}`] = hex(opened);
        } catch (err) {
          if (!corrupted) throw err;
          out[`open${i}`] = 'throws';
        }
      });
      c.exports.forEach((x, i) => {
        out[`exp${i}`] = hex(sender.context.exportSecret(unhex(x.ctx), x.L));
        out[`rexp${i}`] = hex(receiver.exportSecret(unhex(x.ctx), x.L));
      });
      return out;
    }
    case 'box-keypair': {
      const kp = ts.hpkeBoxKeyPair(unhex(c.seed));
      return { sk: hex(kp.secretKey), pk: hex(kp.publicKey) };
    }
    case 'box-seal': {
      // Deterministic artifact: draftHpkeSeal with the box suite and the
      // case's fixed 64-byte randomness must equal the box's composition.
      const { publicKey: pkRm, secretKey: skRm } = ts.hpkeBoxKeyPair(unhex(c.seed));
      const det = ts.draftHpkeSeal(
        { kemId: ts.HPKE_BOX_KEM_ID, kdfId: ts.HPKE_BOX_KDF_ID, aeadId: ts.HPKE_BOX_AEAD_ID, mode: ts.HPKE_BOX_MODE, info: new Uint8Array(0) },
        pkRm,
        unhex(c.pt),
        unhex(c.aad),
        unhex(c.randomness),
      );
      return {
        enc: hex(det.enc),
        ct: hex(det.ciphertext),
        tag: hex(det.tag),
        open: hex(ts.hpkeBoxOpen(det.enc, skRm, det.ciphertext, det.tag, unhex(c.aad))),
      };
    }
    case 'box-pack': {
      const { publicKey: pkRm, secretKey: skRm } = ts.hpkeBoxKeyPair(unhex(c.seed));
      const det = ts.draftHpkeSeal(
        { kemId: ts.HPKE_BOX_KEM_ID, kdfId: ts.HPKE_BOX_KDF_ID, aeadId: ts.HPKE_BOX_AEAD_ID, mode: ts.HPKE_BOX_MODE, info: new Uint8Array(0) },
        pkRm,
        unhex(c.pt),
        unhex(c.aad),
        unhex(c.randomness),
      );
      const blob = ts.hpkeBoxPack(det);
      return { blob: hex(blob), unpack: hex(ts.hpkeBoxUnpack(blob, skRm, unhex(c.aad))) };
    }
    case 'box-fresh-open': {
      // Fresh randomness: only the opened plaintext is comparable across
      // platforms (enc/ct/tag differ per platform by design).
      const { publicKey: pkRm, secretKey: skRm } = ts.hpkeBoxKeyPair(unhex(c.seed));
      const sealed = ts.hpkeBoxSeal(pkRm, unhex(c.pt), unhex(c.aad));
      return { open: hex(ts.hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag, unhex(c.aad))) };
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
    console.log(`cross-check: ${CASES.length} cases agree in both directions (hashes, ML-KEM, X25519, ML-DSA, X-Wing, CG hybrids, SLH-DSA, Falcon, COSE/X.509 key encodings, HKDF, ChaCha20, Poly1305, AEADs, AES, HPKE sessions, draft PQ sessions, box)`);
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
