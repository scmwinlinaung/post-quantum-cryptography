// Bounded differential fuzz (layer 7 of the validation regime).
//
//   node scripts/fuzz.mjs                 # seeded, reproducible run
//   node scripts/fuzz.mjs --seed 12345    # reproduce / vary a run
//
// Phase A — TS-side invariants: random garbage into every public entrypoint
//   must either succeed with the documented output length or throw a typed
//   Error with a descriptive message — never crash, never return a wrong
//   length. Length validation is TS-side only (Dart throws the same errors;
//   the byte-level agreement is checked in phase B and scripts/cross-check.mjs).
//
// Phase B — cross-platform differential oracle: garbage ML-KEM ciphertexts
//   (correct length) are decapsulated by BOTH twins. FIPS 203's CCA pairing
//   guarantees both derive the SAME implicit-rejection secret — so random
//   garbage doubles as a cross-language differential test.
//
// Everything is seeded (mulberry32, seed echoed on failure) so any failure
// is reproducible byte-for-byte.

import { execSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DART_PKG = join(ROOT, 'packages', 'post_quantum_cryptography');

const argSeed = process.argv.indexOf('--seed');
const SEED = argSeed === -1 ? 0x600d : Number(process.argv[argSeed + 1]);

function mulberry32(seed) {
  let a = seed | 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(SEED);
const garbage = (n) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = Math.floor(rand() * 256);
  return out;
};
const hex = (u8) => Buffer.from(u8).toString('hex');

execSync('npm run build', { cwd: join(ROOT, 'packages', 'post-quantum'), stdio: 'pipe' });
const ts = await import(pathToFileURL(join(ROOT, 'packages', 'post-quantum', 'dist', 'index.js')).href);

let checks = 0;
const fail = (msg) => {
  console.error(`fuzz FAILED (seed ${SEED}): ${msg}`);
  process.exitCode = 1;
};

/** Expects fn() to throw Error; counts the check otherwise. */
const expectThrow = (label, fn) => {
  checks++;
  try {
    fn();
    fail(`${label}: expected a thrown Error, got a return value`);
  } catch (e) {
    if (!(e instanceof Error) || e.message === 'Uncaught [object Object]') {
      fail(`${label}: threw a non-Error (${e})`);
    }
  }
};

/** Expects fn() to return a Uint8Array of exactly `len` bytes. */
const expectBytes = (label, fn, len) => {
  checks++;
  let out;
  try {
    out = fn();
  } catch (e) {
    fail(`${label}: threw ${e.constructor.name}: ${e.message}`);
    return;
  }
  if (!(out instanceof Uint8Array) || out.length !== len) {
    fail(`${label}: expected ${len} bytes, got ${out?.length}`);
  }
};

/**
 * Expects fn() to EITHER throw a typed Error OR return exactly `len` bytes.
 * Unlike ML-KEM/X-Wing (whose decapsulate never throws on a correct-length
 * garbage ciphertext), the CG hybrids' curve half is a SEC 1 point — a random
 * correct-length ciphertext almost never decodes to a valid on-curve point,
 * so THROWING is the correct contract there. The invariant is: no crashes,
 * no non-Error throws, no wrong-length returns.
 */
const expectThrowOrBytes = (label, fn, len) => {
  checks++;
  let out;
  try {
    out = fn();
  } catch (e) {
    if (!(e instanceof Error) || e.message === 'Uncaught [object Object]') {
      fail(`${label}: threw a non-Error (${e})`);
    }
    return;
  }
  if (!(out instanceof Uint8Array) || out.length !== len) {
    fail(`${label}: expected ${len} bytes or a typed Error, got ${out?.length}`);
  }
};

const N = Number(process.env.FUZZ_ITERATIONS ?? 60); // per category, bounded

// --- Phase A: TS-side invariants ---------------------------------------------
for (let i = 0; i < N; i++) {
  for (const [name, kem] of Object.entries({
    'ml-kem512': ts.ml_kem512,
    'ml-kem768': ts.ml_kem768,
    'ml-kem1024': ts.ml_kem1024,
  })) {
    const kp = kem.keygen(garbage(64));
    const ctLen = kem.lengths.cipherText;
    // Correct-length garbage ct: decapsulate NEVER throws (implicit rejection).
    expectBytes(`${name} garbage ct`, () => kem.decapsulate(garbage(ctLen), kp.secretKey), 32);
    // Wrong lengths: typed errors only.
    expectThrow(`${name} ct short`, () => kem.decapsulate(garbage(ctLen - 1), kp.secretKey));
    expectThrow(`${name} ct long`, () => kem.decapsulate(garbage(ctLen + 1), kp.secretKey));
    expectThrow(`${name} ct empty`, () => kem.decapsulate(new Uint8Array(0), kp.secretKey));
  }

  {
    // X25519: random 32B peers are valid points with overwhelming probability
    // and must never crash; wrong lengths must throw.
    const sk = garbage(32);
    expectBytes('x25519 dh garbage peer', () => ts.x25519.getSharedSecret(sk, garbage(32)), 32);
    expectThrow('x25519 peer short', () => ts.x25519.getSharedSecret(sk, garbage(31)));
    expectThrow('x25519 sk long', () => ts.x25519.getSharedSecret(garbage(33), garbage(32)));
  }

  for (const [name, dsa] of Object.entries({
    'ml-dsa44': ts.ml_dsa44,
    'ml-dsa65': ts.ml_dsa65,
    'ml-dsa87': ts.ml_dsa87,
  })) {
    const kp = dsa.keygen(garbage(32));
    const msg = garbage(Math.floor(rand() * 200));
    const sig = dsa.sign(msg, kp.secretKey);
    // Garbage OR truncated signatures of the wrong content/length: verify
    // returns false, never throws (malformed signature is a VALUE — FIPS 204
    // verification must reject it — while wrong-length KEYS are API misuse
    // and throw; both twins behave identically here).
    checks++;
    const okGarbage = dsa.verify(garbage(sig.length), msg, kp.publicKey);
    if (okGarbage !== false) fail(`${name} garbage sig verified true`);
    checks++;
    const okShort = dsa.verify(sig.subarray(0, sig.length - 1), msg, kp.publicKey);
    if (okShort !== false) fail(`${name} truncated sig verified true`);
    // Garbage public key of correct length: verify must not crash either way.
    checks++;
    dsa.verify(sig, msg, garbage(kp.publicKey.length));
  }

  {
    // X-Wing: garbage ciphertext halves (ML-KEM part garbage + X25519 part
    // garbage point) decapsulate without throwing.
    expectBytes('xwing garbage ct', () => ts.ml_kem768_x25519.decapsulate(garbage(1120), garbage(32)), 32);
    expectThrow('xwing ct short', () => ts.ml_kem768_x25519.decapsulate(garbage(1119), garbage(32)));
  }

  // CG hybrids: a garbage curve-half point usually THROWS (invalid SEC 1
  // point) — the contract is typed-Error-or-32-bytes, never a crash or a
  // wrong-length return. A garbage 32-byte root seed always keys fine
  // (rejection sampling over a 128/48-byte budget fails with probability
  // ~2^-32 / ~2^-192), so keygen must return a 32-byte secret key.
  for (const [name, kem] of Object.entries({
    'ml-kem768-p256': ts.ml_kem768_p256,
    'ml-kem1024-p384': ts.ml_kem1024_p384,
  })) {
    const kp = kem.keygen(garbage(32));
    const ctLen = kem.lengths.cipherText;
    expectThrowOrBytes(`${name} garbage ct`, () => kem.decapsulate(garbage(ctLen), kp.secretKey), 32);
    expectThrow(`${name} ct short`, () => kem.decapsulate(garbage(ctLen - 1), kp.secretKey));
    expectThrow(`${name} ct long`, () => kem.decapsulate(garbage(ctLen + 1), kp.secretKey));
    expectThrow(`${name} pk short`, () => kem.encapsulate(garbage(kem.lengths.publicKey - 1)));
    expectThrowOrBytes(`${name} garbage pk encap`, () => {
      const r = kem.encapsulate(garbage(kem.lengths.publicKey));
      return r.sharedSecret;
    }, 32);
    expectBytes(`${name} garbage seed keygen`, () => kem.keygen(garbage(32)).secretKey, 32);
  }

  // Hashes: arbitrary garbage lengths produce the exact requested output
  // length. SHA-3 is fixed-width (no opts); SHAKE takes {dkLen}.
  for (const [name, h, len, opts] of [
    ['sha3-256', ts.sha3_256, 32, false],
    ['sha3-384', ts.sha3_384, 48, false],
    ['sha3-512', ts.sha3_512, 64, false],
    ['shake128', ts.shake128, 51, true],
    ['shake256', ts.shake256, 97, true],
    ['sha256', ts.sha256, 32, false],
    ['sha512', ts.sha512, 64, false],
    ['hmac-sha256', ts.hmac.bind(null, ts.sha256), 32, false],
    ['hmac-sha512', ts.hmac.bind(null, ts.sha512), 64, false],
  ]) {
    const n = Math.floor(rand() * 3000);
    expectBytes(
      `${name} garbage len ${n}`,
      () => (opts ? h(garbage(n), { dkLen: len }) : h(garbage(n))),
      len,
    );
  }
}

// --- SLH-DSA invariants (single pass: f-variant signing is seconds-slow) -----
{
  const inst = ts.slh_dsa_sha2_128f;
  const kp = inst.keygen(garbage(inst.lengths.seed));
  const msg = garbage(Math.floor(rand() * 200));
  const sig = inst.sign(msg, kp.secretKey);
  checks++;
  if (sig.length !== inst.lengths.signature) fail(`slh sig length ${sig.length}`);
  checks++;
  if (inst.verify(garbage(sig.length), msg, kp.publicKey) !== false) fail('slh garbage sig verified true');
  checks++;
  if (inst.verify(sig.subarray(0, sig.length - 1), msg, kp.publicKey) !== false) {
    fail('slh truncated sig verified true');
  }
  checks++;
  if (inst.verify(sig, garbage(40), kp.publicKey) !== false) fail('slh wrong msg verified true');
  expectThrow('slh sk short', () => inst.sign(msg, garbage(kp.secretKey.length - 1)));
  expectThrow('slh pk short', () => inst.verify(sig, msg, garbage(kp.publicKey.length - 1)));
  expectThrow('slh seed short', () => inst.keygen(garbage(inst.lengths.seed - 1)));
  expectBytes('slh hedged sign', () => inst.sign(msg, kp.secretKey), inst.lengths.signature);
}

// --- Falcon invariants (single pass on 512; 1024 differs only in parameters --
// and is probed keygen-free below). Compact signatures are VARIABLE length:
// any garbage up to the parameter-set maximum folds to false (never throws),
// while padded signatures are FIXED length — wrong length throws (API misuse),
// same-length garbage folds false. Both conventions are cross-language pinned
// in scripts/cross-check.mjs (okGarbage) and the M6 suites.
{
  const inst = ts.falcon512;
  const padded = ts.falcon512padded;
  const kp = inst.keygen(garbage(inst.lengths.seed));
  checks++;
  if (kp.publicKey.length !== inst.lengths.publicKey) fail('falcon pk length');
  const msg = garbage(Math.floor(rand() * 200));
  const sig = inst.sign(msg, kp.secretKey);
  checks++;
  if (sig.length > inst.lengths.signature) fail(`falcon sig length ${sig.length}`);
  checks++;
  if (inst.verify(garbage(sig.length), msg, kp.publicKey) !== false) fail('falcon garbage sig verified true');
  checks++;
  if (inst.verify(sig.subarray(0, sig.length - 1), msg, kp.publicKey) !== false) fail('falcon truncated sig verified true');
  checks++;
  if (inst.verify(sig, garbage(40), kp.publicKey) !== false) fail('falcon wrong msg verified true');
  checks++;
  if (inst.verify(garbage(inst.lengths.signature + 1), msg, kp.publicKey) !== false) fail('falcon oversize sig verified true');
  // Padded: fixed length; wrong length throws, same-length garbage folds false.
  const psig = padded.sign(msg, kp.secretKey);
  checks++;
  if (psig.length !== padded.lengths.signature) fail('falcon padded sig length');
  checks++;
  if (padded.verify(garbage(psig.length), msg, kp.publicKey) !== false) fail('falcon padded garbage verified true');
  expectThrow('falcon padded sig short', () => padded.verify(psig.subarray(0, psig.length - 1), msg, kp.publicKey));
  expectThrow('falcon sk short', () => inst.sign(msg, garbage(kp.secretKey.length - 1)));
  expectThrow('falcon pk short', () => inst.verify(sig, msg, garbage(kp.publicKey.length - 1)));
  expectThrow('falcon seed short', () => inst.keygen(garbage(inst.lengths.seed - 1)));
  // Hedged (fresh entropy) also lands within the compact maximum.
  checks++;
  const hedged = inst.sign(msg, kp.secretKey);
  if (hedged.length === 0 || hedged.length > inst.lengths.signature) fail('falcon hedged sig length');
  // 1024 probes without paying a Falcon-1024 keygen: garbage pk of the correct
  // length never crashes verify; padded wrong-length still throws.
  checks++;
  if (ts.falcon1024.verify(garbage(700), garbage(50), garbage(1793)) !== false) fail('falcon1024 garbage pk verified true');
  expectThrow('falcon1024 pk short', () => ts.falcon1024.verify(garbage(700), garbage(50), garbage(1792)));
  expectThrow('falcon1024 padded sig short', () => ts.falcon1024padded.verify(garbage(1279), garbage(50), garbage(1793)));
}

// --- Key-encoding invariants (RFC 9964 / 9935 / 9881 / 7468) -----------------
// Garbage, truncated, and bit-flipped DER/CBOR into the strict decoders must
// either throw a typed Error or return a decoded value — never crash, never a
// non-Error throw. A flipped byte may legitimately re-parse as a DIFFERENT
// valid key, so the decoder contract is throw-or-decode; wrong-length inputs
// to the ENCODERS are API misuse and must always throw.
{
  /**
   * Like expectThrowOrBytes, but for the decoders that return decoded
   * objects / key byte strings instead of fixed-length outputs.
   */
  const expectThrowOrObject = (label, fn) => {
    checks++;
    let out;
    try {
      out = fn();
    } catch (e) {
      if (!(e instanceof Error) || e.message === 'Uncaught [object Object]') {
        fail(`${label}: threw a non-Error (${e})`);
      }
      return;
    }
    if (typeof out !== 'object' || out === null) {
      fail(`${label}: expected a decoded value or a typed Error, got ${out}`);
    }
  };
  const flipOne = (u8) => {
    const c = Uint8Array.from(u8);
    c[Math.floor(rand() * c.length)] ^= 1 << Math.floor(rand() * 8);
    return c;
  };
  for (const dsa of [ts.ml_dsa44, ts.ml_dsa65, ts.ml_dsa87]) {
    const kp = dsa.keygen(garbage(32));
    const seedBuf = garbage(32);
    const cose = ts.mlDsaToCoseKey(dsa, kp.publicKey, seedBuf);
    expectThrowOrObject('cose garbage', () => ts.mlDsaFromCoseKey(dsa, garbage(cose.length)));
    expectThrowOrObject('cose truncated', () => ts.mlDsaFromCoseKey(dsa, cose.subarray(0, cose.length - 1)));
    expectThrowOrObject('cose flipped', () => ts.mlDsaFromCoseKey(dsa, flipOne(cose)));
    expectThrow('cose pk short', () => ts.mlDsaToCoseKey(dsa, garbage(kp.publicKey.length - 1)));
    expectThrow('cose seed short', () => ts.mlDsaToCoseKey(dsa, kp.publicKey, garbage(31)));
    const spki = ts.mlDsaToSpki(dsa, kp.publicKey);
    expectThrowOrObject('spki garbage', () => ts.mlDsaFromSpki(dsa, garbage(spki.length)));
    expectThrowOrObject('spki truncated', () => ts.mlDsaFromSpki(dsa, spki.subarray(0, spki.length - 1)));
    expectThrowOrObject('spki flipped', () => ts.mlDsaFromSpki(dsa, flipOne(spki)));
    expectThrow('spki pk short', () => ts.mlDsaToSpki(dsa, garbage(kp.publicKey.length - 1)));
    const pkcs8 = ts.mlDsaToPkcs8(dsa, { seed: seedBuf });
    expectThrowOrObject('pkcs8 garbage', () => ts.mlDsaFromPkcs8(dsa, garbage(pkcs8.length)));
    expectThrowOrObject('pkcs8 truncated', () => ts.mlDsaFromPkcs8(dsa, pkcs8.subarray(0, pkcs8.length - 1)));
    expectThrowOrObject('pkcs8 flipped', () => ts.mlDsaFromPkcs8(dsa, flipOne(pkcs8)));
    expectThrow('pkcs8 seed short', () => ts.mlDsaToPkcs8(dsa, { seed: garbage(31) }));
  }
  for (const kem of [ts.ml_kem512, ts.ml_kem768, ts.ml_kem1024]) {
    const kp = kem.keygen(garbage(64));
    const seedBuf = garbage(64);
    const spki = ts.mlKemToSpki(kem, kp.publicKey);
    expectThrowOrObject('kem spki garbage', () => ts.mlKemFromSpki(kem, garbage(spki.length)));
    expectThrowOrObject('kem spki truncated', () => ts.mlKemFromSpki(kem, spki.subarray(0, spki.length - 1)));
    expectThrowOrObject('kem spki flipped', () => ts.mlKemFromSpki(kem, flipOne(spki)));
    expectThrow('kem spki pk short', () => ts.mlKemToSpki(kem, garbage(kp.publicKey.length - 1)));
    const pkcs8 = ts.mlKemToPkcs8(kem, { seed: seedBuf });
    expectThrowOrObject('kem pkcs8 garbage', () => ts.mlKemFromPkcs8(kem, garbage(pkcs8.length)));
    expectThrowOrObject('kem pkcs8 truncated', () => ts.mlKemFromPkcs8(kem, pkcs8.subarray(0, pkcs8.length - 1)));
    expectThrowOrObject('kem pkcs8 flipped', () => ts.mlKemFromPkcs8(kem, flipOne(pkcs8)));
    expectThrow('kem pkcs8 seed short', () => ts.mlKemToPkcs8(kem, { seed: garbage(63) }));
  }
}

// --- Phase B: cross-platform implicit-rejection differential ------------------
const DIFF_PER_SET = 8;
const diffCases = [];
for (const [set, kem] of Object.entries({
  'ML-KEM-512': ts.ml_kem512,
  'ML-KEM-768': ts.ml_kem768,
  'ML-KEM-1024': ts.ml_kem1024,
})) {
  const seed = garbage(64);
  for (let i = 0; i < DIFF_PER_SET; i++) {
    // Mix of fully random garbage and bit-flips of a real ciphertext.
    let ct = garbage(kem.lengths.cipherText);
    if (i % 2 === 1) {
      const r = kem.encapsulate(kem.keygen(seed).publicKey);
      ct = Uint8Array.from(r.cipherText);
      const flips = 1 + Math.floor(rand() * 8);
      for (let f = 0; f < flips; f++) {
        const p = Math.floor(rand() * ct.length);
        ct[p] = ct[p] ^ (1 << Math.floor(rand() * 8));
      }
    }
    diffCases.push({
      name: `fuzz-${set}-${i}`,
      algo: `${set.slice(0, 6).toLowerCase()}-kem-reject`.replace('ml-kem', 'ml-kem'),
      set,
      seed: hex(seed),
      ct: hex(ct),
    });
  }
}
// Map set names to the tool's algo names.
for (const c of diffCases) {
  c.algo = `ml-kem${c.set.slice(7).toLowerCase()}-reject`;
  delete c.set;
}

// CG hybrids: bit flips RESTRICTED to the ML-KEM half — the curve half must
// stay a valid point or both twins would throw instead of implicitly
// rejecting. Pins that the ML-KEM half's deterministic rejection composes
// identically through the CG combiner on both platforms.
const CG_DIFF = 4;
for (const [algo, kem] of Object.entries({
  'ml-kem768-p256': ts.ml_kem768_p256,
  'ml-kem1024-p384': ts.ml_kem1024_p384,
})) {
  const seed = garbage(32);
  const mlkemCtLen = kem.lengths.cipherText - (algo.endsWith('p256') ? 65 : 97);
  for (let i = 0; i < CG_DIFF; i++) {
    const kp = kem.keygen(seed);
    const r = kem.encapsulate(kp.publicKey);
    const ct = Uint8Array.from(r.cipherText);
    const flips = 1 + Math.floor(rand() * 8);
    for (let f = 0; f < flips; f++) {
      const p = Math.floor(rand() * mlkemCtLen); // ML-KEM half only
      ct[p] = ct[p] ^ (1 << Math.floor(rand() * 8));
    }
    diffCases.push({
      name: `fuzz-${algo}-${i}`,
      algo: `${algo}-reject`,
      seed: hex(seed),
      ct: hex(ct),
    });
  }
}

const tmp = mkdtempSync(join(tmpdir(), 'pq-fuzz-'));
try {
  const inputPath = join(tmp, 'input.json');
  const dartPath = join(tmp, 'dart.json');
  writeFileSync(inputPath, JSON.stringify({ cases: diffCases }));
  const res = spawnSync(
    'dart',
    ['run', 'tool/cross_check.dart', 'compute', inputPath, dartPath],
    { cwd: DART_PKG, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  );
  if (res.status !== 0) {
    fail(`dart compute failed:\n${res.stdout}${res.stderr}`);
  } else {
    const dart = JSON.parse(readFileSync(dartPath, 'utf8')).results;
    const dartByName = new Map(dart.map((r) => [r.name, r.out]));
    for (const c of diffCases) {
      checks++;
      const kem =
        c.algo === 'ml-kem512-reject' ? ts.ml_kem512 :
        c.algo === 'ml-kem768-reject' ? ts.ml_kem768 :
        c.algo === 'ml-kem1024-reject' ? ts.ml_kem1024 :
        c.algo === 'ml-kem768-p256-reject' ? ts.ml_kem768_p256 : ts.ml_kem1024_p384;
      const kp = kem.keygen(Buffer.from(c.seed, 'hex'));
      const tsKrej = hex(kem.decapsulate(Buffer.from(c.ct, 'hex'), kp.secretKey));
      const dartKrej = dartByName.get(c.name)?.Krej;
      if (dartKrej !== tsKrej) {
        fail(`${c.name}: implicit rejection diverged\n  ts:   ${tsKrej}\n  dart: ${dartKrej}`);
      }
    }
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

if (process.exitCode !== 1) {
  console.log(`fuzz: ${checks} invariant checks + ${diffCases.length} cross-platform rejection differentials passed (seed ${SEED})`);
}
