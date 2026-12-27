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
const flipOneByte = (u8) => {
  if (u8.length === 0) throw new Error('flipOneByte: empty input (typed arrays silently drop out-of-bounds writes — the flip would be a no-op)');
  const out = u8.slice();
  out[Math.floor(rand() * out.length)] ^= 1 << Math.floor(rand() * 8);
  return out;
};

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

// --- HPKE-stack invariants: HKDF / ChaCha20 / Poly1305 / AEADs / AES / -------
// --- RFC 9180 sessions / draft PQ sessions / KEM-DEM box ----------------------
for (let i = 0; i < N; i++) {
  // HKDF: arbitrary garbage lengths produce exact-length output; the
  // 255 * HashLen expand bound and negativity are enforced, not wrapped.
  const salt = garbage(Math.floor(rand() * 64));
  const ikm = garbage(1 + Math.floor(rand() * 96));
  expectBytes('hkdf-extract', () => ts.hkdfExtract(ts.sha256, salt, ikm), 32);
  const prk = ts.hkdfExtract(ts.sha256, salt, ikm);
  const okmLen = 1 + Math.floor(rand() * 300);
  expectBytes(`hkdf-expand ${okmLen}`, () => ts.hkdfExpand(ts.sha256, prk, garbage(Math.floor(rand() * 40)), okmLen), okmLen);
  expectThrow('hkdf-expand over 255*HashLen', () => ts.hkdfExpand(ts.sha256, prk, new Uint8Array(0), 255 * 32 + 1));
  expectThrow('hkdf-expand negative', () => ts.hkdfExpand(ts.sha256, prk, new Uint8Array(0), -1));

  // ChaCha20: strict key/nonce lengths, 32-bit counter domain.
  const MASK32 = 0xffffffff;
  expectBytes('chacha20-block', () => ts.chacha20Block(garbage(32), Math.floor(rand() * (MASK32 + 1)), garbage(12)), 64);
  expectThrow('chacha20-block key short', () => ts.chacha20Block(garbage(31), 0, garbage(12)));
  expectThrow('chacha20-block key long', () => ts.chacha20Block(garbage(33), 0, garbage(12)));
  expectThrow('chacha20-block nonce short', () => ts.chacha20Block(garbage(32), 0, garbage(11)));
  expectThrow('chacha20-block counter over 32-bit', () => ts.chacha20Block(garbage(32), MASK32 + 1, garbage(12)));
  const data = garbage(Math.floor(rand() * 300));
  expectBytes('chacha20', () => ts.chacha20(garbage(32), Math.floor(rand() * (MASK32 + 1)), garbage(12), data), data.length);
  expectThrow('chacha20 key short', () => ts.chacha20(garbage(31), 0, garbage(12), data));

  // Poly1305: exact 16-byte tag, strict key length.
  expectBytes('poly1305', () => ts.poly1305(garbage(32), garbage(Math.floor(rand() * 300))), 16);
  expectThrow('poly1305 key short', () => ts.poly1305(garbage(31), data));

  // ChaCha20-Poly1305: roundtrip, and every single-bit corruption class
  // (tag, ciphertext, AAD) must be rejected — never decrypt.
  {
    const key = garbage(32);
    const nonce = garbage(12);
    const pt = garbage(Math.floor(rand() * 200));
    const aad = garbage(Math.floor(rand() * 32));
    const sealed = ts.chacha20poly1305Seal(key, nonce, pt, aad);
    checks++;
    if (sealed.ciphertext.length !== pt.length || sealed.tag.length !== 16) {
      fail(`chacha seal shape: ct ${sealed.ciphertext.length} tag ${sealed.tag.length}`);
    }
    expectBytes('chacha open roundtrip', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, sealed.tag, aad), pt.length);
    expectThrow('chacha open corrupted tag', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, flipOneByte(sealed.tag), aad));
    if (pt.length > 0) {
      expectThrow(`chacha open corrupted ct (pt ${pt.length})`, () => ts.chacha20poly1305Open(key, nonce, flipOneByte(sealed.ciphertext), sealed.tag, aad));
    }
    const badAad = aad.length > 0 ? flipOneByte(aad) : Uint8Array.of(0);
    expectThrow('chacha open wrong aad', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, sealed.tag, badAad));
    expectThrow('chacha open short tag', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, sealed.tag.subarray(0, 15), aad));
  }

  // AES-GCM: every legal key size, strict nonce/tag, same corruption classes.
  {
    const keyLen = [16, 24, 32][Math.floor(rand() * 3)];
    const key = garbage(keyLen);
    const nonce = garbage(12);
    const pt = garbage(Math.floor(rand() * 200));
    const aad = garbage(Math.floor(rand() * 32));
    const sealed = ts.aesGcmSeal(key, nonce, pt, aad);
    checks++;
    if (sealed.ciphertext.length !== pt.length || sealed.tag.length !== 16) {
      fail(`gcm seal shape: ct ${sealed.ciphertext.length} tag ${sealed.tag.length}`);
    }
    expectBytes('gcm open roundtrip', () => ts.aesGcmOpen(key, nonce, sealed.ciphertext, sealed.tag, aad), pt.length);
    expectThrow('gcm open corrupted tag', () => ts.aesGcmOpen(key, nonce, sealed.ciphertext, flipOneByte(sealed.tag), aad));
    expectThrow('gcm open short tag', () => ts.aesGcmOpen(key, nonce, sealed.ciphertext, sealed.tag.subarray(0, 15), aad));
    if (pt.length > 0) {
      expectThrow('gcm open corrupted ct', () => ts.aesGcmOpen(key, nonce, flipOneByte(sealed.ciphertext), sealed.tag, aad));
    }
    expectThrow('gcm key short', () => ts.aesGcmSeal(garbage(keyLen - 1), nonce, pt, aad));
    expectThrow('gcm key long', () => ts.aesGcmSeal(garbage(keyLen + 1), nonce, pt, aad));
    expectThrow('gcm nonce short', () => ts.aesGcmSeal(key, garbage(11), pt, aad));
    expectThrow('gcm nonce long', () => ts.aesGcmSeal(key, garbage(13), pt, aad));
  }

  // AES forward cipher: exact block in/out, strict key/block lengths.
  {
    const keyLen = [16, 24, 32][Math.floor(rand() * 3)];
    expectBytes('aes-ecb', () => ts.aesEncryptBlock(garbage(keyLen), garbage(16)), 16);
    expectThrow('aes key short', () => ts.aesEncryptBlock(garbage(keyLen - 1), garbage(16)));
    expectThrow('aes block short', () => ts.aesEncryptBlock(garbage(keyLen), garbage(15)));
  }

  // RFC 9180 DeriveKeyPair: any garbage ikm yields 32-byte keys whose public
  // key is the twin's X25519 public key of that secret — composition invariant.
  {
    const kp = ts.deriveKeyPair(garbage(1 + Math.floor(rand() * 64)));
    checks++;
    if (kp.secretKey.length !== 32 || kp.publicKey.length !== 32) {
      fail(`deriveKeyPair lengths: sk ${kp.secretKey.length} pk ${kp.publicKey.length}`);
    }
    checks++;
    if (hex(kp.publicKey) !== hex(ts.x25519.getPublicKey(kp.secretKey))) {
      fail('deriveKeyPair: publicKey is not X25519(secretKey)');
    }
  }

  // Draft PQ entrypoints: garbage into draft seal/open/derive with the
  // correct wire shapes — wrong lengths must throw; garbage ciphertexts must
  // fail open (AEAD auth) or throw (invalid ML-KEM ct half), never crash.
  // (Single pass per iteration over a rotating KEM subset keeps ML-KEM
  // decapsulations bounded.)
  {
    const KEM_SHAPES = [
      [0x0040, 800, 768, 64, 32],
      [0x0041, 1184, 1088, 64, 32],
      [0x0042, 1568, 1568, 64, 32],
      [0x0050, 1249, 1153, 32, 160],
      [0x0051, 1665, 1665, 32, 80],
      [0x647a, 1216, 1120, 32, 64],
      [0x0010, 65, 65, 32, 32],
      [0x0011, 97, 97, 48, 48],
      [0x0020, 32, 32, 32, 32],
    ];
    const [kemId, pkLen, ctLen, skLen, randLen] = KEM_SHAPES[i % KEM_SHAPES.length];
    const kp = ts.draftDeriveKeyPair(kemId, garbage(64));
    checks++;
    if (kp.publicKey.length !== pkLen || kp.secretKey.length !== skLen) {
      fail(`draft kem ${kemId}: derived lengths ${kp.publicKey.length}/${kp.secretKey.length}`);
    }
    const draftParams = { kemId, kdfId: 0x0001, aeadId: 1 };
    const sealed = ts.draftHpkeSeal(draftParams, kp.publicKey, garbage(16));
    checks++;
    if (sealed.enc.length !== ctLen) fail(`draft kem ${kemId}: enc length ${sealed.enc.length}`);
    const opened = ts.draftHpkeOpen(draftParams, sealed.enc, kp.secretKey, sealed.ciphertext, sealed.tag);
    checks++;
    if (opened.length !== 16) fail(`draft kem ${kemId}: roundtrip open length`);
    expectThrow(`draft ${kemId} pk short`, () => ts.draftHpkeSeal(draftParams, kp.publicKey.subarray(1), garbage(8)));
    expectThrow(`draft ${kemId} randomness short`, () => ts.draftHpkeSeal(draftParams, kp.publicKey, garbage(8), new Uint8Array(0), garbage(randLen - 1)));
    expectThrow(`draft ${kemId} enc short`, () => ts.draftHpkeOpen(draftParams, sealed.enc.subarray(1), kp.secretKey, garbage(8), garbage(16)));
    expectThrow(`draft ${kemId} sk short`, () => ts.draftHpkeOpen(draftParams, sealed.enc, kp.secretKey.subarray(1), garbage(8), garbage(16)));
    expectThrow(`draft ${kemId} mode auth throws`, () => ts.draftHpkeSeal({ ...draftParams, mode: 2 }, kp.publicKey, garbage(8)));
    expectThrow(`draft ${kemId} mode authpsk throws`, () => ts.draftHpkeSeal({ ...draftParams, mode: 3 }, kp.publicKey, garbage(8)));
    expectThrow(`draft ${kemId} unsupported kdf`, () => ts.draftHpkeSeal({ ...draftParams, kdfId: 0x9999 }, kp.publicKey, garbage(8)));
    expectThrow(`draft ${kemId} unsupported aead`, () => ts.draftHpkeSeal({ ...draftParams, aeadId: 0x9999 }, kp.publicKey, garbage(8)));
    checks++;
    try {
      ts.draftHpkeOpen(draftParams, sealed.enc, kp.secretKey, garbage(sealed.ciphertext.length), garbage(16));
      fail(`draft ${kemId}: garbage ct opened`);
    } catch (e) {
      if (!(e instanceof Error)) fail(`draft ${kemId}: non-Error throw on garbage ct`);
    }
  }

  // HPKE sessions: garbage keys roundtrip and reject every tampering class.
  {
    const mode = [ts.MODE_BASE, ts.MODE_PSK, ts.MODE_AUTH, ts.MODE_AUTH_PSK][Math.floor(rand() * 4)];
    const aeadId = [ts.AEAD_AES_128_GCM, ts.AEAD_AES_256_GCM, ts.AEAD_CHACHA20_POLY1305, ts.AEAD_EXPORT_ONLY][Math.floor(rand() * 4)];
    const skRm = garbage(32);
    const skEm = garbage(32);
    const needsPsk = mode === ts.MODE_PSK || mode === ts.MODE_AUTH_PSK;
    const needsAuth = mode === ts.MODE_AUTH || mode === ts.MODE_AUTH_PSK;
    const psk = needsPsk ? garbage(1 + Math.floor(rand() * 64)) : undefined;
    const pskId = needsPsk ? garbage(1 + Math.floor(rand() * 16)) : undefined;
    const skSm = needsAuth ? garbage(32) : undefined;
    const params = {
      kemId: ts.KEM_DH_X25519,
      kdfId: ts.KDF_HKDF_SHA256,
      aeadId,
      mode,
      info: garbage(Math.floor(rand() * 32)),
      psk,
      pskId,
      skSm,
    };
    const session = ts.newSenderContext(params, ts.x25519.getPublicKey(skRm), skEm);
    expectBytes('session enc', () => session.enc, 32);

    const exportLen = 1 + Math.floor(rand() * 255);
    const expCtx = garbage(Math.floor(rand() * 16));
    expectBytes('session export', () => session.context.export(expCtx, exportLen), exportLen);
    expectThrow('export over bound', () => session.context.export(expCtx, 255 * 32 + 1));

    if (aeadId === ts.AEAD_EXPORT_ONLY) {
      expectThrow('export-only seal', () => session.context.seal(garbage(16), garbage(4)));
    } else {
      const pt = garbage(Math.floor(rand() * 200));
      const aad = garbage(Math.floor(rand() * 32));
      const sealed = session.context.seal(pt, aad);
      const receiver = ts.newReceiverContext(
        { ...params, skSm: undefined, pkSm: skSm === undefined ? undefined : ts.x25519.getPublicKey(skSm) },
        session.enc,
        skRm,
      );
      expectBytes('session open', () => receiver.open(sealed.ciphertext, sealed.tag, aad), pt.length);
      expectThrow('session open corrupted tag', () => receiver.open(sealed.ciphertext, flipOneByte(sealed.tag), aad));
      if (pt.length > 0) {
        expectThrow('session open corrupted ct', () => receiver.open(flipOneByte(sealed.ciphertext), sealed.tag, aad));
      }
      const badAad = aad.length > 0 ? flipOneByte(aad) : Uint8Array.of(0);
      expectThrow('session open wrong aad', () => receiver.open(sealed.ciphertext, sealed.tag, badAad));
      // A different recipient identity must not be able to decrypt.
      const outsider = ts.newReceiverContext(
        { ...params, skSm: undefined, pkSm: skSm === undefined ? undefined : ts.x25519.getPublicKey(skSm) },
        session.enc,
        garbage(32),
      );
      expectThrow('session open wrong recipient', () => outsider.open(sealed.ciphertext, sealed.tag, aad));
      // An impostor sender identity must be rejected in auth modes.
      if (skSm !== undefined) {
        const impostor = ts.newReceiverContext(
          { ...params, skSm: undefined, pkSm: ts.x25519.getPublicKey(garbage(32)) },
          session.enc,
          skRm,
        );
        expectThrow('session open impostor sender', () => impostor.open(sealed.ciphertext, sealed.tag, aad));
      }
      // A fresh identical receiver must derive the same plaintext.
      const again = ts.newReceiverContext(
        { ...params, skSm: undefined, pkSm: skSm === undefined ? undefined : ts.x25519.getPublicKey(skSm) },
        session.enc,
        skRm,
      );
      expectBytes('session open replay', () => again.open(sealed.ciphertext, sealed.tag, aad), pt.length);
    }

    // Argument checks (RFC 9180 §5.1.4): every mode/PSK/auth mismatch throws.
    expectThrow('base mode with psk', () => ts.newSenderContext({ ...params, mode: ts.MODE_BASE, psk: garbage(32), pskId: garbage(4) }, garbage(32), garbage(32)));
    if (needsPsk) {
      expectThrow('psk mode without psk', () => ts.newSenderContext({ ...params, psk: undefined }, garbage(32), garbage(32)));
      expectThrow('psk mode without psk_id', () => ts.newSenderContext({ ...params, pskId: undefined }, garbage(32), garbage(32)));
    }
    if (needsAuth) {
      expectThrow('auth mode without skSm', () => ts.newSenderContext({ ...params, skSm: undefined }, garbage(32), garbage(32)));
      expectThrow('auth mode receiver without pkSm', () =>
        ts.newReceiverContext({ ...params, skSm: undefined, pkSm: undefined }, session.enc, skRm));
    }
    expectThrow('unsupported kem_id', () => ts.newSenderContext({ ...params, kemId: 33 }, garbage(32), garbage(32)));
    expectThrow('unsupported kdf_id', () => ts.newSenderContext({ ...params, kdfId: 2 }, garbage(32), garbage(32)));
    expectThrow('unsupported aead_id', () => ts.newSenderContext({ ...params, aeadId: 4 }, garbage(32), garbage(32)));
    expectThrow('pkRm short', () => ts.newSenderContext(params, garbage(31), garbage(32)));
    expectThrow('skE short', () => ts.newSenderContext(params, ts.x25519.getPublicKey(skRm), garbage(31)));
    expectThrow('enc short', () => ts.newReceiverContext(params, garbage(31), skRm));
    expectThrow('skRm short', () => ts.newReceiverContext(params, session.enc, garbage(31)));
  }

  // KEM-DEM box: fresh-seal roundtrip, every corruption class rejected
  // (enc sampled + tag/ct/aad), blob version/truncation, wrong key lengths.
  {
    const { publicKey: pkRm, secretKey: skRm } = ts.hpkeBoxKeyPair(garbage(32));
    const pt = garbage(Math.floor(rand() * 200));
    const aad = garbage(Math.floor(rand() * 32));
    const sealed = ts.hpkeBoxSeal(pkRm, pt, aad);
    checks++;
    if (sealed.enc.length !== 1120 || sealed.tag.length !== 16 || sealed.ciphertext.length !== pt.length) {
      fail(`box seal shape: enc ${sealed.enc.length} ct ${sealed.ciphertext.length} tag ${sealed.tag.length}`);
    }
    expectBytes('box open roundtrip', () => ts.hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag, aad), pt.length);
    expectThrow('box open corrupted tag', () => ts.hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, flipOneByte(sealed.tag), aad));
    if (pt.length > 0) {
      expectThrow('box open corrupted ct', () => ts.hpkeBoxOpen(sealed.enc, skRm, flipOneByte(sealed.ciphertext), sealed.tag, aad));
    }
    const badAad = aad.length > 0 ? flipOneByte(aad) : Uint8Array.of(0);
    expectThrow('box open wrong aad', () => ts.hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag, badAad));
    expectThrow('box open corrupted enc', () => ts.hpkeBoxOpen(flipOneByte(sealed.enc), skRm, sealed.ciphertext, sealed.tag, aad));
    expectThrow('box open wrong seed', () => ts.hpkeBoxOpen(sealed.enc, garbage(32), sealed.ciphertext, sealed.tag, aad));
    const blob = ts.hpkeBoxPack(sealed);
    expectBytes('box unpack roundtrip', () => ts.hpkeBoxUnpack(blob, skRm, aad), pt.length);
    expectThrow('box unpack corrupted', () => ts.hpkeBoxUnpack(flipOneByte(blob), skRm, aad));
    expectThrow('box blob truncated', () => ts.hpkeBoxUnpack(blob.subarray(0, blob.length - 1), skRm));
    const badVersion = Uint8Array.from(blob);
    badVersion[0] = 2;
    expectThrow('box blob version', () => ts.hpkeBoxUnpack(badVersion, skRm));
    expectThrow('box seed short', () => ts.hpkeBoxKeyPair(garbage(31)));
    expectThrow('box pk short', () => ts.hpkeBoxSeal(pkRm.subarray(1), pt));
  }
}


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

// HPKE-stack differentials: garbage-keyed RFC 9180 sessions (every mode ×
// AEAD), deterministic draft PQ sessions (vector literals as entropy), and
// box cases — both twins must agree byte-for-byte, including which corrupted
// message each side rejects. The box fresh-seal case compares only the opened
// plaintext (fresh randomness differs per platform by design).
{
  const push = (c) => diffCases.push({ name: `fuzz-${c.algo}-${diffCases.length}`, ...c });
  const vectors = JSON.parse(readFileSync(join(ROOT, 'vectors', 'hpke', 'hpke-pq', 'test-vectors.json'), 'utf8'));
  const DRAFT_FUZZ = [
    [0x0041, 0x0001, 1],
    [0x0042, 0x0002, 2],
    [0x0050, 0x0001, 1],
    [0x647a, 0x0011, 3],
    [0x0010, 0x0010, 1],
  ];
  for (const [kemId, kdfId, aeadId] of DRAFT_FUZZ) {
    const v = vectors.find((s) => s.kem_id === kemId && s.kdf_id === kdfId && s.aead_id === aeadId);
    if (!v) throw new Error(`fuzz: missing vector suite ${kemId}/${kdfId}/${aeadId}`);
    push({
      algo: 'draft-session',
      kemId,
      kdfId,
      aead: { 1: 1, 2: 2, 3: 3 }[aeadId],
      mode: 0,
      info: hex(garbage(10)),
      ikmR: v.ikmR,
      randomness: v.ikmE,
      msgs: [0, 5, 33].map((ptLen) => ({
        pt: hex(garbage(ptLen)),
        aad: hex(garbage(3)),
      })),
      exports: [{ ctx: hex(garbage(4)), L: 32 }],
      flip: 2,
    });
  }

  for (const mode of [ts.MODE_BASE, ts.MODE_PSK, ts.MODE_AUTH, ts.MODE_AUTH_PSK]) {
    for (const aeadId of [ts.AEAD_AES_128_GCM, ts.AEAD_AES_256_GCM, ts.AEAD_CHACHA20_POLY1305, ts.AEAD_EXPORT_ONLY]) {
      const needsPsk = mode === ts.MODE_PSK || mode === ts.MODE_AUTH_PSK;
      const needsAuth = mode === ts.MODE_AUTH || mode === ts.MODE_AUTH_PSK;
      push({
        algo: 'hpke-session',
        mode,
        aead: aeadId,
        skRm: hex(garbage(32)),
        skEm: hex(garbage(32)),
        skSm: needsAuth ? hex(garbage(32)) : undefined,
        psk: needsPsk ? hex(garbage(1 + Math.floor(rand() * 64))) : undefined,
        pskId: needsPsk ? hex(garbage(1 + Math.floor(rand() * 16))) : undefined,
        info: hex(garbage(Math.floor(rand() * 32))),
        msgs: aeadId === ts.AEAD_EXPORT_ONLY ? [] : [0, 1, 17, 255].map(() => ({
          pt: hex(garbage(Math.floor(rand() * 256))),
          aad: hex(garbage(Math.floor(rand() * 16))),
        })),
        exports: [
          { ctx: hex(garbage(Math.floor(rand() * 8))), L: 16 },
          { ctx: hex(garbage(Math.floor(rand() * 8))), L: 64 },
        ],
        // Corrupt the last message's tag: both sides must throw.
        ...(aeadId === ts.AEAD_EXPORT_ONLY ? {} : { flip: 3 }),
      });
    }
  }

  for (let i = 0; i < 2; i++) {
    const seed = hex(garbage(32));
    const randomness = hex(garbage(64));
    push({ algo: 'box-seal', seed, randomness, pt: hex(garbage(Math.floor(rand() * 64) + 1)), aad: hex(garbage(Math.floor(rand() * 16))) });
    push({ algo: 'box-pack', seed, randomness, pt: hex(garbage(8)), aad: hex(garbage(4)) });
    push({ algo: 'box-fresh-open', seed, pt: hex(garbage(12)), aad: hex(garbage(2)) });
  }
}

// TS-side compute for the HPKE-stack differentials.
function fuzzTsCompute(c) {
  switch (c.algo) {
    case 'hpke-session': {
      const params = {
        kemId: ts.KEM_DH_X25519,
        kdfId: ts.KDF_HKDF_SHA256,
        aeadId: c.aead,
        mode: c.mode,
        info: Buffer.from(c.info ?? '', 'hex'),
        psk: c.psk !== undefined ? Buffer.from(c.psk, 'hex') : undefined,
        pskId: c.pskId !== undefined ? Buffer.from(c.pskId, 'hex') : undefined,
        skSm: c.skSm !== undefined ? Buffer.from(c.skSm, 'hex') : undefined,
      };
      const session = ts.newSenderContext(
        params,
        ts.x25519.getPublicKey(Buffer.from(c.skRm, 'hex')),
        Buffer.from(c.skEm, 'hex'),
      );
      const out = { enc: hex(session.enc) };
      const sealedCts = [];
      const sealedTags = [];
      c.msgs.forEach((m, i) => {
        const sealed = session.context.seal(Buffer.from(m.pt, 'hex'), Buffer.from(m.aad, 'hex'));
        out[`msg${i}`] = hex(Buffer.concat([sealed.ciphertext, sealed.tag]));
        sealedCts.push(sealed.ciphertext);
        sealedTags.push(sealed.tag);
      });
      const receiver = ts.newReceiverContext(
        { ...params, skSm: undefined, pkSm: c.skSm !== undefined ? ts.x25519.getPublicKey(Buffer.from(c.skSm, 'hex')) : undefined },
        session.enc,
        Buffer.from(c.skRm, 'hex'),
      );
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
          receiver.open(ct, tag, Buffer.from(m.aad, 'hex'));
          if (corrupted) throw new Error('corrupted message opened on the TS side');
          out[`open${i}`] = 'ok';
        } catch (err) {
          if (!corrupted) throw err;
          out[`open${i}`] = 'throws';
        }
      });
      c.exports.forEach((x, i) => {
        out[`exp${i}`] = hex(session.context.export(Buffer.from(x.ctx, 'hex'), x.L));
        out[`rexp${i}`] = hex(receiver.export(Buffer.from(x.ctx, 'hex'), x.L));
      });
      return out;
    }
    case 'draft-session': {
      const params = {
        kemId: c.kemId,
        kdfId: c.kdfId,
        aeadId: c.aead,
        mode: c.mode,
        info: Buffer.from(c.info ?? '', 'hex'),
        psk: c.psk !== undefined ? Buffer.from(c.psk, 'hex') : undefined,
        pskId: c.pskId !== undefined ? Buffer.from(c.pskId, 'hex') : undefined,
      };
      const kp = ts.draftDeriveKeyPair(c.kemId, Buffer.from(c.ikmR, 'hex'));
      const out = { pk: hex(kp.publicKey), sk: hex(kp.secretKey) };
      const sender = ts.draftNewSenderContext(params, kp.publicKey, Buffer.from(c.randomness, 'hex'));
      out.enc = hex(sender.enc);
      const receiver = ts.draftNewReceiverContext(params, sender.enc, kp.secretKey);
      c.msgs.forEach((m, i) => {
        const sealed = sender.context.seal(Buffer.from(m.pt, 'hex'), Buffer.from(m.aad, 'hex'));
        const ctTag = Buffer.concat([sealed.ciphertext, sealed.tag]);
        out[`msg${i}`] = hex(ctTag);
        let tag = ctTag.subarray(ctTag.length - 16);
        const ct = ctTag.subarray(0, ctTag.length - 16);
        let corrupted = false;
        if (c.flip !== undefined && c.flip === i) {
          tag = tag.slice();
          tag[0] = tag[0] ^ 0x01;
          corrupted = true;
        }
        try {
          const opened = receiver.open(ct, tag, Buffer.from(m.aad, 'hex'));
          if (corrupted) throw new Error('corrupted message opened on the TS side');
          out[`open${i}`] = hex(opened);
        } catch (err) {
          if (!corrupted) throw err;
          out[`open${i}`] = 'throws';
        }
      });
      c.exports.forEach((x, i) => {
        out[`exp${i}`] = hex(sender.context.exportSecret(Buffer.from(x.ctx, 'hex'), x.L));
        out[`rexp${i}`] = hex(receiver.exportSecret(Buffer.from(x.ctx, 'hex'), x.L));
      });
      return out;
    }
    case 'box-seal': {
      const { publicKey: pkRm, secretKey: skRm } = ts.hpkeBoxKeyPair(Buffer.from(c.seed, 'hex'));
      const det = ts.draftHpkeSeal(
        { kemId: ts.HPKE_BOX_KEM_ID, kdfId: ts.HPKE_BOX_KDF_ID, aeadId: ts.HPKE_BOX_AEAD_ID, mode: ts.HPKE_BOX_MODE, info: new Uint8Array(0) },
        pkRm,
        Buffer.from(c.pt, 'hex'),
        Buffer.from(c.aad, 'hex'),
        Buffer.from(c.randomness, 'hex'),
      );
      return {
        enc: hex(det.enc),
        ct: hex(det.ciphertext),
        tag: hex(det.tag),
        open: hex(ts.hpkeBoxOpen(det.enc, skRm, det.ciphertext, det.tag, Buffer.from(c.aad, 'hex'))),
      };
    }
    case 'box-pack': {
      const { publicKey: pkRm, secretKey: skRm } = ts.hpkeBoxKeyPair(Buffer.from(c.seed, 'hex'));
      const det = ts.draftHpkeSeal(
        { kemId: ts.HPKE_BOX_KEM_ID, kdfId: ts.HPKE_BOX_KDF_ID, aeadId: ts.HPKE_BOX_AEAD_ID, mode: ts.HPKE_BOX_MODE, info: new Uint8Array(0) },
        pkRm,
        Buffer.from(c.pt, 'hex'),
        Buffer.from(c.aad, 'hex'),
        Buffer.from(c.randomness, 'hex'),
      );
      const blob = ts.hpkeBoxPack(det);
      return { blob: hex(blob), unpack: hex(ts.hpkeBoxUnpack(blob, skRm, Buffer.from(c.aad, 'hex'))) };
    }
    case 'box-fresh-open': {
      const { publicKey: pkRm, secretKey: skRm } = ts.hpkeBoxKeyPair(Buffer.from(c.seed, 'hex'));
      const sealed = ts.hpkeBoxSeal(pkRm, Buffer.from(c.pt, 'hex'), Buffer.from(c.aad, 'hex'));
      return { open: hex(ts.hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag, Buffer.from(c.aad, 'hex'))) };
    }
    default:
      throw new Error(`unknown algo ${c.algo}`);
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
      if (c.algo.endsWith('-reject')) {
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
        continue;
      }
      // HPKE-stack differential: compare every output field.
      const want = fuzzTsCompute(c);
      const got = dartByName.get(c.name);
      if (got === undefined) {
        fail(`${c.name}: missing from dart results`);
        continue;
      }
      for (const [field, value] of Object.entries(want)) {
        if (got[field] !== value) {
          fail(`${c.name}.${field} diverged\n  ts:   ${value}\n  dart: ${got[field]}`);
        }
      }
      if (Object.keys(got).length !== Object.keys(want).length) {
        fail(`${c.name} field count: ts ${Object.keys(want).length} dart ${Object.keys(got).length}`);
      }
    }
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

if (process.exitCode !== 1) {
  console.log(`fuzz: ${checks} invariant checks + ${diffCases.length} cross-platform differentials passed (seed ${SEED})`);
}
