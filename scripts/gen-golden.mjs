// Generates the committed cross-language golden fixture:
//   vectors/cross-language/golden-v<version>.json
//
// Inputs are FIXED literals (seeds drawn from the committed ACVP vectors,
// messages/randomness from hex constants) so the file is fully reproducible.
// Outputs are computed by the TypeScript twin; both suites
// (test/golden.test.ts, packages/post_quantum_cryptography/test/golden_test.dart) assert
// byte equality against this file independently, pinning the twins together
// even if a toolchain breaks.
//
//   node scripts/gen-golden.mjs            # regenerate after a release bump
//   node scripts/gen-golden.mjs --check    # verify without writing

import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CHECK = process.argv.includes('--check');
const VERSION = '0.5.1';
const OUT = join(ROOT, 'vectors', 'cross-language', `golden-v${VERSION}.json`);

execSync('npm run build', { cwd: join(ROOT, 'packages', 'post-quantum'), stdio: 'inherit' });
const ts = await import(pathToFileURL(join(ROOT, 'packages', 'post-quantum', 'dist', 'index.js')).href);

const hex = (u8) => Buffer.from(u8).toString('hex');
const h2b = (s) => Uint8Array.from(Buffer.from(s, 'hex'));

// Fixed seeds: first ACVP keyGen case per set (traceable to committed vectors).
const acvp = (file, set) => {
  const cases = JSON.parse(readFileSync(join(ROOT, 'vectors', 'acvp', file), 'utf8'));
  return cases.find((c) => c.set === set);
};

const cases = [];
const add = (name, algo, input, out) => cases.push({ name, algo, in: input, out });

// --- ML-KEM: keygen -> encapsulate -> decapsulate chain per set --------------
for (const [set, kem] of [
  ['ML-KEM-512', ts.ml_kem512],
  ['ML-KEM-768', ts.ml_kem768],
  ['ML-KEM-1024', ts.ml_kem1024],
]) {
  const seed = acvp('ml-kem-keygen.json', set).d + acvp('ml-kem-keygen.json', set).z;
  const m = 'aa'.repeat(32);
  const kp = kem.keygen(h2b(seed));
  const r = kem.encapsulate(kp.publicKey, h2b(m));
  const bad = Uint8Array.from(r.cipherText);
  bad[100] = bad[100] ^ 0x40;
  add(`ml-kem-${set.slice(7).toLowerCase()}-chain`, 'ml-kem-chain', { set, seed, m }, {
    ek: hex(kp.publicKey),
    dk: hex(kp.secretKey),
    c: hex(r.cipherText),
    K: hex(r.sharedSecret),
    Kdecap: hex(kem.decapsulate(r.cipherText, kp.secretKey)),
    Krej: hex(kem.decapsulate(bad, kp.secretKey)),
  });
}

// --- ML-DSA: keygen -> det sign -> fixed-rnd sign -> verify ------------------
for (const [set, dsa] of [
  ['ML-DSA-44', ts.ml_dsa44],
  ['ML-DSA-65', ts.ml_dsa65],
  ['ML-DSA-87', ts.ml_dsa87],
]) {
  const seed = acvp('ml-dsa-keygen.json', set).seed;
  const message = Uint8Array.from([0x70, 0x71, 0x43, 0x21, 0x00, 0xff, 0x11, 0x4d, 0x53, 0x41]);
  const ctx = Uint8Array.from([0x01, 0x02, 0x03]);
  const rnd = Uint8Array.from(Buffer.from('c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7', 'hex'));
  const kp = dsa.keygen(h2b(seed));
  const sigDet = dsa.sign(message, kp.secretKey, { context: ctx, extraEntropy: false });
  const sigRnd = dsa.sign(message, kp.secretKey, { context: ctx, extraEntropy: rnd });
  add(`ml-dsa-${set.slice(7).toLowerCase()}-chain`, 'ml-dsa-chain', { set, seed, msg: hex(message), ctx: hex(ctx), rnd: hex(rnd) }, {
    pk: hex(kp.publicKey),
    sk: hex(kp.secretKey),
    sigDet: hex(sigDet),
    sigRnd: hex(sigRnd),
    okDet: `${dsa.verify(sigDet, message, kp.publicKey, { context: ctx })}`,
    okRnd: `${dsa.verify(sigRnd, message, kp.publicKey, { context: ctx })}`,
  });
}

// --- X25519: two-party agreement --------------------------------------------
{
  const skA = Uint8Array.from(Buffer.from('101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f', 'hex'));
  const skB = Uint8Array.from(Buffer.from('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f', 'hex'));
  const pkA = ts.x25519.getPublicKey(skA);
  const pkB = ts.x25519.getPublicKey(skB);
  add('x25519-agreement', 'x25519-agreement', { skA: hex(skA), skB: hex(skB) }, {
    pkA: hex(pkA),
    pkB: hex(pkB),
    ssAB: hex(ts.x25519.getSharedSecret(skA, pkB)),
    ssBA: hex(ts.x25519.getSharedSecret(skB, pkA)),
  });
}

// --- X-Wing: chain + tampered ML-KEM half ------------------------------------
{
  const seed = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
  const randomness = 'd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef'
    + 'e0e1e2e3e4e5e6e7e8e9eaebecedeeefa0a1a2a3a4a5a6a7a8a9aaabacadaeaf';
  const kp = ts.ml_kem768_x25519.keygen(h2b(seed));
  const r = ts.ml_kem768_x25519.encapsulate(kp.publicKey, h2b(randomness));
  const bad = Uint8Array.from(r.cipherText);
  bad[5] = bad[5] ^ 0x08;
  add('xwing-chain', 'xwing-chain', { seed, randomness }, {
    pk: hex(kp.publicKey),
    sk: hex(kp.secretKey),
    ct: hex(r.cipherText),
    ss: hex(r.sharedSecret),
    ssDecap: hex(ts.ml_kem768_x25519.decapsulate(r.cipherText, kp.secretKey)),
    ssRej: hex(ts.ml_kem768_x25519.decapsulate(bad, kp.secretKey)),
  });
}

// --- CG hybrids: chain + tampered ML-KEM half --------------------------------
// Same shape as the xwing chain; `ssRej` flips a byte inside the ML-KEM half
// (the curve half must stay valid — an invalid curve point throws instead of
// implicitly rejecting).
for (const [name, kem] of [
  ['mlkem768-p256', ts.ml_kem768_p256],
  ['mlkem1024-p384', ts.ml_kem1024_p384],
]) {
  const seed = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const randomness = (base) => Array.from({ length: kem.lengths.msgRand }, (_, i) => ((base + i * 3) & 0xff).toString(16).padStart(2, '0')).join('');
  const rand = randomness(0x40);
  const kp = kem.keygen(h2b(seed));
  const r = kem.encapsulate(kp.publicKey, h2b(rand));
  const bad = Uint8Array.from(r.cipherText);
  bad[5] = bad[5] ^ 0x08;
  add(`${name}-chain`, 'cg-hybrid-chain', { set: name, seed, randomness: rand }, {
    pk: hex(kp.publicKey),
    sk: hex(kp.secretKey),
    ct: hex(r.cipherText),
    ss: hex(r.sharedSecret),
    ssDecap: hex(kem.decapsulate(r.cipherText, kp.secretKey)),
    ssRej: hex(kem.decapsulate(bad, kp.secretKey)),
  });
}

// --- SLH-DSA: keygen -> det sign -> fixed-rnd sign -> verify -----------------
// f-variants keep generation fast; one per hash family covers both contexts.
for (const [set, slh] of [
  ['SLH-DSA-SHA2-128f', ts.slh_dsa_sha2_128f],
  ['SLH-DSA-SHAKE-128f', ts.slh_dsa_shake_128f],
]) {
  const kg = acvp('slh-dsa-keygen.json', set);
  const seed = kg.skSeed + kg.skPrf + kg.pkSeed;
  const message = Uint8Array.from([0x50, 0x51, 0x43, 0x21, 0x00, 0xff, 0x11, 0x53, 0x4c, 0x48]);
  const ctx = Uint8Array.from([0x04, 0x05, 0x06]);
  const rnd = h2b('e9'.repeat(slh.lengths.signRand));
  const kp = slh.keygen(h2b(seed));
  const sigDet = slh.sign(message, kp.secretKey, { context: ctx, extraEntropy: false });
  const sigRnd = slh.sign(message, kp.secretKey, { context: ctx, extraEntropy: rnd });
  add(`slh-dsa-${set.slice(8).toLowerCase()}-chain`, 'slh-dsa-chain', { set, seed, msg: hex(message), ctx: hex(ctx), rnd: hex(rnd) }, {
    pk: hex(kp.publicKey),
    sk: hex(kp.secretKey),
    sigDet: hex(sigDet),
    sigRnd: hex(sigRnd),
    okDet: `${slh.verify(sigDet, message, kp.publicKey, { context: ctx })}`,
    okRnd: `${slh.verify(sigRnd, message, kp.publicKey, { context: ctx })}`,
  });
}

// --- Hash streams (owned TS hash implementation is the value producer) ------
{
  const chunks = ['00112233445566778899aabbccddeeff', '1234', 'fedcba9876543210'.repeat(8)];
  const msg = Uint8Array.from(chunks.flatMap((c) => Array.from(h2b(c))));
  add('hash-stream', 'hash-stream', { chunks }, {
    sha3_256: hex(ts.sha3_256(msg)),
    shake256_64: hex(ts.shake256(msg, { dkLen: 64 })),
    sha256: hex(ts.sha256(msg)),
    sha512: hex(ts.sha512(msg)),
  });
}

// --- SHA-2 + HMAC: one-shot pins incl. the long-key hash-first path ---------
{
  const key = h2b('ab'.repeat(200));
  const msg = h2b('5a5a'.repeat(130));
  add('hmac-longkey', 'hmac-longkey', { key: hex(key), msg: hex(msg) }, {
    hmacSha256: hex(ts.hmac(ts.sha256, key, msg)),
    hmacSha512: hex(ts.hmac(ts.sha512, key, msg)),
  });
}

// --- Falcon: KAT keys -> det sign -> fixed-rnd sign -> verify ----------------
// pk/sk come straight from vector 0 of each official round-3 KAT file (they
// equal keygen(DRBG(seed)): the package suites re-derive them from the same
// seed through their katrng ports, so the golden chain is pinned without
// embedding a DRBG in this script). Signatures are computed live by the TS
// twin: `extraEntropy: false` (Deterministic Falcon) and a fixed formula
// `random` hook. Padded cases pin the padded derivations against the same
// (identical) keys.
{
  const falconKat = (file) => {
    const src = readFileSync(join(ROOT, 'vectors', 'falcon', file), 'utf8');
    const field = (k) => src.match(new RegExp(`^${k} = ([0-9a-fA-F]+)$`, 'm'))[1].toLowerCase();
    return { seed: field('seed'), pk: field('pk'), sk: field('sk') };
  };
  const msgHex = '46616c636f6e2120010203'; // "Falcon!" + framing bytes
  const msg = h2b(msgHex);
  const rndHook = (n) =>
    Uint8Array.from({ length: n }, (_, i) => (i * 7 + 0xca) & 0xff);
  for (const [set, inst, katFile] of [
    ['falcon-512', ts.falcon512, 'round3/falcon512-KAT.rsp'],
    ['falcon-1024', ts.falcon1024, 'round3/falcon1024-KAT.rsp'],
  ]) {
    const { seed, pk, sk } = falconKat(katFile);
    const sigDet = inst.sign(msg, h2b(sk), { extraEntropy: false });
    const sigRnd = inst.sign(msg, h2b(sk), { random: rndHook });
    add(`${set}-chain`, 'falcon-chain', { set, seed, msg: msgHex }, {
      pk,
      sk,
      sigDet: hex(sigDet),
      sigRnd: hex(sigRnd),
      okDet: `${inst.verify(sigDet, msg, h2b(pk))}`,
      okRnd: `${inst.verify(sigRnd, msg, h2b(pk))}`,
    });
  }
  for (const [set, inst, katFile] of [
    ['falcon-padded-512', ts.falcon512padded, 'round3/falcon512-KAT.rsp'],
    ['falcon-padded-1024', ts.falcon1024padded, 'round3/falcon1024-KAT.rsp'],
  ]) {
    // Padded keys are identical to compact: sign the compact KAT key.
    const { seed, pk, sk } = falconKat(katFile);
    const sigDet = inst.sign(msg, h2b(sk), { extraEntropy: false });
    const sigRnd = inst.sign(msg, h2b(sk), { random: rndHook });
    add(`${set}-chain`, 'falcon-chain', { set, seed, msg: msgHex }, {
      sigDet: hex(sigDet),
      sigRnd: hex(sigRnd),
      okDet: `${inst.verify(sigDet, msg, h2b(pk))}`,
      okRnd: `${inst.verify(sigRnd, msg, h2b(pk))}`,
    });
  }
}

// --- Key encodings: COSE_Key (RFC 9964) + SPKI/PKCS#8/PEM (RFC 9881/9935) ---
// Inputs come straight from the RFCs' own Appendix C examples (the same
// vendored vectors/x509 files the unit suites use), so these pins are
// oracle-backed: encodings must reproduce the RFC's raw key material and the
// decoders must recover it — in BOTH suites, independently.
{
  const x509Vec = (rfc, level) => {
    const d = JSON.parse(readFileSync(join(ROOT, 'vectors', 'x509', rfc), 'utf8'));
    return {
      seed: d.privateKeys.find((k) => k.level === level && k.format === 'seed'),
      pub: d.publicKeys.find((k) => k.level === level),
    };
  };

  // ML-DSA COSE_Key (RFC 9964 §7): one set (65) — the structure is identical
  // across levels, only alg and pk length differ.
  {
    const { seed, pub } = x509Vec('rfc9881.json', 65);
    const dsa = ts.ml_dsa65;
    const coseBuf = ts.mlDsaToCoseKey(dsa, h2b(pub.publicKey), h2b(seed.seed));
    const bare = ts.mlDsaToCoseKey(dsa, h2b(pub.publicKey));
    const d1 = ts.mlDsaFromCoseKey(dsa, coseBuf);
    const d2 = ts.mlDsaFromCoseKey(dsa, bare);
    add('ml-dsa65-cose-key', 'ml-dsa-cose-key', { set: 'ML-DSA-65', seed: seed.seed, pub: pub.publicKey }, {
      cose: hex(coseBuf),
      coseBare: hex(bare),
      pubBack: hex(d1.publicKey),
      seedBack: hex(d1.seed),
      pubBackBare: hex(d2.publicKey),
    });
  }

  // ML-DSA-65 X.509 (RFC 9881): encode-from-RFC-seed must reproduce the
  // RFC's DER byte-for-byte, and decoding the RFC's DER must recover the
  // RFC's raw keys. 'both' form pins the seed→expandedKey consistency path.
  {
    const { seed, pub } = x509Vec('rfc9881.json', 65);
    const dsa = ts.ml_dsa65;
    const kp = dsa.keygen(h2b(seed.seed));
    const spki = ts.mlDsaToSpki(dsa, h2b(pub.publicKey));
    const pkcs8Seed = ts.mlDsaToPkcs8(dsa, { seed: h2b(seed.seed) });
    const pkcs8Both = ts.mlDsaToPkcs8(dsa, { seed: h2b(seed.seed), secretKey: kp.secretKey }, { form: 'both' });
    const pkcs8BothPk = ts.mlDsaToPkcs8(dsa, { seed: h2b(seed.seed), secretKey: kp.secretKey }, { form: 'both', includePublicKey: true });
    const dBoth = ts.mlDsaFromPkcs8(dsa, pkcs8Both);
    const dBothPk = ts.mlDsaFromPkcs8(dsa, pkcs8BothPk);
    const dRfc = ts.mlDsaFromPkcs8(dsa, h2b(seed.privateKeyDer));
    add('ml-dsa65-x509', 'ml-dsa-x509', {
      set: 'ML-DSA-65',
      seed: seed.seed,
      pub: pub.publicKey,
      rfcSpki: pub.spkiDer,
      rfcPkcs8: seed.privateKeyDer,
    }, {
      spki: hex(spki),
      spkiPub: hex(ts.mlDsaFromSpki(dsa, h2b(pub.spkiDer))),
      pkcs8Seed: hex(pkcs8Seed),
      rfcPkcs8SeedBack: hex(dRfc.seed),
      pkcs8SeedPem: ts.pemEncode('PRIVATE KEY', pkcs8Seed),
      pkcs8Both: hex(pkcs8Both),
      pkcs8BothPk: hex(pkcs8BothPk),
      bothForm: dBoth.form,
      bothSeed: hex(dBoth.seed),
      bothSk: hex(dBoth.expandedKey),
      bothPk: hex(dBothPk.publicKey),
    });
  }

  // ML-KEM-768 X.509 (RFC 9935) — same oracle shape, plus the expanded form.
  {
    const { seed, pub } = x509Vec('rfc9935.json', 768);
    const kem = ts.ml_kem768;
    const kp = kem.keygen(h2b(seed.seed));
    const spki = ts.mlKemToSpki(kem, h2b(pub.publicKey));
    const pkcs8Seed = ts.mlKemToPkcs8(kem, { seed: h2b(seed.seed) });
    const pkcs8Expanded = ts.mlKemToPkcs8(kem, { secretKey: kp.secretKey }, { form: 'expanded' });
    const dRfc = ts.mlKemFromPkcs8(kem, h2b(seed.privateKeyDer));
    add('ml-kem768-x509', 'ml-kem-x509', {
      set: 'ML-KEM-768',
      seed: seed.seed,
      pub: pub.publicKey,
      rfcSpki: pub.spkiDer,
      rfcPkcs8: seed.privateKeyDer,
    }, {
      spki: hex(spki),
      spkiPub: hex(ts.mlKemFromSpki(kem, h2b(pub.spkiDer))),
      pkcs8Seed: hex(pkcs8Seed),
      rfcPkcs8SeedBack: hex(dRfc.seed),
      pkcs8SeedPem: ts.pemEncode('PRIVATE KEY', pkcs8Seed),
      pkcs8Expanded: hex(pkcs8Expanded),
      expandedSk: hex(ts.mlKemFromPkcs8(kem, pkcs8Expanded).expandedKey),
    });
  }
}

const doc = {
  version: VERSION,
  note: 'Cross-language golden pins: inputs are fixed literals, outputs computed by the TypeScript twin and asserted byte-for-byte by BOTH packages. Regenerate with scripts/gen-golden.mjs after intentional algorithm or version changes.',
  cases,
};

const body = JSON.stringify(doc, null, 2) + '\n';
if (CHECK) {
  const current = readFileSync(OUT, 'utf8');
  if (current !== body) {
    console.error('golden fixture is out of date — rerun scripts/gen-golden.mjs');
    process.exitCode = 1;
  } else {
    console.log('golden fixture up to date');
  }
} else {
  writeFileSync(OUT, body);
  console.log(`wrote ${OUT} (${cases.length} cases)`);
}
