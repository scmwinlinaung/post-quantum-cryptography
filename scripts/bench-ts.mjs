// Zero-dependency benchmark harness for the TypeScript twin.
// Usage:  npm run build -w @winlinaung/post-quantum && node scripts/bench-ts.mjs
// (build first — this imports dist/, never while a test run holds it).
// Prints median ops/sec over ROUNDS per operation; regression-watch numbers
// for the perf work: keccak/sha2 block throughput and the KEM/sign hot paths.
import { performance } from 'node:perf_hooks';
import * as pq from '../packages/post-quantum/dist/index.js';

const ROUNDS = 5;
const MILLISECOND_TARGET = 700;

function bench(label, fn, { init } = {}) {
  const times = [];
  let state = init?.();
  for (let r = 0; r < ROUNDS; r++) {
    let ops = 0;
    const t0 = performance.now();
    while (performance.now() - t0 < MILLISECOND_TARGET) {
      fn(state);
      ops++;
    }
    times.push(ops / ((performance.now() - t0) / 1000));
    state = init?.() ?? state;
  }
  times.sort((a, b) => a - b);
  const med = times[Math.floor(times.length / 2)];
  console.log(`${label.padEnd(34)} ${med.toFixed(1).padStart(12)} ops/s`);
  return med;
}

const msg32 = new Uint8Array(32).fill(0xab);
const msg1024 = new Uint8Array(1024).fill(0xcd);

console.log('== @winlinaung/post-quantum benchmarks ==\n== hashes ==');
bench('sha3_256(1024B)', () => pq.sha3_256(msg1024));
bench('shake256 xof(1024B→64B)', () => pq.shake256(msg1024, { dkLen: 64 }));
bench('sha256(1024B)', () => pq.sha256(msg1024));
bench('sha512(1024B)', () => pq.sha512(msg1024));

console.log('\n== ML-KEM-768 ==');
const kp768 = pq.ml_kem768.keygen();
bench('keygen', () => pq.ml_kem768.keygen());
bench('encapsulate', (kp) => pq.ml_kem768.encapsulate(kp.publicKey), {
  init: () => kp768,
});
const enc768 = pq.ml_kem768.encapsulate(kp768.publicKey);
bench('decapsulate', (e) => pq.ml_kem768.decapsulate(e.cipherText, kp768.secretKey), {
  init: () => enc768,
});

console.log('\n== ML-DSA-65 ==');
const dsa65 = pq.ml_dsa65.keygen();
bench('keygen', () => pq.ml_dsa65.keygen());
bench('sign', (kp) => pq.ml_dsa65.sign(msg32, kp.secretKey), { init: () => dsa65 });
const sig65 = pq.ml_dsa65.sign(msg32, dsa65.secretKey);
bench('verify', (s) => pq.ml_dsa65.verify(sig65, msg32, dsa65.publicKey), {
  init: () => sig65,
});

console.log('\n== SLH-DSA-SHA2-128f ==');
const slh = pq.slh_dsa_sha2_128f.keygen();
bench('keygen', () => pq.slh_dsa_sha2_128f.keygen());
bench('sign', (kp) => pq.slh_dsa_sha2_128f.sign(msg32, kp.secretKey), { init: () => slh });
const ssig = pq.slh_dsa_sha2_128f.sign(msg32, slh.secretKey);
bench('verify', (s) => pq.slh_dsa_sha2_128f.verify(ssig, msg32, slh.publicKey), {
  init: () => ssig,
});

console.log('\n== Falcon-512 ==');
const fal = pq.falcon512.keygen();
bench('keygen', () => pq.falcon512.keygen());
bench('sign', (kp) => pq.falcon512.sign(msg32, kp.secretKey), { init: () => fal });
const fsig = pq.falcon512.sign(msg32, fal.secretKey);
bench('verify', (s) => pq.falcon512.verify(fsig, msg32, fal.publicKey), {
  init: () => fsig,
});

console.log('\n== CG hybrid ML-KEM-768-P256 ==');
const cgP256 = pq.ml_kem768_p256.keygen();
bench('keygen', () => pq.ml_kem768_p256.keygen());
bench('encapsulate', (kp) => pq.ml_kem768_p256.encapsulate(kp.publicKey), {
  init: () => cgP256,
});
const cgEncP256 = pq.ml_kem768_p256.encapsulate(cgP256.publicKey);
bench('decapsulate', (e) => pq.ml_kem768_p256.decapsulate(e.cipherText, cgP256.secretKey), {
  init: () => cgEncP256,
});

console.log('\n== CG hybrid ML-KEM-1024-P384 ==');
const cgP384 = pq.ml_kem1024_p384.keygen();
bench('keygen', () => pq.ml_kem1024_p384.keygen());
bench('encapsulate', (kp) => pq.ml_kem1024_p384.encapsulate(kp.publicKey), {
  init: () => cgP384,
});
const cgEncP384 = pq.ml_kem1024_p384.encapsulate(cgP384.publicKey);
bench('decapsulate', (e) => pq.ml_kem1024_p384.decapsulate(e.cipherText, cgP384.secretKey), {
  init: () => cgEncP384,
});

console.log('\n== X-Wing (ML-KEM-768 + X25519) ==');
const xw = pq.ml_kem768_x25519.keygen();
bench('keygen', () => pq.ml_kem768_x25519.keygen());
bench('encapsulate', (kp) => pq.ml_kem768_x25519.encapsulate(kp.publicKey), {
  init: () => xw,
});
const xwEnc = pq.ml_kem768_x25519.encapsulate(xw.publicKey);
bench('decapsulate', (e) => pq.ml_kem768_x25519.decapsulate(e.cipherText, xw.secretKey), {
  init: () => xwEnc,
});

console.log('\n== HPKE (RFC 9180 X25519 + AES-128-GCM) ==');
const hpkeParams = {
  kemId: pq.KEM_DH_X25519,
  kdfId: pq.KDF_HKDF_SHA256,
  aeadId: pq.AEAD_AES_128_GCM,
  mode: pq.MODE_BASE,
};
const hpkeKp = pq.deriveKeyPair(msg32);
bench('hpkeSeal (1024B)', (kp) => pq.hpkeSeal(hpkeParams, kp.publicKey, msg1024), {
  init: () => hpkeKp,
});
const hpkeSealed = pq.hpkeSeal(hpkeParams, hpkeKp.publicKey, msg1024);
bench(
  'hpkeOpen (1024B)',
  (s) => pq.hpkeOpen(hpkeParams, s.enc, hpkeKp.secretKey, s.ciphertext, s.tag),
  { init: () => hpkeSealed },
);

console.log('\n== KEM-DEM Box (MLKEM768-X25519 + AES-256-GCM) ==');
const boxKp = pq.hpkeBoxKeyPair(msg32);
bench('hpkeBoxSeal (1024B)', (kp) => pq.hpkeBoxSeal(kp.publicKey, msg1024), {
  init: () => boxKp,
});
const boxSealed = pq.hpkeBoxSeal(boxKp.publicKey, msg1024);
const boxBlob = pq.hpkeBoxPack(boxSealed);
bench(
  'hpkeBoxUnpack/Open (1024B)',
  (s) => pq.hpkeBoxUnpack(s.blob, boxKp.secretKey),
  { init: () => ({ blob: boxBlob }) },
);
