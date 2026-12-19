// X-Wing: the ML-KEM-768 + X25519 hybrid KEM
// (draft-connolly-cfrg-xwing-kem, as implemented in noble-post-quantum).
//
// Construction:
//   - 32-byte ROOT SEED -> SHAKE256(seed, 96) -> [ML-KEM-768 seed 64 B ||
//     X25519 seed 32 B]; the composite secret key IS the root seed, so
//     decapsulate() re-derives both child keys on every call.
//   - publicKey = ek_mlkem || pk_x25519 (1216 B); cipherText = ct_mlkem ||
//     ct_x25519 (1120 B).
//   - Combiner: SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 ||
//     "\\.//^\\") — the X25519 parts are hashed, the ML-KEM parts are not
//     (ML-KEM already binds them internally).
//
// Unlike ML-KEM, decapsulate() CAN throw: a low-order X25519 ciphertext
// point raises an error (the draft forbids the all-zero X25519 secret).
//
// Ported from hybrid.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller).

import { x25519 } from './ec/x25519.js';
import { sha3_256, shake256 } from './hash.js';
import { ml_kem768 } from './ml-kem.js';
import type { KEM } from './ml-kem.js';
import {
  abytes,
  asciiToBytes,
  cleanBytes,
  concatBytes,
  copyBytes,
  randomBytes,
} from './utils.js';

// Domain-separation label: the ASCII bytes of `\.//^\`.
const LABEL = asciiToBytes('\\.//^\\');

function expandSeed(seed: Uint8Array): Uint8Array {
  abytes(seed, 32, 'seed');
  // One SHAKE256 stream split as mlKemSeed (64) || x25519Seed (32).
  return shake256(seed, { dkLen: 96 });
}

function expandDecapsulationKey(seed: Uint8Array) {
  const expanded = expandSeed(seed);
  const mlSeed = expanded.subarray(0, 64);
  const xSeed = expanded.subarray(64, 96);
  const kem = ml_kem768.keygen(mlSeed);
  const xKeys = x25519.keygen(xSeed);
  const publicKey = concatBytes(kem.publicKey, xKeys.publicKey);
  // noble's x25519.keygen exports the seed buffer VERBATIM as secretKey —
  // here a view into `expanded`. Detach it before wiping `expanded`, or the
  // child scalar is zeroed under our feet.
  const childSecrets = [kem.secretKey, copyBytes(xKeys.secretKey)];
  cleanBytes(kem.publicKey, xKeys.publicKey, expanded);
  return { publicKey, childSecrets };
}

const combiner = (ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array) =>
  sha3_256(concatBytes(ssM, ssX, ctX, pkX, LABEL));

/** X-Wing: ML-KEM-768 + X25519 hybrid KEM. */
export const ml_kem768_x25519: KEM = Object.freeze({
  info: Object.freeze({ type: 'xwing' }),
  lengths: Object.freeze({
    seed: 32,
    msg: 64,
    msgRand: 64,
    publicKey: 1216,
    secretKey: 32,
    cipherText: 1120,
    sharedSecret: 32,
  }),
  keygen: (seed?: Uint8Array) => {
    // Detach the root: the exported secret key must not alias caller bytes.
    const root = seed === undefined ? randomBytes(32) : copyBytes(seed);
    abytes(root, 32, 'seed');
    const keys = expandDecapsulationKey(root);
    cleanBytes(keys.childSecrets);
    return { publicKey: keys.publicKey, secretKey: root };
  },
  getPublicKey: (secretKey: Uint8Array): Uint8Array => {
    abytes(secretKey, 32, 'secretKey');
    const keys = expandDecapsulationKey(secretKey);
    cleanBytes(keys.childSecrets);
    return keys.publicKey; // full composite pk (1216 B)
  },
  encapsulate: (publicKey: Uint8Array, randomness?: Uint8Array) => {
    abytes(publicKey, 1216, 'publicKey');
    const rand = randomness === undefined ? randomBytes(64) : randomness;
    abytes(rand, 64, 'randomness');
    const pkMlkem = publicKey.subarray(0, 1184);
    const pkX25519 = publicKey.subarray(1184, 1216);
    const mlkemCoins = rand.subarray(0, 32);
    // Detach: x25519.keygen exports its seed verbatim as the secret key.
    const xSeed = copyBytes(rand.subarray(32, 64));
    const enc = ml_kem768.encapsulate(pkMlkem, mlkemCoins);
    const ssX25519 = x25519.getSharedSecret(xSeed, pkX25519); // may throw
    const ctX25519 = x25519.getPublicKey(xSeed);
    const cipherText = concatBytes(enc.cipherText, ctX25519);
    const sharedSecret = combiner(enc.sharedSecret, ssX25519, ctX25519, pkX25519);
    cleanBytes(enc.sharedSecret, ssX25519, xSeed);
    return { cipherText, sharedSecret };
  },
  decapsulate: (cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array => {
    abytes(cipherText, 1120, 'cipherText');
    abytes(secretKey, 32, 'secretKey');
    const keys = expandDecapsulationKey(secretKey);
    const ctMlkem = cipherText.subarray(0, 1088);
    const ctX25519 = cipherText.subarray(1088, 1120);
    const ssMlkem = ml_kem768.decapsulate(ctMlkem, keys.childSecrets[0]!);
    const ssX25519 = x25519.getSharedSecret(keys.childSecrets[1]!, ctX25519); // may throw
    const sharedSecret = combiner(
      ssMlkem,
      ssX25519,
      ctX25519,
      keys.publicKey.subarray(1184, 1216)
    );
    cleanBytes(keys.childSecrets, ssMlkem, ssX25519, keys.publicKey);
    return sharedSecret;
  },
});
