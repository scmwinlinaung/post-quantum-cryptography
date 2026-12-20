# @winlinaung/post-quantum

Post-quantum cryptography in pure TypeScript: ML-KEM, ML-DSA, SLH-DSA,
Falcon and hybrid KEMs. Runs in Node.js and browsers, no native code, with
an identical API and byte-identical outputs to its Dart twin
[`post_quantum_cryptography`](https://pub.dev/packages/post_quantum_cryptography) — so the two packages
can be validated against each other.

## Algorithms

| Family | Algorithms | Standard |
| --- | --- | --- |
| KEM | ML-KEM-512 / 768 / 1024 | FIPS 203 |
| KEM | ML-KEM-768 + X25519 (X-Wing) | X-Wing draft |
| KEM | ML-KEM-768 + P-256, ML-KEM-1024 + P-384 | CG draft |
| Signature | ML-DSA-44 / 65 / 87 | FIPS 204 |
| Signature | SLH-DSA-SHA2/SHAKE-128f/128s/192f/192s/256f/256s | FIPS 205 |
| Signature | Falcon-512 / 1024 (+ padded) | Falcon round 3 |
| Hash | SHA3-256/384/512, SHAKE128/256 (owned FIPS 202 implementation, exported from the root) | FIPS 202 |
| Hash | SHA-256 / SHA-512 / HMAC (owned FIPS 180-4 / RFC 2104 implementation) | FIPS 180-4 |

HQC is intentionally out of scope (draft spec, no settled standard).

Status by phase — all rows become available as they pass their complete
validation regime (official NIST ACVP/CAVP vectors, adversarial tests, and
byte-for-byte cross-language checks):

- **v0.1.0**: ML-KEM (all sets), ML-DSA (all sets), X25519, X-Wing
- **v0.2.0**: SLH-DSA (all 12 variants) + SHA-256/SHA-512/HMAC ← this release
- **v0.3.0**: Falcon
- **v0.4.0**: P-256/P-384 curve-growing hybrids

## Installation

```sh
npm install @winlinaung/post-quantum
```

**Zero runtime dependencies** — every algorithm, including the SHA-3/SHAKE
hashes and X25519, is implemented in this package and validated in-tree
against official NIST test vectors. Requires Node.js ≥ 20.19 (or any modern
browser).

## Usage

```ts
import { ml_kem768, ml_dsa65 } from '@winlinaung/post-quantum';

// Key encapsulation (ML-KEM-768).
const alice = ml_kem768.keygen();              // optional 64-byte seed
const bob = ml_kem768.keygen();
const enc = ml_kem768.encapsulate(alice.publicKey); // optional 32-byte msg
const shared = ml_kem768.decapsulate(enc.cipherText, alice.secretKey);
// shared == enc.sharedSecret
//
// Wrong ciphertexts NEVER throw: decapsulate returns an implicit-rejection
// secret (FIPS 203), which is the CCA-security behavior applications
// should rely on.

// Signatures (ML-DSA-65).
const signer = ml_dsa65.keygen();              // optional 32-byte seed
const sig = ml_dsa65.sign(message, signer.secretKey); // hedged by default
// Deterministic signing (FIPS 204 Appendix A):
//   ml_dsa65.sign(message, sk, { extraEntropy: false })
// Fixed randomness:
//   ml_dsa65.sign(message, sk, { extraEntropy: seedBytes })
const ok = ml_dsa65.verify(sig, message, signer.publicKey); // true

// Signatures (SLH-DSA — stateless hash-based, FIPS 205). All 12 parameter
// sets: slh_dsa_sha2_128s … slh_dsa_shake_256f. Same shape as ML-DSA.
const slhSigner = slh_dsa_sha2_128f.keygen(); // optional 48-byte seed (3n)
const slhSig = slh_dsa_sha2_128f.sign(message, slhSigner.secretKey); // hedged
// Deterministic (FIPS 205: opt_rand = PK.seed):
//   slh_dsa_sha2_128f.sign(message, sk, { extraEntropy: false })
const slhOk = slh_dsa_sha2_128f.verify(slhSig, message, slhSigner.publicKey);
// Raw-message (internal) interface, FIPS 205 §9.3 — no 0x00‖len‖ctx prefix:
//   slh_dsa_sha2_128f.internal.sign(message, sk, { extraEntropy })

// Owned SHA-2 hashes + HMAC (FIPS 180-4 / RFC 2104), streaming or one-shot:
import { sha256, sha512, hmac } from '@winlinaung/post-quantum';
const digest = sha256(new TextEncoder().encode('hello'));
const mac = hmac(sha256, keyBytes, part1, part2);
```

API conventions shared across every algorithm:

- `keygen(seed?)` — deterministic from `seed`, random otherwise.
- Unknown option keys throw (typos never silently change security
  behavior); wrong lengths throw a descriptive error; failure modes that
  standards define as values (implicit rejection, `verify` → `false`) are
  values, never exceptions.
- Secrets are returned as fresh `Uint8Array`s; wipe them with `wipe(bytes)`
  when done (best effort — JavaScript cannot guarantee memory zeroization).

Everything is exported from the root import; dedicated subpath exports
(`./ml-kem`, `./ml-dsa`, …) are planned for a later release.

## Validation regime

Every algorithm ships only after:

1. Official NIST vectors pass 100% (ACVP for ML-KEM/ML-DSA/SLH-DSA, CAVP
   hashes, plus Wycheproof adversarial groups).
2. ≥100 fresh-entropy roundtrip iterations per parameter set.
3. Adversarial inputs (bit flips, truncation, wrong lengths) never crash and
   pair identically with the Dart twin (same implicit-rejection secret for
   the same corrupted ciphertext).
4. Cross-language fixtures: every operation byte-identical in TypeScript
   and Dart, asserted live and via committed golden vectors.

The suite runs with randomized (shuffled) test ordering and the publish
workflow re-runs the full suite before releasing anything.

## Security considerations

- **Not constant-time.** JavaScript's JIT, GC, and engine internals make
  timing side-channel resistance impossible to promise here. Do not use
  this package to protect secrets from an attacker who can measure timings
  on the same machine.
- **Not independently audited.** The implementation is derived from the
  audited MIT-licensed [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum)
  (portions derived from noble-post-quantum, Copyright (c) 2024 Paul Miller)
  and pinned against official test vectors, but no third-party audit of
  this derivation exists.
- This package implements the algorithms; it does not decide *when*
  post-quantum is right for you. For hybrid TLS-style deployments, prefer
  the provided hybrid KEMs so classical security remains even if a PQC
  scheme is later weakened.

See [SECURITY.md](../../SECURITY.md) at the repository root for the full
policy.

## Playground ☁️

Try every algorithm in the browser — keys, encapsulation, signatures — no
install needed: **[Post-Quantum Playground](https://scmwinlinaung.github.io/post-quantum-cryptography/)**
(runs entirely client-side; nothing you generate ever leaves the tab).

## Buy me a coffee ☕

If this package has been helpful to you, please kindly consider supporting its
development by buying me a coffee — it would truly mean a lot! You can send
$10 via **Binance Pay** by scanning the QR code below with the Binance app.
Thank you very much for your kind support! 🙏

![Binance Pay QR — scan with the Binance app to send $10](https://raw.githubusercontent.com/scmwinlinaung/post-quantum-cryptography/main/assets/binance-coffee-qr.jpg)

## License

MIT.
