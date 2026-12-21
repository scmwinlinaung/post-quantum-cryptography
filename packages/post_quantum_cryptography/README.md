# post_quantum_cryptography

[![pub.dev version](https://img.shields.io/pub/v/post_quantum_cryptography)](https://pub.dev/packages/post_quantum_cryptography)
[![CI](https://github.com/scmwinlinaung/post-quantum-cryptography/actions/workflows/ci.yml/badge.svg)](https://github.com/scmwinlinaung/post-quantum-cryptography/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/scmwinlinaung/post-quantum-cryptography/blob/main/LICENSE)
[![runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)](https://github.com/scmwinlinaung/post-quantum-cryptography/tree/main/packages/post_quantum_cryptography)

![Interactive post-quantum playground: ML-KEM-768 keygen → encapsulate → decapsulate with secrets matching, tampered ciphertext rejected implicitly, then ML-DSA-65 sign → verify valid, tampered signature rejected](https://raw.githubusercontent.com/scmwinlinaung/post-quantum-cryptography/main/docs/pqc-playground.gif)

*The web playground running the whole story live — key encapsulation with
implicit rejection and ML-DSA signatures with tamper detection. It auto-plays
at the [deployed playground](https://scmwinlinaung.github.io/post-quantum-cryptography/#demo)
or via the ▶ button. This package is the Dart twin running the same math.*

## Why post-quantum?

A quantum computer running Shor's algorithm breaks RSA and every elliptic-curve
scheme behind today's TLS. Such machines don't exist yet — but encrypted
traffic recorded today can be stored and decrypted once they do ("harvest now,
decrypt later"). NIST therefore finalized the first post-quantum standards in
August 2024: **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** and **FIPS 205
(SLH-DSA)**. This package implements exactly those standards — plus the
X-Wing hybrid — in pure Dart, with byte-identical outputs to its TypeScript
twin [`@winlinaung/post-quantum`](https://www.npmjs.com/package/@winlinaung/post-quantum)
so the two implementations can be validated against each other.

## Contents

- [Why post-quantum?](#why-post-quantum)
- [Algorithms](#algorithms)
- [Key & artifact sizes](#key--artifact-sizes)
- [Installation](#installation)
- [Usage](#usage)
- [API conventions](#api-conventions)
- [Platform support](#platform-support)
- [Performance expectations](#performance-expectations)
- [Validation regime](#validation-regime)
- [Security considerations](#security-considerations)
- [Playground](#playground)

## Algorithms

Pure-Dart post-quantum cryptography. No dependencies, works in Flutter and
the Dart VM.

| Family | Algorithms | Standard |
| --- | --- | --- |
| KEM | ML-KEM-512 / 768 / 1024 | FIPS 203 |
| KEM | ML-KEM-768 + X25519 (X-Wing) | X-Wing draft |
| KEM | ML-KEM-768 + P-256, ML-KEM-1024 + P-384 *(planned — v0.4.0)* | CG draft |
| Signature | ML-DSA-44 / 65 / 87 | FIPS 204 |
| Signature | SLH-DSA-SHA2/SHAKE-128f/128s/192f/192s/256f/256s | FIPS 205 |
| Signature | Falcon-512 / 1024 (+ padded) *(planned — v0.3.0)* | Falcon round 3 |
| Hash | SHA3-256/384/512, SHAKE128/256 | FIPS 202 |
| Hash | SHA-256 / SHA-512 / HMAC | FIPS 180-4 / RFC 2104 |

HQC (selected by NIST in March 2025 as a code-based backup KEM) lands after
the curve-growing hybrids, once its draft standard and official ACVP vectors
are settled — implementing against a moving spec would be guesswork.

Status by phase — all rows become available as they pass their complete
validation regime (official NIST ACVP/CAVP vectors, adversarial tests, and
byte-for-byte cross-language checks):

- **v0.1.0**: ML-KEM (all sets), ML-DSA (all sets), X25519, X-Wing, SHA-3/SHAKE
- **v0.2.0**: SLH-DSA (all 12 variants) + SHA-256/SHA-512/HMAC
- **v0.3.0** *(planned)*: Falcon
- **v0.4.0** *(planned)*: P-256/P-384 curve-growing hybrids
- **later** *(planned)*: HQC

## Key & artifact sizes

The migration's real engineering cost is bandwidth: post-quantum keys and
signatures are much larger than their classical counterparts. All values in
bytes, straight from the package's own registry (`algorithms` list) —
identical in the TypeScript twin and enforced by CI. SLH-DSA's SHA2- and
SHAKE-based variants share sizes, so they are listed once.

**KEMs**

| Algorithm | Public key | Secret key | Ciphertext | Shared secret |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-512 | 800 | 1,632 | 768 | 32 |
| ML-KEM-768 | 1,184 | 2,400 | 1,088 | 32 |
| ML-KEM-1024 | 1,568 | 3,168 | 1,568 | 32 |
| X-Wing (ML-KEM-768 + X25519) | 1,216 | 32 | 1,120 | 32 |
| X25519 *(classical, for contrast)* | 32 | 32 | — | 32 |

**Signatures**

| Algorithm | Public key | Secret key | Signature |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1,312 | 2,560 | 2,420 |
| ML-DSA-65 | 1,952 | 4,032 | 3,309 |
| ML-DSA-87 | 2,592 | 4,896 | 4,627 |
| SLH-DSA-SHA2/SHAKE-128s | 32 | 64 | 7,856 |
| SLH-DSA-SHA2/SHAKE-128f | 32 | 64 | 17,088 |
| SLH-DSA-SHA2/SHAKE-192s | 48 | 96 | 16,224 |
| SLH-DSA-SHA2/SHAKE-192f | 48 | 96 | 35,664 |
| SLH-DSA-SHA2/SHAKE-256s | 64 | 128 | 29,792 |
| SLH-DSA-SHA2/SHAKE-256f | 64 | 128 | 49,856 |
| Ed25519 *(classical, for contrast)* | 32 | 32 | 64 |

## Installation

```yaml
dependencies:
  post_quantum_cryptography: ^0.2.4
```

## Usage

```dart
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

// Key encapsulation (ML-KEM-768).
final kem = mlKem768;
final alice = kem.keygen();                     // optional 64-byte seed
final bob = kem.keygen();
final enc = kem.encapsulate(alice.publicKey);   // optional 32-byte message
final shared = kem.decapsulate(enc.cipherText, alice.secretKey);
// shared == enc.sharedSecret
//
// Wrong ciphertexts NEVER throw: decapsulate returns an implicit-rejection
// secret (FIPS 203), which is the CCA-security behavior applications
// should rely on.

// Signatures (ML-DSA-65).
final dsa = mlDsa65;
final signer = dsa.keygen();                    // optional 32-byte seed
final sig = dsa.sign(message, signer.secretKey); // hedged by default
// Deterministic signing (FIPS 204 Appendix A):
//   dsa.sign(message, sk, extraEntropy: false)
// Fixed randomness:
//   dsa.sign(message, sk, extraEntropy: seedBytes)
final ok = dsa.verify(sig, message, signer.publicKey); // true

// Signatures (SLH-DSA — stateless hash-based, FIPS 205). All 12 parameter
// sets: slhDsaSha2_128s … slhDsaShake_256f. Same shape as ML-DSA.
final slh = slhDsaSha2_128f;
final slhSigner = slh.keygen();               // optional 48-byte seed (3n)
final slhSig = slh.sign(message, slhSigner.secretKey); // hedged by default
// Deterministic (FIPS 205: opt_rand = PK.seed):
//   slh.sign(message, sk, extraEntropy: false)
final slhOk = slh.verify(slhSig, message, slhSigner.publicKey); // true
// Raw-message (internal) interface, FIPS 205 §9.3 — no 0x00‖len‖ctx prefix:
//   slh.signInternal(message, sk)

// Owned SHA-2 hashes + HMAC (FIPS 180-4 / RFC 2104), streaming or one-shot:
final digest = sha256([utf8.encode('hello')]);
final mac = hmac(sha256Hash, keyBytes, [part1, part2]);
```

API conventions shared across every algorithm:

- `keygen([seed])` — deterministic from `seed`, random otherwise.
- Unknown arguments and wrong lengths throw a descriptive error; failure
  modes that standards define as values (implicit rejection, `verify` →
  `false`) are values, never exceptions.
- Secrets are returned as fresh `Uint8List`s; wipe them with `wipe(bytes)`
  when done (best effort — Dart cannot guarantee memory zeroization).

## Platform support

| Runtime | Status |
| --- | --- |
| Flutter — iOS, Android, macOS, Windows, Linux | ✅ pure Dart, no FFI |
| Flutter — Web | ✅ compiles with dart2js/ddc |
| Dart VM ≥ 3.4 (server, CLI) | ✅ |

Randomness comes from `Random.secure()`; hashing is owned pure-Dart code —
no platform channels, no native libraries, nothing to link.

## Performance expectations

Pure Dart, no FFI — so expect these orders of magnitude on a modern laptop:
ML-KEM and ML-DSA operations run in milliseconds and are comfortable for
interactive use; SLH-DSA's fast (`f`) variants take seconds per signature,
and the small (`s`) variants take minutes — by design, SLH-DSA performs tens
of thousands of hash operations per signature. Verification is always faster
than signing. AOT-compiled Flutter builds are typically faster than JIT; if
you need native-lib speed for SLH-DSA today, wait for a FFI-accelerated
build; correctness comes first here.

## Validation regime

Every algorithm ships only after:

1. Official NIST vectors pass 100% (ACVP for ML-KEM/ML-DSA/SLH-DSA, CAVP
   hashes — including bit-level KATs through the raw sponge).
2. ≥100 fresh-entropy roundtrip iterations per parameter set.
3. Adversarial inputs (bit flips, truncation, wrong lengths) never crash and
   pair identically with the TypeScript twin (same implicit-rejection secret
   for the same corrupted ciphertext).
4. Cross-language fixtures: every operation byte-identical in Dart and
   TypeScript, asserted live and via committed golden vectors.
5. A seeded, reproducible differential fuzz over malformed inputs
   (reproducible seeds, run pre-publish and weekly in CI).

The suite runs with randomized test ordering and a CI gate re-runs the full
suite before any publish.

## Security considerations

- **Not constant-time.** Dart's JIT, GC, and heap layout make timing
  side-channel resistance impossible to promise here. Do not use this
  package to protect secrets from an attacker who can measure timings on
  the same machine (e.g. shared hosting).
- **Not independently audited.** The implementation is derived from the
  audited MIT-licensed [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum)
  (portions derived from noble-post-quantum, Copyright (c) 2024 Paul Miller)
  and pinned against official test vectors, but no third-party audit of this
  port exists.
- This package implements the algorithms; it does not decide *when*
  post-quantum is right for you. For hybrid TLS-style deployments, prefer
  the provided hybrid KEMs so classical security remains even if a PQC
  scheme is later weakened.

See [SECURITY.md](https://github.com/scmwinlinaung/post-quantum-cryptography/blob/main/SECURITY.md)
for the full policy.

## Playground

Try every algorithm in the browser — keys, encapsulation, signatures — no
install needed: **[Post-Quantum Playground](https://scmwinlinaung.github.io/post-quantum-cryptography/)**
(runs entirely client-side; nothing you generate ever leaves the tab).

## Buy me a coffee

If this package has been helpful to you, please kindly consider supporting its
development by buying me a coffee — it would truly mean a lot! You can send
$10 via **Binance Pay** by scanning the QR code below with the Binance app.
Thank you very much for your kind support! 🙏

![Binance Pay QR — scan with the Binance app to send $10](https://raw.githubusercontent.com/scmwinlinaung/post-quantum-cryptography/main/assets/binance-coffee-qr.jpg)

## License

MIT.
