# post_quantum_cryptography

Pure-Dart post-quantum cryptography. No dependencies, works in Flutter and
the Dart VM, with an identical API and byte-identical outputs to its
TypeScript twin [`@winlinaung/post-quantum`](https://www.npmjs.com/package/@winlinaung/post-quantum)
— so the two packages can be validated against each other.

## Algorithms

| Family | Algorithms | Standard |
| --- | --- | --- |
| KEM | ML-KEM-512 / 768 / 1024 | FIPS 203 |
| KEM | ML-KEM-768 + X25519 (X-Wing) | X-Wing draft |
| KEM | ML-KEM-768 + P-256, ML-KEM-1024 + P-384 | CG draft |
| Signature | ML-DSA-44 / 65 / 87 | FIPS 204 |
| Signature | SLH-DSA-SHA2/SHAKE-128f/128s/192f/192s/256f/256s | FIPS 205 |
| Signature | Falcon-512 / 1024 (+ padded) | Falcon round 3 |
| Hash | SHA3-256/384/512, SHAKE128/256 | FIPS 202 |
| Hash | SHA-256 / SHA-512 / HMAC | FIPS 180-4 / RFC 2104 |

HQC is intentionally out of scope (draft spec, no settled standard).

Status by phase — all rows become available as they pass their complete
validation regime (official NIST ACVP/CAVP vectors, adversarial tests, and
byte-for-byte cross-language checks):

- **v0.1.0**: ML-KEM (all sets), ML-DSA (all sets), X25519, X-Wing, SHA-3/SHAKE
- **v0.2.0**: SLH-DSA (all 12 variants) + SHA-256/SHA-512/HMAC ← this release
- **v0.3.0**: Falcon
- **v0.4.0**: P-256/P-384 curve-growing hybrids

## Installation

```yaml
dependencies:
  post_quantum_cryptography: ^0.2.0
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

## Validation regime

Every algorithm ships only after:

1. Official NIST vectors pass 100% (ACVP for ML-KEM/ML-DSA/SLH-DSA, CAVP
   hashes, plus Wycheproof adversarial groups).
2. ≥100 fresh-entropy roundtrip iterations per parameter set.
3. Adversarial inputs (bit flips, truncation, wrong lengths) never crash and
   pair identically with the TypeScript twin (same implicit-rejection secret
   for the same corrupted ciphertext).
4. Cross-language fixtures: every operation byte-identical in Dart and
   TypeScript, asserted live and via committed golden vectors.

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
