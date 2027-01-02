# post_quantum_cryptography

[![pub.dev version](https://img.shields.io/pub/v/post_quantum_cryptography)](https://pub.dev/packages/post_quantum_cryptography)
[![pub points](https://img.shields.io/pub/points/post_quantum_cryptography)](https://pub.dev/packages/post_quantum_cryptography/score)
[![CI](https://github.com/scmwinlinaung/post-quantum-cryptography/actions/workflows/ci.yml/badge.svg)](https://github.com/scmwinlinaung/post-quantum-cryptography/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/scmwinlinaung/post-quantum-cryptography/blob/main/LICENSE)
[![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](https://github.com/scmwinlinaung/post-quantum-cryptography/tree/main/packages/post_quantum_cryptography)

![Interactive post-quantum playground: ML-KEM-768 keygen → encapsulate → decapsulate with secrets matching, tampered ciphertext rejected implicitly, then ML-DSA-65 sign → verify valid, tampered signature rejected](https://raw.githubusercontent.com/scmwinlinaung/post-quantum-cryptography/main/docs/pqc-playground.gif)

*The web playground running the whole story live — key encapsulation with
implicit rejection and ML-DSA signatures with tamper detection. It auto-plays
at the [deployed playground](https://scmwinlinaung.github.io/post-quantum-cryptography/#demo)
or via the ▶ button. This package is the Dart twin running the same math.*

## Why post-quantum?

A quantum computer running Shor's algorithm breaks RSA and every elliptic-curve
scheme behind today's TLS. Such machines don't exist yet — but encrypted
traffic recorded today can be stored and decrypted once they do ("harvest now,
decrypt later"). This is no longer only a research concern: **NIST IR 8547**
(final, October 2026) sets the migration timeline — quantum-vulnerable
classical algorithms (RSA, ECDSA, EdDSA, ECDH) are **deprecated after 2030**
and **disallowed after 2035**. NIST finalized the first post-quantum standards
in August 2024: **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** and **FIPS 205
(SLH-DSA)**. Falcon — selected alongside them and on track to become **FN-DSA
(FIPS 206)** once that standard is final — is included here in its round-3
form. This package implements those schemes — plus the X-Wing and CG hybrid
KEMs — in
pure Dart, with byte-identical outputs to its TypeScript
twin [`@winlinaung/post-quantum`](https://www.npmjs.com/package/@winlinaung/post-quantum)
so the two implementations can be validated against each other.

## Highlights

- **Zero dependencies — and they have never existed.** Every algorithm,
  including SHA-3/SHAKE, SHA-2/HMAC and X25519, is implemented in pure Dart
  inside this package and pinned against official NIST vectors. Nothing
  extra to vet in `pubspec.lock`, nothing to link, no version conflicts.
- **Two languages, one byte-exact contract.** The TypeScript twin
  [`@winlinaung/post-quantum`](https://www.npmjs.com/package/@winlinaung/post-quantum)
  produces byte-identical keys, ciphertexts and signatures — the same seeds
  give the same keys on your server and in your Flutter app, asserted by CI
  on every push, not by hope. Bring-your-own-protocol works across
  platforms: sign on Dart VM, verify in Node, or the reverse.
- **Pure Dart, no FFI.** No platform channels, no native libraries, nothing
  to compile per-platform — the same code runs on iOS, Android, macOS,
  Windows, Linux, and Flutter Web (dart2js/ddc).
- **RFC 9180 HPKE + a post-quantum one-call box.** Full HPKE over X25519
  DHKEM (all four modes, AES-128/256-GCM + ChaCha20-Poly1305 + Export-Only),
  the **draft-ietf-hpke-pq** PQ suites (ML-KEM 512/768/1024, the CG hybrids,
  MLKEM768-X25519, DHKEM P-256/P-384/X25519, SHAKE/TurboSHAKE KDFs), and
  `hpkeBoxSeal` — one-call post-quantum authenticated encryption
  (ML-KEM-768+X25519 → AES-256-GCM) that no other pure-Dart package offers.
- **Deep validation, published.** Official ACVP/CAVP vectors for the FIPS
  schemes. For Falcon, three independent oracle families — the official
  round-3 KATs (200 cases) through a pure-Dart port of the submission's own
  AES256-CTR DRBG, PQClean's padded NISTKATs, and Algorand's
  deterministic-Falcon KATs — plus float tables bit-checked against the
  reference implementation's `fpr.h`/`fpr.c`, sha256-pinned to the NIST
  round-3 archive.
- **A fail-safe API contract.** Unknown arguments throw; wrong lengths throw
  before any cryptography runs; failure modes the standards define as
  *values* are values (`verify` → `false`, implicit rejection) — see the
  [failure-mode table](#failure-modes).
- **Introspectable registry.** The `algorithms` list documents all 28 rows —
  names, families, key/signature lengths, standards — byte-identical in the
  TypeScript twin, handy for protocol framing and size budgeting.
- **Try everything in the browser first.** The
  [playground](https://scmwinlinaung.github.io/post-quantum-cryptography/)
  runs the same algorithms client-side — keys, encapsulation, signatures,
  tamper detection — no install needed.

## Contents

- [Why post-quantum?](#why-post-quantum)
- [Highlights](#highlights)
- [Algorithms](#algorithms)
- [Key & artifact sizes](#key--artifact-sizes)
- [Installation](#installation)
- [Usage](#usage)
- [API reference](#api-reference)
- [Failure modes](#failure-modes)
- [Working with the TypeScript twin](#working-with-the-typescript-twin)
- [Platform support](#platform-support)
- [Performance expectations](#performance-expectations)
- [Validation regime](#validation-regime)
- [Security considerations](#security-considerations)
- [FAQ](#faq)
- [Playground](#playground)

## Algorithms

Pure-Dart post-quantum cryptography. No dependencies, works in Flutter and
the Dart VM.

| Family | Algorithms | Standard |
| --- | --- | --- |
| KEM | ML-KEM-512 / 768 / 1024 | FIPS 203 |
| KEM | ML-KEM-768 + X25519 (X-Wing) | X-Wing draft |
| KEM | ML-KEM-768 + P-256, ML-KEM-1024 + P-384 | CG draft (draft-irtf-cfrg-concrete-hybrid-kems) |
| Signature | ML-DSA-44 / 65 / 87 | FIPS 204 |
| Signature | SLH-DSA-SHA2/SHAKE-128f/128s/192f/192s/256f/256s | FIPS 205 |
| Signature | Falcon-512 / 1024 (+ padded variants) | Falcon round 3 (FN-DSA pending FIPS 206) |
| Hash | SHA3-256/384/512, SHAKE128/256 | FIPS 202 |
| Hash | SHA-256 / SHA-384 / SHA-512 / HMAC | FIPS 180-4 / RFC 2104 |
| HPKE | DHKEM(X25519, HKDF-SHA256) — all 4 modes (base / PSK / auth / auth-PSK), AES-128/256-GCM + ChaCha20-Poly1305 + Export-Only AEAD | RFC 9180 |
| HPKE (PQ) | draft suites: ML-KEM-512/768/1024, MLKEM768-P256, MLKEM1024-P384, MLKEM768-X25519, DHKEM P-256/P-384/X25519 × HKDF-SHA2 + SHAKE/TurboSHAKE KDFs (base + PSK modes) | draft-ietf-hpke-pq-05 |
| AEAD box | `hpkeBoxSeal` — one-call PQ authenticated encryption: MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM | package convention over draft-ietf-hpke-pq-05 |
| AEAD / KDF primitives | AES-GCM (128/192/256-bit keys), ChaCha20, Poly1305, ChaCha20-Poly1305, HKDF | SP 800-38D / RFC 8439 / RFC 5869 |
| Key encoding | ML-DSA COSE_Key (RFC 9964); ML-KEM / ML-DSA SPKI, PKCS#8, PEM (RFC 9935 / RFC 9881 / RFC 7468) | RFC 9052 / 9935 / 9881 |

HQC (selected by NIST in March 2025 as a code-based backup KEM) lands once
its draft standard and official ACVP vectors are settled — implementing
against a moving spec would be guesswork.

Status by phase — all rows become available as they pass their complete
validation regime (official NIST ACVP/CAVP vectors, adversarial tests, and
byte-for-byte cross-language checks):

- **v0.1.0**: ML-KEM (all sets), ML-DSA (all sets), X25519, X-Wing, SHA-3/SHAKE
- **v0.2.0**: SLH-DSA (all 12 variants) + SHA-256/SHA-512/HMAC
- **v0.3.0**: Falcon-512/1024 + padded (round 3)
- **v0.4.0**: P-256/P-384 curve-growing hybrids (MLKEM768-P256, MLKEM1024-P384)
- **v0.5.0**: key encodings — ML-DSA COSE_Key (RFC 9964) and ML-KEM / ML-DSA X.509 SPKI + PKCS#8 + PEM (RFC 9935 / RFC 9881), RFC Appendix C example vectors as the oracle
- **v0.6.0**: HPKE (RFC 9180), draft-ietf-hpke-pq-05 PQ suites, the
  KEM-DEM box, and the symmetric primitives they need (HKDF, AES-GCM,
  ChaCha20, Poly1305, ChaCha20-Poly1305)
- **v0.6.1**: interactive PQ KEM-DEM Box / RFC 9180 HPKE and X.509/PEM/COSE_Key
  tabs in both web & Flutter demos, TS + Dart benchmark harnesses with
  published ops/sec numbers, and pub.dev workflow tag-race hardening
- **later** *(planned)*: per-family npm subpath exports, composite/hybrid
  signatures, HashML-DSA (FIPS 204 §5.4 pre-hash), externalMu, FN-DSA (FIPS
  206, when final), HQC; the draft HPKE suites track draft-ietf-hpke-pq to RFC
  status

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
| MLKEM768-P256 (ML-KEM-768 + P-256) | 1,249 | 32 | 1,153 | 32 |
| MLKEM1024-P384 (ML-KEM-1024 + P-384) | 1,665 | 32 | 1,665 | 32 |
| X25519 *(classical, for contrast)* | 32 | 32 | — | 32 |
| P-256 *(classical ECDH, for contrast + HPKE DHKEM)* | 65 | 32 | — | 32 |
| P-384 *(classical ECDH, for contrast + HPKE DHKEM)* | 97 | 48 | — | 48 |

**HPKE KEMs** (RFC 9180 + draft-ietf-hpke-pq-05) — `nPk` / `nSk` / `nEnc` /
`nRandom` in bytes. The draft KEMs take explicit encapsulation randomness
(`nRandom`) instead of an entropy seed; hybrid secret keys are 32-byte root
seeds, ML-KEM secret keys are the standard 64-byte seed, DHKEM secret keys
are the big-endian scalar.

| KEM | id | Public key | Secret key | Encapsulation | Randomness |
| --- | ---: | ---: | ---: | ---: | ---: |
| DHKEM(X25519, HKDF-SHA256) *(RFC 9180)* | 0x0020 | 32 | 32 | 32 | 32 |
| DHKEM(P-256, HKDF-SHA256) *(draft)* | 0x0010 | 65 | 32 | 65 | 32 |
| DHKEM(P-384, HKDF-SHA512) *(draft)* | 0x0011 | 97 | 48 | 97 | 48 |
| ML-KEM-512 *(draft)* | 0x0040 | 800 | 64 | 768 | 32 |
| ML-KEM-768 *(draft)* | 0x0041 | 1,184 | 64 | 1,088 | 32 |
| ML-KEM-1024 *(draft)* | 0x0042 | 1,568 | 64 | 1,568 | 32 |
| MLKEM768-P256 *(draft)* | 0x0050 | 1,249 | 32 | 1,153 | 160 |
| MLKEM1024-P384 *(draft)* | 0x0051 | 1,665 | 32 | 1,665 | 80 |
| MLKEM768-X25519 *(draft)* | 0x647a | 1,216 | 32 | 1,120 | 64 |

**HPKE AEADs** — key / nonce / tag lengths (`Nk` / `Nn` / `Nt`) in bytes:

| AEAD | id | Key | Nonce | Tag |
| --- | ---: | ---: | ---: | ---: |
| AES-128-GCM | 0x0001 | 16 | 12 | 16 |
| AES-256-GCM | 0x0002 | 32 | 12 | 16 |
| ChaCha20-Poly1305 | 0x0003 | 32 | 12 | 16 |
| Export-Only | 0xffff | — | — | — (exporter interface only) |

**The KEM-DEM box** uses the frozen suite MLKEM768-X25519 (0x647a) +
HKDF-SHA256 (0x0001) + AES-256-GCM (0x0002) in base mode: recipient
"public key" 1,216 B, secret key a 32-byte root seed, per-message overhead
1,120 B (`enc`) + 16 B (tag), and the packed blob adds 1 version byte:
`0x01 ‖ enc ‖ ciphertext ‖ tag`.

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
| Falcon-512 | 897 | 1,281 | 666 |
| Falcon-1024 | 1,793 | 2,305 | 1,280 |
| Ed25519 *(classical, for contrast)* | 32 | 32 | 64 |

Falcon's signature column is the parameter-set maximum. Compact
(`falcon512`/`falcon1024`) signatures are **variable-length** — typically
~650/1,270 bytes, never exceeding 666/1,280 — while the padded variants
(`falcon512Padded`/`falcon1024Padded`) always return exactly 666/1,280 bytes
and reject wrong-length signatures on verify.

**Compact or padded Falcon?** Compact saves ~2–10 bytes per signature on
average; padded gives you a fixed length for size-accounting, buffers, and
protocols that need predictable framing. Keys are identical either way — you
can switch per signature without regenerating keys.

## Installation

```yaml
dependencies:
  post_quantum_cryptography: ^0.6.0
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

// Signatures (Falcon round 3 — lattice, compact signatures). Four parameter
// sets: falcon512, falcon1024 (compact, variable-length signatures) and
// falcon512Padded, falcon1024Padded (fixed 666/1280-byte signatures).
final falcon = falcon512;
final fKeys = falcon.keygen(); // optional 48-byte seed
final fSig = falcon.sign(message, fKeys.secretKey); // hedged by default
// Deterministic Falcon (Algorand-compatible derivation):
//   falcon.sign(message, sk, extraEntropy: false)
// Fixed sampler randomness (e.g. to reproduce official KAT signatures):
//   falcon.sign(message, sk, random: (n) => bytes)
final fOk = falcon.verify(fSig, message, fKeys.publicKey); // true
final fSealed = falcon.seal(message, fKeys.secretKey); // sig‖msg
final fMsg = falcon.open(fSealed, fKeys.publicKey); // message

// Owned SHA-2 hashes + HMAC (FIPS 180-4 / RFC 2104), streaming or one-shot:
final digest = sha256([utf8.encode('hello')]);
final mac = hmac(sha256, keyBytes, [part1, part2]);

// Key encodings (RFC 9964 / RFC 9935 / RFC 9881) — byte-exact with the
// RFC Appendix C examples and the TypeScript twin:
final dsaKeys = mlDsa44.keygen();
final spkiPem = pemEncode('PUBLIC KEY', mlDsaToSpki(mlDsa44, dsaKeys.publicKey));
final pkcs8 = mlDsaToPkcs8(mlDsa44, seed: dsaKeys.secretKey.sublist(0, 32)); // Pkcs8Form.seed (default)
final back = mlDsaFromPkcs8(mlDsa44, pkcs8); // DecodedPrivateKey{form, seed, expandedKey, publicKey}
final cose = mlDsaToCoseKey(mlDsa44, dsaKeys.publicKey, dsaKeys.secretKey.sublist(0, 32));

// HPKE (RFC 9180) — one-shot or multi-message with running sequence numbers.
final bob = deriveKeyPair(randomBytes(32)); // X25519 DHKEM keypair (§7.1.3)
final sealed = hpkeSeal(
    const HpkeParams(kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes256Gcm,
        info: asciiBytes('my app')),
    bob.publicKey, plaintext, aad);
final opened = hpkeOpen(
    const HpkeParams(kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes256Gcm,
        info: asciiBytes('my app')),
    sealed.enc, bob.secretKey, sealed.ciphertext, sealed.tag, aad);
// Multi-message: newSenderContext / newReceiverContext advance a sequence
// nonce per seal()/open(); contexts also expose exportSecret() (RFC 9180 §5.3).

// The KEM-DEM box — one-call post-quantum authenticated encryption
// (ML-KEM-768+X25519 → HKDF-SHA256 → AES-256-GCM, fresh randomness always).
final boxKeys = hpkeBoxKeyPair(seed32); // 32-byte root seed
final sealedBox = hpkeBoxSeal(boxKeys.publicKey, plaintext, aad); // {enc, ciphertext, tag}
final openedBox = hpkeBoxOpen(sealedBox.enc, boxKeys.secretKey,
    sealedBox.ciphertext, sealedBox.tag, aad);
final blob = hpkeBoxPack(sealedBox);     // 0x01‖enc‖ct‖tag wire format
final msg2 = hpkeBoxUnpack(blob, boxKeys.secretKey, aad);
// Tampering (enc, ciphertext, tag, or aad mismatch) throws ArgumentError with
// a `box:` prefix — the box is for application payloads, so attacker input
// is an error, not a value.

// draft-ietf-hpke-pq — PQ and hybrid KEMs with SHAKE/TurboSHAKE KDFs.
final pqSealed = draftHpkeSeal(
    DraftHpkeParams(kemId: draftKemMlkem768P256, kdfId: draftKdfShake128, aeadId: aeadAes256Gcm),
    pqPk, pqPlaintext); // randomness optional, nRandom bytes
final pqBack = draftHpkeOpen(params, pqSealed.enc, pqSkSeed,
    pqSealed.ciphertext, pqSealed.tag);
```

API conventions shared across every algorithm:

- `keygen([seed])` — deterministic from `seed`, random otherwise.
- Unknown arguments and wrong lengths throw a descriptive error; failure
  modes that standards define as values (implicit rejection, `verify` →
  `false`) are values, never exceptions.
- Falcon has no `context` parameter: its standard hash H(nonce‖pk‖msg) has
  no context input, and adding one would break interoperability — the API
  shape rejects it rather than silently ignoring it.
- Secrets are returned as fresh `Uint8List`s; wipe them with `wipe(bytes)`
  when done (best effort — Dart cannot guarantee memory zeroization).

## API reference

Every algorithm object exposes the same small surface. Lengths in bytes come
from the `algorithms` registry list.

**KEMs** (`mlKem512`, `mlKem768`, `mlKem1024`, `mlKem768X25519`,
`mlKem768P256`, `mlKem1024P384`):

| Method | Input | Output |
| --- | --- | --- |
| `keygen([seed])` | 64 B seed (hybrids: 32 B) | `KemKeyPair` (`publicKey`, `secretKey`) |
| `getPublicKey(sk)` | secret key | public key |
| `encapsulate(pk, [msg])` | public key, optional entropy seed (32 B ML-KEM; 64 B X-Wing; 160/80 B CG hybrids) | `EncapResult` (`cipherText`, `sharedSecret`) |
| `decapsulate(ct, sk)` | ciphertext + secret key | shared secret (never throws on a tampered ML-KEM half) |

**Signature algorithms** (`mlDsa44/65/87`, `slhDsa*` ×12, `falcon*` ×4):

| Method | Input | Output |
| --- | --- | --- |
| `keygen([seed])` | 32 B (ML-DSA), 48 B (SLH-DSA, Falcon) | `SigKeyPair` (`publicKey`, `secretKey`) |
| `getPublicKey(sk)` | secret key | public key |
| `sign(msg, sk, {extraEntropy, random})` | message + secret key | signature (hedged by default) |
| `verify(sig, msg, pk)` | signature + message + public key | `bool` |
| `.seal(msg, sk)` / `.open(container, pk)` | Falcon attached containers | `sig‖msg` / message |
| `.signInternal(msg, sk, …)` | SLH-DSA only — FIPS 205 §9.3 raw interface | signature |
| `.signatureLength` | — | padded: exact length; compact: parameter-set maximum |

Signing options, identical across all three families:

| Option | Meaning |
| --- | --- |
| *(omitted / `null`)* | hedged — fresh randomness mixed with the key (recommended default) |
| `extraEntropy: false` | deterministic — FIPS 204 Appendix A / FIPS 205 opt_rand = PK.seed / Falcon's documented derivation |
| `extraEntropy: bytes` | fixed randomness — exactly `signRand` bytes (48 for Falcon), for KAT reproduction |
| `random: (n) => bytes` | randomness source hook — the only injection point for the KAT DRBG |
| `context: bytes` | ML-DSA / SLH-DSA only, ≤ 255 B; **rejected** on Falcon (no context input in its hash) |

**Hashes** (top-level functions): `sha256`, `sha512`, `hmac` (streaming or
one-shot); `sha3_256/384/512`, `shake128`, `shake256` (raw sponge).
**Utilities**: `randomBytes`, `wipe`, `bytesEqual`, `concatBytes`, `xorBytes`,
`bytesToHex`, `hexToBytes`, and the `algorithms` registry (28 rows: names,
families, lengths, standards — identical in the TypeScript twin).

**Key encodings** (top-level functions): `mlDsaToCoseKey` / `mlDsaFromCoseKey`
— RFC 9964 AKP COSE_Key for ML-DSA, canonical CBOR only; `mlKemToSpki` /
`mlKemFromSpki` and `mlDsaToSpki` / `mlDsaFromSpki` — RFC 9935 / RFC 9881
SubjectPublicKeyInfo; `mlKemToPkcs8` / `mlKemFromPkcs8` and `mlDsaToPkcs8` /
`mlDsaFromPkcs8` — OneAsymmetricKey private keys in the RFC's three CHOICE
forms (`seed` / `expanded` / `both`, seed RECOMMENDED) with the §8.2
seed↔expandedKey consistency check always enforced; `pemEncode` / `pemDecode`
(RFC 7468 armor) and `base64EncodePq` / `base64DecodePq` (strict RFC 4648,
rejects non-canonical padding and trailing bits).

### HPKE (RFC 9180)

Suite consts: `kemDhX25519` (0x0020), `kdfHkdfSha256/384/512` (1/2/3),
`aeadAes128Gcm` (1) / `aeadAes256Gcm` (2) / `aeadChaCha20Poly1305` (3) /
`aeadExportOnly` (0xffff), `modeBase/psk/auth/authPsk` (0–3). Both sides
construct their contexts from one `const HpkeParams(kemId:…, kdfId:…,
aeadId:…, mode:…, info:…, psk:…, pskId:…, skSm:…, pkSm:…)`.

| Function | Signature | Notes |
| --- | --- | --- |
| `hpkeSeal(params, pkRm, pt, [aad])` | → `HpkeSealed` (`enc`, `ciphertext`, `tag`) | one-shot §5.1.1; fresh ephemeral |
| `hpkeOpen(params, enc, skRm, ct, tag, [aad, pkSm])` | → plaintext | throws on tamper |
| `newSenderContext(params, pkRm, [skEm, skSm])` | → `SenderSession` (`enc`, `context`) | multi-message, sequence nonces |
| `newReceiverContext(params, enc, skRm, [pkSm])` | → `ReceiverContext` | matching receiver |
| `deriveKeyPair(ikm)` | → key pair | §7.1.3 deterministic X25519 keys |
| `context.seal(pt, [aad])` / `context.open(ct, tag, [aad])` | | running sequence numbers |
| `context.exportSecret(exporterContext, length)` | | §5.3, all AEADs incl. Export-Only |

### draft-ietf-hpke-pq

Suite consts: `draftKemMlKem512/768/1024` (0x0040–42),
`draftKemMlkem768P256` (0x0050), `draftKemMlkem1024P384` (0x0051),
`draftKemMlkem768X25519` (0x647a), `draftKemDhP256/P384/X25519`
(0x0010/11/20, X448 not implemented); `draftKdfHkdfSha256/384/512` (1–3),
`draftKdfShake128/256` (0x0010/11), `draftKdfTurboShake128/256` (0x0012/13);
`draftModeBase` / `draftModePsk` (auth modes don't exist in the revised
draft interface). `draftSpec` pins the exact draft revision — outputs are
only stable relative to it.

| Function | Signature | Notes |
| --- | --- | --- |
| `draftHpkeSeal(params, pkRm, pt, [aad, randomness])` | → sealed (`enc`, `ciphertext`, `tag`) | one-shot; `randomness` = `nRandom` bytes for determinism |
| `draftHpkeOpen(params, enc, skRm, ct, tag, [aad])` | → plaintext | `skRm` = serialized key (ML-KEM 64-B seed, hybrids 32-B root seed, DH scalar) |
| `draftNewSenderContext(params, pkRm, [randomness])` / `draftNewReceiverContext(params, enc, skRm)` | → sessions | multi-message |
| `draftDeriveKeyPair(kemId, ikm)` | → key pair | draft §DeriveKeyPair |
| `context.exportSecret(exporterContext, length)` | | exporter interface |

### The KEM-DEM box

Frozen suite: `hpkeBoxKemId` 0x647a, `hpkeBoxKdfId` 0x0001,
`hpkeBoxAeadId` 0x0002, `hpkeBoxMode` base, format `hpkeBoxId` 1
(`0x01‖enc‖ct‖tag`); `hpkeBoxSpec` = `draftSpec`.

| Function | Signature | Notes |
| --- | --- | --- |
| `hpkeBoxKeyPair(seed)` | 32-B root seed → key pair | deterministic |
| `hpkeBoxSeal(pkRm, pt, [aad])` | → `{enc, ciphertext, tag}` record | **fresh randomness always** — no randomness parameter, so the ephemeral-reuse footgun cannot exist |
| `hpkeBoxOpen(enc, skRm, ct, tag, [aad])` | → plaintext | throws `box: …` on any tamper |
| `hpkeBoxPack(sealed)` / `hpkeBoxUnpack(blob, skRm, [aad])` | ↔ `0x01‖enc‖ct‖tag` blob | version byte checked strictly |
| `hpkeBoxEqual(a, b)` | equality helper | |

### Symmetric primitives

- `hkdfExtract(hashFn, salt, ikm)` / `hkdfExpand(hashFn, prk, info, length)`
  (RFC 5869).
- `aesGcmSeal(key, nonce, pt, [aad])` / `aesGcmOpen(key, nonce, ct, tag,
  [aad])` — 16/24/32-byte keys, 96-bit IV, 128-bit tag (SP 800-38D);
  GHASH is an owned implementation reduced to the FIPS 197-validated AES
  block core.
- `chacha20poly1305Seal(key, nonce, pt, [aad])` / `chacha20poly1305Open(...)`
  (RFC 8439 §2.8); `chacha20(key, counter, nonce, data)` and
  `chacha20Block(key, counter, nonce)` (§2.3); `poly1305(key, msg)` (§2.5).
- `aesEncryptBlock(key, block)` — raw forward cipher (FIPS 197), 16/24/32-byte keys.

## Failure modes

Security-sensitive APIs must fail predictably. The contract, enforced by the
test suites:

| Situation | Behavior |
| --- | --- |
| Tampered / truncated / garbage compact Falcon signature | `verify` returns `false` — never throws |
| Padded Falcon signature with wrong length | throws (length is a protocol invariant — this is caller misuse, not attacker input) |
| Tampered ML-KEM ciphertext | **never throws** — returns an implicit-rejection secret (FIPS 203 CCA security) |
| Tampered ML-DSA / SLH-DSA / Falcon signature | `verify` returns `false` |
| Tampered HPKE / draft ciphertext, tag, or `enc` (any mode) | `open` throws ArgumentError — RFC 9180 AEAD decryption fails closed, and the box composes the same |
| Tampered box blob (any byte of `0x01‖enc‖ct‖tag`, wrong aad, wrong key) | throws `box: …` before returning anything |
| Wrong box blob version byte or truncated blob | throws (framing is caller-checkable, not attacker-decidable) |
| `hpkeBoxSeal` randomness reuse | impossible by construction — the box takes no randomness parameter, so every seal gets a fresh ephemeral |
| Wrong-length key, seed, or `extraEntropy` | throws before any cryptography happens |
| Unknown or extra argument | throws — options can never silently change security behavior |
| `context` on Falcon | rejected by the API shape — the scheme has no context input; silently accepting one would break interop |
| Invalid `open` container | throws (use detached `verify` when you need a boolean) |

The rule of thumb: **caller bugs throw, attacker inputs are values.**

## Working with the TypeScript twin

The npm twin [`@winlinaung/post-quantum`](https://www.npmjs.com/package/@winlinaung/post-quantum)
implements the same algorithms with the same wire formats and the same
validation regime. Typical pairing: keys generated in Flutter, ciphertexts
and signatures exchanged with a Node/TypeScript backend (or the reverse) —
byte-for-byte.

Name mapping:

| TypeScript (npm) | Dart (this package) |
| --- | --- |
| `ml_kem768` | `mlKem768` |
| `ml_dsa65` | `mlDsa65` |
| `slh_dsa_sha2_128f` | `slhDsaSha2_128f` |
| `falcon512` / `falcon512padded` | `falcon512` / `falcon512Padded` |
| `ml_kem768_x25519` | `mlKem768X25519` |
| `ml_kem768_p256` | `mlKem768P256` |
| `ml_kem1024_p384` | `mlKem1024P384` |
| `x25519` | `x25519` |
| `.attached.seal(msg, sk)` / `.attached.open(ct, pk)` | `.seal(msg, sk)` / `.open(ct, pk)` |
| `sign(msg, sk, { extraEntropy })` | `sign(msg, sk, extraEntropy: …)` |
| `sha256(bytes)` / `hmac(sha256, k, parts)` | `sha256([bytes])` / `hmac(sha256, k, [parts])` |
| `KEM_DH_X25519` / `KDF_HKDF_SHA256` / `AEAD_AES_256_GCM` / `MODE_BASE` | `kemDhX25519` / `kdfHkdfSha256` / `aeadAes256Gcm` / `modeBase` |
| `DRAFT_KEM_MLKEM768_X25519` / `DRAFT_KDF_SHAKE128` / `DRAFT_MODE_BASE` / `DRAFT_SPEC` | `draftKemMlkem768X25519` / `draftKdfShake128` / `draftModeBase` / `draftSpec` |
| `hpkeSeal(params, pkRm, pt, aad?)` | `hpkeSeal(params, pkRm, pt, [aad])` — same name, optional positional |
| `hpkeBoxSeal(pkRm, pt, aad?)` | `hpkeBoxSeal(pkRm, pt, [aad])` — same name; sealed results are object fields in TS, records in Dart |
| `context.export(exporterContext, len)` | `context.exportSecret(exporterContext, length)` |

Key, ciphertext, and signature formats are the spec wire formats on both
sides — validated against the same official NIST / PQClean / Algorand
vectors — so artifacts produced by one side are consumed by the other.

Two interoperability caveats to know (both documented in
[security](#security-considerations)): Falcon **keygen seeds do not
reproduce keys across libraries** (the NTRU-solve is implementation-defined)
— generate Falcon keys where you sign, and share the public key; ML-KEM /
ML-DSA / SLH-DSA seeds *are* standards-defined and reproduce across both
twins. And Falcon deterministic mode is a documented local derivation, not a
cross-library standard — ML-DSA/SLH-DSA deterministic modes are
standards-defined and fully portable.

## Platform support

| Runtime | Status |
| --- | --- |
| Flutter — iOS, Android, macOS, Windows, Linux | ✅ pure Dart, no FFI |
| Flutter — Web | ✅ compiles with dart2js/ddc |
| Dart VM ≥ 3.4 (server, CLI) | ✅ |

Randomness comes from `Random.secure()`; hashing is owned pure-Dart code —
no platform channels, no native libraries, nothing to link.

## Performance expectations

Pure Dart, no FFI — ML-KEM, ML-DSA, hybrid KEMs, Falcon signing/verification,
and HPKE/box operations run in low milliseconds on the Dart VM and AOT-compiled
Flutter builds. Verification is always faster than signing, and SLH-DSA's
small (`s`) variants take minutes by design. Raw throughput is not the design
goal — correctness and auditability are — but pure Dart's 64-bit integers keep
lattice and Keccak paths fast even without native bindings.

Measured median throughput on Apple M1, Dart SDK 3.13.5 VM
(`dart --packages=packages/post_quantum_cryptography/.dart_tool/package_config.json scripts/bench-dart.dart`,
5 rounds × 700 ms per operation — reproduce locally on your hardware):

| Operation | ops/s | approx. ms/op |
| --- | ---: | ---: |
| `sha3_256` (1,024 B) | 32,972 | 0.030 ms |
| `sha256` (1,024 B) | 105,488 | 0.009 ms |
| `sha512` (1,024 B) | 202,268 | 0.005 ms |
| ML-KEM-768 `keygen` / `encapsulate` / `decapsulate` | 3,357 / 2,719 / 2,355 | 0.30 / 0.37 / 0.42 ms |
| X-Wing (ML-KEM-768 + X25519) `keygen` / `encap` / `decap` | 780 / 427 / 366 | 1.28 / 2.34 / 2.74 ms |
| MLKEM768-P256 `keygen` / `encap` / `decap` | 768 / 429 / 370 | 1.30 / 2.33 / 2.71 ms |
| MLKEM1024-P384 `keygen` / `encap` / `decap` | 340 / 170 / 156 | 2.94 / 5.90 / 6.43 ms |
| ML-DSA-65 `keygen` / `sign` / `verify` | 910 / 240 / 872 | 1.10 / 4.17 / 1.15 ms |
| SLH-DSA-SHA2-128f `keygen` / `sign` / `verify` | 302 / 12.9 / 219 | 3.32 / 77.5 / 4.57 ms |
| Falcon-512 `keygen` / `sign` / `verify` | 11.4 / 815 / 5,534 | 87.7 / 1.23 / 0.18 ms |
| RFC 9180 HPKE X25519 + AES-128-GCM `seal` / `open` (1 KiB) | 352 / 375 | 2.84 / 2.67 ms |
| KEM-DEM Box (MLKEM768-X25519 + AES-256-GCM) `seal` / `open` (1 KiB) | 313 / 275 | 3.20 / 3.63 ms |

The TypeScript twin (`@winlinaung/post-quantum`) ships an identical harness
(`scripts/bench-ts.mjs`) producing byte-identical keys, ciphertexts,
signatures, HPKE envelopes, box blobs, and X.509/COSE encodings.

## Validation regime

Every algorithm ships only after:

1. Official vectors pass 100%: ACVP for ML-KEM/ML-DSA/SLH-DSA, CAVP hashes
   (including bit-level KATs through the raw sponge), and for Falcon the
   official round-3 known-answer tests (100+100 keygen/sign byte-exact via a
   port of the submission's AES256-CTR DRBG), PQClean's padded NISTKATs
   (exercising the padded resampling path), and Algorand's
   Deterministic-Falcon KATs (32+16) — every Falcon constant additionally
   machine-checked against the reference implementation's float core
   (`fpr.h`/`fpr.c`, sha256-pinned to the NIST round-3 archive). The CG
   hybrids pass the **official draft Appendix-A vectors** (10 cases per
   instance, keygen/encapsulate/decapsulate byte-exact), and their
   P-256/P-384 core passes **Google Project Wycheproof's ECDH suites**
   (330+771 valid cases reproduced, all invalid and edge cases rejected) —
   the OpenSSL differential lives in the TypeScript suite, and the Dart side
   is pinned to it byte-for-byte by the live cross-check. The HPKE stack
   passes the **official RFC 9180 Appendix A suites** (A.1–A.7, all 4 modes
   per suite, setup + per-sequence encryptions + exports, byte-exact), the
   **official draft-ietf-hpke-pq test vectors** (13 suites from the draft
   authors' hpkewg/hpke-pq repo, 10 encryptions + 5 exports each; the X448
   row is vendored but marked non-replayable), **RFC 5869 §A** HKDF,
   **RFC 8439** (block function, cipher with a keystream⊕plaintext identity
   check, Poly1305, and the §2.8.2 AEAD vector), **FIPS 197 C.1–C.3** AES
   blocks with OpenSSL-verified differentials, and **Wycheproof's AES-GCM
   and ChaCha20-Poly1305 adversarial suites** (all invalid/edge cases
   rejected). Suite-id parity (RFC + draft + box constants) is
   regex-extracted from both codebases and asserted identical by CI.
2. ≥100 fresh-entropy roundtrip iterations per parameter set.
3. Adversarial inputs (bit flips, truncation, wrong lengths) never crash and
   pair identically with the TypeScript twin (same implicit-rejection secret
   for the same corrupted ciphertext).
4. Cross-language fixtures: every operation byte-identical in Dart and
   TypeScript, asserted live and via committed golden vectors.
5. A seeded, reproducible differential fuzz over malformed inputs
   (reproducible seeds, run pre-publish and weekly in CI).
6. Registry parity: the 28-row algorithm registry is byte-identical across
   both packages, CI-gated.

The suite runs with randomized test ordering and a CI gate re-runs the full
suite before any publish. A weekly job re-fetches the **untrimmed** upstream
ACVP sets and runs the suites against them.

## Security considerations

- **Not constant-time.** Dart's JIT, GC, and heap layout make timing
  side-channel resistance impossible to promise here. Do not use this
  package to protect secrets from an attacker who can measure timings on
  the same machine (e.g. shared hosting).
- **CG hybrids are draft-stage.** `mlKem768P256` / `mlKem1024P384` implement
  draft-irtf-cfrg-concrete-hybrid-kems-03, which is still an Internet-Draft
  (their labels and combiner are stable in the draft, but it has not been
  published as an RFC). The components (ML-KEM, P-256/P-384, SHA-3) are all
  standardized; only the combination is draft-stage.
- **The HPKE PQ suites are draft-stage.** The `draft` module implements
  **draft-ietf-hpke-pq-05** (pinned by the `draftSpec` constant). The draft
  is active HPKE working-group work; its KEM registry ids, KDF interface and
  combiner labels can still change before RFC publication, and ciphertexts
  produced against one revision will not decrypt under another. The RFC
  9180 module, the symmetric primitives and the underlying KEMs (ML-KEM,
  P-256/P-384, X25519, SHA-3/SHAKE) are all fully standardized — only the
  *combination* defined by the draft is. Treat draft-mode traffic as
  non-interoperable-by-default and re-validate against `draftSpec` when the
  draft moves; the KEM-DEM box pins one draft suite for exactly this reason
  (both peers must run this package or an implementation of the same
  revision).
- **HPKE scope notes.** The RFC 9180 module ships the X25519 DHKEM (the
  RFC's default and RECOMMENDED KEM); P-256/P-384/X448 DHKEMs and the PQ
  KEMs live in the draft module, which also implements only base + PSK
  modes because the revised draft interface has no sender-authenticated
  modes. HPKE is not constant-time here (see the first bullet) — the
  X25519/P-256/P-384 scalar paths in particular make no timing promises.
- **Falcon scope honesty.** This is Falcon **round 3** as submitted to NIST
  and validated against the official round-3 known-answer tests — **not**
  the final FN-DSA standard, whose FIPS 206 draft is not yet published.
  Round 3 and FN-DSA are expected to be compatible, but until FIPS 206 is
  final, treat interop with future FN-DSA implementations as expected
  rather than guaranteed. Related: Falcon's keygen is not fully pinned by
  the spec (the NTRU-solve details are implementation-defined), so keys
  generated from a given 48-byte seed here will not reproduce in other
  libraries — the seed→key mapping is a local convention; the *keys
  themselves* and all signatures verify interoperably everywhere. And
  "deterministic" Falcon (`extraEntropy: false`) uses an
  implementation-defined derivation — Falcon, unlike ML-DSA/SLH-DSA, has no
  standard deterministic mode; it is reproducible within this package (and
  its TypeScript twin), byte-pinned against Algorand's
  Deterministic-Falcon KATs, but is not a cross-library standard.
- **Not independently audited.** The implementation is derived from
  [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum)
  (portions derived from noble-post-quantum, Copyright (c) 2024 Paul Miller,
  MIT) and pinned against official test vectors, but no third-party audit of
  this port exists.
- This package implements the algorithms; it does not decide *when*
  post-quantum is right for you. For hybrid TLS-style deployments, prefer
  the provided hybrid KEMs so classical security remains even if a PQC
  scheme is later weakened.

See [SECURITY.md](https://github.com/scmwinlinaung/post-quantum-cryptography/blob/main/SECURITY.md)
for the full policy.

## FAQ

**Is the PQ HPKE interoperable with other libraries today?**
The RFC 9180 module is — it's the standard everyone implements. The draft
suites replay the official draft-ietf-hpke-pq-05 vectors byte-exactly, but
they are draft-stage: another implementation of a *different* draft revision
will not interoperate. `draftSpec` tells you which revision you built
against, and the KEM-DEM box pins one revision explicitly.

**Why doesn't the draft HPKE support auth modes?**
The revised draft interface (single-stage KEMs with explicit encapsulation
randomness) defines no `AuthEncap`, so sender authentication doesn't exist
in it yet — modes 2/3 throw by design. If you need authenticated senders
with a PQ KEM today, authenticate out-of-band (e.g. sign the transcript
with ML-DSA) or use the RFC 9180 module with an auth mode.

**Why does `hpkeBoxSeal` take no randomness?**
Deliberate API design: explicit randomness is how ephemeral-key-reuse bugs
happen. The box always generates fresh encapsulation randomness internally;
if you need deterministic artifacts (tests, reproducible builds), drop to
the draft module's `draftHpkeSeal`, which takes explicit `randomness`.

**Where are the P-521 and X448 HPKE suites?**
X448 appears in the draft's DHKEM table, but there is no X448 anywhere in
this package's dependency tree, so that vector row is vendored but marked
non-replayable. P-521 is not in either HPKE spec's KEM registry — the row
with id 0x0011 is P-384, and the X448 row is kem_id 33.

**Which Falcon variant should I use?**
Compact (`falcon512`/`falcon1024`) if you want the smallest average
signatures; padded (`falcon512Padded`/`falcon1024Padded`) if your protocol
needs fixed-length framing. Keys are identical — you can mix per signature.

**Can I generate Falcon keys from a seed on my server and re-derive them in
the app?**
Across libraries, no — Falcon keygen (the NTRU solve) is
implementation-defined, so the seed→key mapping differs per library (see
[security](#security-considerations)). Generate Falcon keys where you sign
them and share the public key. Within this package and its TypeScript twin,
seeds do reproduce — and ML-KEM/ML-DSA/SLH-DSA seeds are standards-defined
and reproduce across both twins everywhere.

**Hedged or deterministic signing?**
Keep the hedged default in production (it resists fault attacks that
deterministic schemes can be exposed to). Use deterministic mode for
reproducibility, tests, and protocols that require it. For ML-DSA/SLH-DSA the
deterministic mode is defined by FIPS 204/205; for Falcon it is this
package's documented derivation.

**Is it constant-time / audited?**
No and no — honestly stated in
[security](#security-considerations). What you get instead is the deepest
public vector validation we could build, and a small enough codebase (zero
dependencies) to audit yourself.

**When do I have to stop using RSA/ECC?**
NIST IR 8547 (final, Oct 2026): deprecated after 2030, disallowed after
2035 — and "harvest now, decrypt later" means confidential traffic needs
protecting *now*. The hybrid KEMs let you keep classical security while
adding post-quantum.

**Why zero dependencies?**
Every dependency is an extra trust root with its own release cadence and
supply-chain surface — and in Flutter, one more thing to resolve and vet in
`pubspec.lock`. This package has exactly one trust root: the code in this
repo, pinned against official NIST vectors.

**Does it work on Flutter Web?**
Yes — pure Dart compiles with dart2js/ddc; randomness comes from the
platform's secure source on every target. See
[platform support](#platform-support).

**Is FN-DSA (FIPS 206) supported?**
Not yet — the standard isn't final. This package ships Falcon round 3,
which FN-DSA is expected to be compatible with; the update will follow the
final standard.

## Playground

Try every algorithm in the browser — ML-KEM & hybrid KEMs, the one-call PQ
KEM-DEM Box & RFC 9180 HPKE, ML-DSA / SLH-DSA / Falcon signatures, X.509
SPKI/PKCS#8/PEM & COSE_Key encoding inspection, and SHA-3/SHAKE — no install
needed: **[Post-Quantum Playground](https://scmwinlinaung.github.io/post-quantum-cryptography/)**
(runs entirely client-side; nothing you generate ever leaves the tab). The
companion Flutter app in `apps/demo_flutter` mirrors the same three flows
(Chat, PQ Box, and Encodings) locally on Dart/Flutter.

## Buy me a coffee

If this package has been helpful to you, please kindly consider supporting its
development by buying me a coffee — it would truly mean a lot! You can send
$10 via **Binance Pay** by scanning the QR code below with the Binance app.
Thank you very much for your kind support! 🙏

![Binance Pay QR — scan with the Binance app to send $10](https://raw.githubusercontent.com/scmwinlinaung/post-quantum-cryptography/main/assets/binance-coffee-qr.jpg)

## License

MIT.
