# Changelog

## 0.3.0

- **Falcon signatures (round 3)** — all four parameter sets: `falcon512`,
  `falcon1024` (compact, variable-length signatures ≤ 666/1280 bytes) and
  `falcon512Padded`, `falcon1024Padded` (fixed-length 666/1280-byte
  signatures, PQClean-compatible). `keygen([seed])`, `getPublicKey`,
  `sign` (hedged by default), `verify`, `seal`/`open` attached containers,
  `signatureLength` (padded = fixed length, compact = parameter-set
  maximum). Falcon has no context input by design — the API shape rejects
  one rather than ignoring it. Scope: Falcon round 3 as submitted to NIST;
  FN-DSA (FIPS 206) is not yet final.
- **Validation evidence for Falcon**: 200 official round-3 KAT cases
  (100+100 per set) byte-exact for keygen AND sign — sign reproduces the
  official attached signatures through a pure-Dart port of the submission's
  AES256-CTR DRBG (katrng.c), so the whole KAT protocol runs without any
  external code; PQClean padded NISTKATs (4, including the padded
  resampling/retry path); Algorand Deterministic-Falcon KATs (32+16); every
  float-constant table machine-verified bit-for-bit (u64 patterns) against
  the reference `fpr.h`/`fpr.c`, sha256-pinned to the NIST round-3 archive;
  ≥100 fresh-entropy roundtrips per set; decode/re-encode idempotence over
  all 204 vector signatures + 48 deterministic lines.
- **Cross-language**: the TypeScript twin ships the same four sets in the
  same release; a 45-case live differential (including Falcon-1024 keygen —
  the implementation-defined NTRU solve — agreeing on identical seeds) plus
  committed golden Falcon chains pin the twins byte-for-byte.
- Registry: 24 rows (20 → 24), parity-gated against the TypeScript twin;
  weekly full-vector sweep now runs untrimmed upstream ACVP sets
  (`--full`), with suite count pins holding as floors during that sweep.
- **README rewrite**: a Highlights section, a systematic API reference,
  a documented failure-mode contract (what throws vs what returns false vs
  implicit rejection), a TypeScript-twin interop guide with a name-mapping
  table, an FAQ, and the NIST IR 8547 transition timeline (classical
  algorithms deprecated after 2030, disallowed after 2035) in the
  motivation section.
- Zero dependencies (unchanged — the Dart package has never had any).

## 0.2.4

- **Pub score polish (140 → 160):** the pubspec `description` had crept to
  199 characters — pub.dev caps it at 180 and scored the package "too long"
  — so it is trimmed back under the limit, and the whole package is
  reformatted with Dart 3.14.3, the SDK pub.dev analyzes with, so
  `dart format` is clean on the scorecard too. No API, algorithm, or
  behavior changes; the full test regime passes unchanged.

## 0.2.3

- **Marketing GIF in the README** — the web playground playing the full
  story live (ML-KEM-768 keygen → encapsulate → decapsulate "secrets match ✓"
  → tampered ciphertext implicitly rejected; ML-DSA-65 sign → verify
  "valid ✓" → tampered signature "rejected ✗"). Recorded from the real
  playground; the deployed playground auto-plays it via `#demo`.
- Playground: added a guided "▶ Play the demo" driver (the same sequence the
  GIF records), auto-play on `#demo`, and a pulse highlight on the active
  step. Fixed the footer's wrong Dart package name.
- Docs accuracy: the validation-regime claim no longer cites Wycheproof
  groups (they were never wired — the regime is ACVP/CAVP vectors, ≥100
  fresh-entropy roundtrips per set, adversarial corruption, cross-language
  fixtures, and a seeded differential fuzz); Falcon and the P-256/P-384
  hybrid rows are now explicitly marked *(planned)* with their target
  versions; the HQC note reflects its March 2025 NIST selection; stale
  "← this release" markers and the `^0.2.0` install snippet refreshed.
- Dart example: replaced the SHA-3-only stub with a runnable tour of
  ML-KEM (encapsulate/decapsulate + implicit rejection), ML-DSA
  (hedged/deterministic + tampered verify), and the hashes; dropped an
  unused `bob` key pair (a KEM encapsulator needs no key pair of their
  own) that tripped `dart analyze --fatal-infos` in CI.
- README overhaul in both packages: version/CI/license/zero-deps badges, a
  "Why post-quantum?" intro, key & artifact size tables straight from the
  package registry (identical across both twins), platform support, and
  honest performance expectations (SLH-DSA s-variants are minutes-slow in
  pure JS/Dart). Relative SECURITY.md/LICENSE links replaced with absolute
  ones so they render on npm and pub.dev.
- Package metadata accuracy: the npm description no longer advertises
  unshipped Falcon and now carries keywords/homepage/bugs; the pubspec
  description now lists shipped SLH-DSA and SHA-2/HMAC, plus
  homepage/issue_tracker/extra topics.
- **No algorithm code changed** — docs, example, and the demo app only; the
  full vector suite passes unchanged.


## 0.2.2

- README: added a "Playground" section linking the in-browser demo
  (keys, encapsulation, signatures — fully client-side). No code changes.

## 0.2.1

- README: added a "Buy me a coffee" section (Binance Pay QR). No code changes.

## 0.2.0

- SLH-DSA (FIPS 205, ex-SPHINCS+) — all 12 parameter sets (SHA2/SHAKE ×
  128s/128f/192s/192f/256s/256f): keygen / getPublicKey / sign / verify with
  hedged, deterministic (`extraEntropy: false` → opt_rand = PK.seed), and
  fixed-randomness modes, plus the internal raw-message interface
  (`inst.internal.sign` / `inst.internal.verify`, FIPS 205 §9.3) and
  ≤ 255-byte contexts on the external interface; verified byte-exact against
  the committed NIST ACVP keyGen (120), sigGen (84) and sigVer (60) vectors.
- SHA-256 / SHA-512 / HMAC (FIPS 180-4 / RFC 2104) — owned streaming
  implementation backing the SLH-DSA SHA2 instantiation; verified against
  the reference implementation in the test suite and pinned cross-language.
- Zero runtime dependencies (unchanged); one table-driven core serves all
  twelve SLH-DSA parameter sets.


## 0.1.0

- ML-KEM-512/768/1024 (FIPS 203) — keygen / encapsulate / decapsulate with
  implicit rejection; verified against the full committed NIST ACVP keyGen,
  encapsulation and decapsulation vectors.
- ML-DSA-44/65/87 (FIPS 204) — keygen / sign / verify with hedged,
  deterministic, and fixed-randomness modes; verified against the committed
  NIST ACVP keyGen, sigGen (135 cases, byte-exact) and sigVer vectors.
- X25519 (RFC 7748) — scalar multiplication, public keys, key agreement;
  verified against the NIST ACVP XECDH vectors including the low-order
  negative cases; low-order points and all-zero results throw.
- X-Wing hybrid KEM (ML-KEM-768 + X25519, internet-draft) — verified against
  the draft test vectors; low-order X25519 ciphertext points throw, tampered
  ML-KEM ciphertexts implicitly reject deterministically.
- SHA3-256/384/512 and SHAKE128/256 (FIPS 202), verified against the full
  NIST CAVP ShortMsgKAT files (including bit-level message lengths) via the
  raw sponge API.
- Algorithm registry covering the implemented algorithms and the planned
  ones (lengths, families, FIPS references).
- Zero runtime dependencies; every algorithm implemented in pure Dart.
- Byte-for-byte cross-language validation against the TypeScript twin
  (28-case live differential plus committed golden fixtures asserted by both
  suites), randomized-order test runs, and a corruption canary proving the
  test harness detects a tampered vector.
