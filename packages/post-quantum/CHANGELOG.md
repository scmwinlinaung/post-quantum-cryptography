# Changelog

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
- SHA3-256/384/512 and SHAKE128/256 (FIPS 202) — owned implementation,
  verified against the full NIST CAVP ShortMsgKAT files and pinned
  byte-for-byte against the reference implementation in the test suite.
- Algorithm registry covering the implemented algorithms and the planned
  ones (lengths, families, FIPS references).
- Zero runtime dependencies — all algorithms (including hashes and X25519)
  implemented in-package.
- Byte-for-byte cross-language validation against the Dart twin (28-case
  live differential plus committed golden fixtures asserted by both
  suites), randomized-order test runs, and a corruption canary proving the
  test harness detects a tampered vector.
