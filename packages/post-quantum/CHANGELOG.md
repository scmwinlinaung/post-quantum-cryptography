# Changelog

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
