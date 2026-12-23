/// Pure-Dart post-quantum cryptography.
///
/// One library, NIST-standardized post-quantum algorithms:
///
/// - **ML-KEM** (FIPS 203, ex-Kyber) — key encapsulation: `mlKem512`,
///   `mlKem768`, `mlKem1024`
/// - **ML-DSA** (FIPS 204, ex-Dilithium) — signatures: `mlDsa44`, `mlDsa65`,
///   `mlDsa87`
/// - **X25519** (RFC 7748) — classical scalar Diffie-Hellman for hybrids
/// - **X-Wing** hybrid KEM (ML-KEM-768 + X25519): `mlKem768X25519`
/// - **SHA-3 / SHAKE** (FIPS 202): `sha3_256`, `shake256`, …
/// - **SHA-256 / SHA-512 / HMAC** (FIPS 180-2 / RFC 2104): `sha256`,
///   `sha512`, `hmac`
/// - **SLH-DSA** (FIPS 205, ex-SPHINCS+): `slhDsaSha2_128s` …
///   `slhDsaShake_256f` (all 12 parameter sets)
/// - **Falcon** (round 3, FN-DSA candidate): `falcon512`, `falcon1024`,
///   `falcon512Padded`, `falcon1024Padded`
/// - Coming in later releases: ML-KEM + P-256/P-384 hybrids in v0.4.0
///
/// The same algorithms ship as an identical TypeScript API in the npm
/// package `@winlinaung/post-quantum`; both implementations are validated
/// byte-for-byte against the official NIST ACVP/CAVP vectors and against
/// each other (live differential checks, committed golden fixtures, and a
/// seeded cross-platform fuzz over malformed inputs).
///
/// **Security note**: not audited, not constant-time. Read SECURITY.md
/// before using this in production.
library;

export 'src/falcon.dart';
export 'src/hashes/keccak.dart' show KeccakSponge;
export 'src/hashes/sha2.dart';
export 'src/hashes/sha3.dart';
export 'src/hashes/shake.dart';
export 'src/ml_dsa.dart';
export 'src/ml_kem.dart';
export 'src/slh_dsa.dart';
export 'src/registry.dart';
export 'src/utils.dart';
export 'src/x25519.dart';
export 'src/hybrid.dart';
