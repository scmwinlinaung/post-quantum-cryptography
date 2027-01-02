/// Pure-Dart post-quantum cryptography.
///
/// One library, NIST-standardized post-quantum algorithms:
///
/// - **ML-KEM** (FIPS 203, ex-Kyber) — key encapsulation: `mlKem512`,
///   `mlKem768`, `mlKem1024`
/// - **ML-DSA** (FIPS 204, ex-Dilithium) — signatures: `mlDsa44`, `mlDsa65`,
///   `mlDsa87`
/// - **X25519 / P-256 / P-384** (RFC 7748 / FIPS 186) — classical ECDH for
///   hybrids and HPKE DHKEMs
/// - **X-Wing** hybrid KEM (ML-KEM-768 + X25519): `mlKem768X25519`
/// - **CG hybrid KEMs** (draft-irtf-cfrg-concrete-hybrid-kems):
///   `mlKem768P256` (ML-KEM-768 + P-256) and `mlKem1024P384`
///   (ML-KEM-1024 + P-384)
/// - **HPKE** (RFC 9180) — DHKEM(X25519, HKDF-SHA256), all 4 modes
/// - **PQ HPKE** (`draft-ietf-hpke-pq-05`) — ML-KEM, hybrid, and DHKEM suites
///   with HKDF-SHA2, SHAKE, and TurboSHAKE KDFs
/// - **KEM-DEM Box** — one-call PQ authenticated encryption (`hpkeBoxSeal` /
///   `hpkeBoxOpen` / `hpkeBoxPack` / `hpkeBoxUnpack`)
/// - **Key encodings** — ML-KEM & ML-DSA SPKI, PKCS#8, PEM (RFC 9935 / 9881 /
///   7468) and ML-DSA COSE_Key (RFC 9964)
/// - **Symmetric & hashes** — SHA-3 / SHAKE / TurboSHAKE (FIPS 202 / RFC 9861),
///   SHA-2 / HMAC (FIPS 180-4 / RFC 2104), HKDF (RFC 5869), AES-GCM,
///   ChaCha20-Poly1305
/// - **SLH-DSA** (FIPS 205, ex-SPHINCS+): `slhDsaSha2_128s` …
///   `slhDsaShake_256f` (all 12 parameter sets)
/// - **Falcon** (round 3, FN-DSA candidate): `falcon512`, `falcon1024`,
///   `falcon512Padded`, `falcon1024Padded`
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

export 'src/aes.dart';
export 'src/chacha20.dart';
export 'src/chacha20poly1305.dart';
export 'src/cose.dart';
export 'src/falcon.dart';
export 'src/gcm.dart';
export 'src/hashes/keccak.dart' show KeccakSponge, turboShake128, turboShake256;
export 'src/hashes/sha2.dart';
export 'src/hashes/sha3.dart';
export 'src/hashes/shake.dart';
export 'src/box.dart';
export 'src/draft.dart';
export 'src/hkdf.dart';
export 'src/hpke.dart';
export 'src/ml_dsa.dart';
export 'src/ml_kem.dart';
export 'src/poly1305.dart';
export 'src/slh_dsa.dart';
export 'src/registry.dart';
export 'src/utils.dart';
export 'src/x25519.dart';
export 'src/x509.dart';
export 'src/ec/nist.dart';
export 'src/hybrid.dart';
