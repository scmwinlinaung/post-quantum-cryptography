# Changelog

## 0.6.1

- **Demos upgraded to v0.6**:
  - `apps/demo-web`: added interactive **PQ KEM-DEM Box & RFC 9180 HPKE**
    section (`hpkeBoxKeyPair` → `hpkeBoxSeal`/`hpkeBoxPack` → `hpkeBoxUnpack`
    + fail-closed tamper check + one-click RFC 9180 X25519 HPKE roundtrip) and
    **Key encodings** section (ML-KEM & ML-DSA SPKI/PKCS#8/PEM across
    `seed`/`expanded`/`both` forms + RFC 9964 ML-DSA COSE_Key, roundtrip
    verification, and strict canonical decoder tamper checks including the
    RFC §8.2 consistency check). Included PQ Box in the guided auto-demo.
  - `apps/demo_flutter`: upgraded to a responsive 3-tab layout (**Chat** with
    X-Wing + CG hybrid KEM options, **PQ Box** with KEM-DEM Box + RFC 9180
    HPKE, and **Encodings** with X.509 SPKI/PKCS#8/PEM + ML-DSA COSE_Key), with
    widget tests covering all tabs.
- **Benchmarks**: extended `scripts/bench-ts.mjs` with X-Wing, RFC 9180 HPKE,
  and KEM-DEM Box benchmarks; added matching Dart twin harness
  `scripts/bench-dart.dart`; published measured ops/sec tables in both package
  READMEs.
- **Docs & metadata**: refreshed root `README.md`, package READMEs, root export
  comments, and expanded npm package keywords for discoverability.
- **CI**: hardened `.github/workflows/publish-post-quantum-cryptography.yml`
  Release-decision guard to catch HTTP 422 when an explicitly pushed release
  tag races the branch-push auto-tag step (emits a notice and exits cleanly).

## 0.6.0

- **HPKE (RFC 9180)** — the full standard: DHKEM(X25519, HKDF-SHA256), all
  four modes (base / PSK / auth / auth-PSK), AES-128/256-GCM +
  ChaCha20-Poly1305 + the Export-Only AEAD (0xffff, exporter interface
  only). One-shot `hpkeSeal` / `hpkeOpen`, multi-message
  `newSenderContext` / `newReceiverContext` with running sequence numbers
  (big-int sequence nonces per §5.2), §5.3 secret export on every context,
  and §7.1.3 `deriveKeyPair`. Validated byte-exact against the official
  Appendix A suites A.1–A.7 (every mode of every suite: setup key schedule,
  all encryptions with nonce recomputation, all exports).
- **draft-ietf-hpke-pq-05 PQ suites** — post-quantum and hybrid HPKE from
  the draft's revised single-stage interface: ML-KEM-512/768/1024, the
  MLKEM768-P256 / MLKEM1024-P384 hybrids, MLKEM768-X25519, and classical
  DHKEM rows for P-256 / P-384 / X25519 — paired with HKDF-SHA2 and the
  one-stage SHAKE / TurboSHAKE KDFs, in base and PSK modes (the revised
  interface defines no auth modes; modes 2/3 throw by design). Draft KEM
  secret keys are serialized seeds (ML-KEM: 64-byte seed, hybrids: 32-byte
  root seed); encapsulation randomness lengths follow the draft per KEM
  (32/64/160/80 bytes). Replay of the official 13-suite vector set from
  hpkewg/hpke-pq, byte-exact (the X448 row is vendored but marked
  non-replayable — no X448 in this package). **Draft caveat**: outputs are
  only stable relative to `DRAFT_SPEC` (`draft-ietf-hpke-pq-05`); the
  draft can still change before RFC publication.
- **The KEM-DEM box** — `hpkeBoxSeal` / `hpkeBoxOpen` / `hpkeBoxPack` /
  `hpkeBoxUnpack`: one-call post-quantum authenticated encryption over a
  frozen suite (MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM, base mode,
  format version `0x01‖enc‖ciphertext‖tag`). Recipient keys are 32-byte
  root seeds; `hpkeBoxKeyPair(seed)` derives them deterministically. The
  box takes **no randomness parameter** — every seal uses fresh
  encapsulation randomness, so the ephemeral-reuse footgun cannot exist
  (deterministic artifacts stay the draft module's job). Any tampering of
  the blob, ciphertext, tag, or aad mismatch throws a `box:`-prefixed
  error. The first pure-JS/pure-Dart PQ seal/open API of this shape.
- **Symmetric primitives, owned and vector-pinned**: HKDF
  (`hkdfExtract` / `hkdfExpand`, RFC 5869 §A), AES-GCM
  (`aesGcmSeal` / `aesGcmOpen`, 16/24/32-byte keys, SP 800-38D — GHASH over
  an AES core validated against FIPS 197 C.1–C.3 plus OpenSSL differentials
  and Wycheproof's adversarial suite), ChaCha20 / Poly1305 /
  ChaCha20-Poly1305 (RFC 8439, incl. the RFC's own keystream⊕plaintext
  identity checks and Wycheproof's AEAD suite). All zero-dependency.
- **Validation regime extended**: RFC 9180 A.1–A.7 replay, hpke-pq draft
  vector replay, RFC 5869 / RFC 8439 / FIPS 197 / Wycheproof AEAD suites,
  the cross-language differential (168 cases, both directions), golden
  fixtures (`golden-v0.6.0.json`, 39 cases), a seeded differential fuzz
  (7,518 invariant checks + 59 cross-platform differentials), and a new
  suite-parity CI gate asserting the RFC + draft + box suite constants are
  identical across both twins.

## 0.5.1

- **SHA-256 FIPS 180-4 §5.1.1 fix** — the padding block wrote the high word
  of the 64-bit message length as zero, corrupting every digest of an input
  of 2^29 bytes (512 MiB) or more (affects `sha256` one-shot and streaming,
  `hmac(sha256, ...)` — and only these; SHA-384/SHA-512 write the full length
  and were never affected). Fixed in both twins; regression tests stream
  512 MiB + {0, 55, 63} bytes against independent references (`node:crypto`
  for the TS suite, CPython `hashlib` digests for the Dart suite), covering
  both padding branches. Found by an external code review, reproduced and
  confirmed against node:crypto before the fix.
- **Validation-regime hardening for the key encodings**: the RFC 9964 /
  RFC 9935 / RFC 9881 / RFC 7468 modules are now covered by the
  cross-language differential (`scripts/cross-check.mjs` — 58 cases, both
  directions), the golden fixture (`golden-v0.5.0.json` — three new
  oracle-backed cases whose inputs are the RFC Appendix C examples
  themselves), and the bounded fuzzer (`scripts/fuzz.mjs` — garbage,
  truncated, and bit-flipped DER/CBOR into every new decoder must throw a
  typed error or decode, never crash).

## 0.5.0

- **ML-DSA COSE_Key (RFC 9964)** — the AKP (Algorithm Key Pair) key type:
  `{1: 7 (kty), 3: alg (-48/-49/-50), -1: publicKey, [-2: 32-byte seed]}`.
  Produces and accepts canonical CBOR only (definite lengths, shortest-form
  encoding, integer labels; indefinite and non-shortest forms reject
  fail-closed). Seeds are returned but never expanded at decode time per
  RFC 9964 §7.3/7.4 (expansion happens at first use).
- **ML-KEM / ML-DSA X.509 SPKI + PKCS#8 + PEM (RFC 9935 / RFC 9881)** —
  SubjectPublicKeyInfo for public keys, OneAsymmetricKey for private keys in
  the three RFC CHOICE forms ([0] seed — the RECOMMENDED form, OCTET STRING
  expandedKey, SEQUENCE both), and RFC 7468 PEM armor with a strict
  base64 (RFC 4648) codec. AlgorithmIdentifier parameters MUST be absent;
  DER lengths are definite and minimal; the §8.2 seed↔expandedKey
  consistency check is always on for 'both'-form keys (regenerate and
  compare bytewise, mismatch = malformed) and imported private keys are
  wiped on check failure. OneAsymmetricKey versions 0 and 1 both accepted.
- **Oracle**: the RFCs' own Appendix C examples (RFC 9935 C, RFC 9881 C) —
  private keys in all three PKCS#8 forms, SPKI public keys, and the C.4
  deliberately inconsistent "bad private keys", all byte-exact vendored via
  `scripts/fetch-vectors.mjs` into `vectors/x509/`. The example seed
  (000102...1e1f) additionally re-validates KeyGen_internal against the
  RFCs' published expansions. Shipped as exact twins in both packages
  (`src/cose.ts` / `src/x509.ts`, `lib/src/cose.dart` / `lib/src/x509.dart`).


## 0.4.1

- **SHA-384 / HMAC-SHA-384** — the missing NIST SHA-2 width, needed by
  HPKE's DHKEM(P-384, HKDF-SHA384) and the draft PQ suites' kdf_id 0x0002.
  `Sha384` reuses the SHA-512 machinery with the ninth-through-sixteenth
  prime IV and a 48-byte truncation (FIPS 180-4 §6.4); `sha384` one-shot
  and `sha384Hash` mirror the existing SHA-2 surface (streaming, clone,
  HMAC-compatible). No ACVP mirror distribution exists upstream, so the
  fixture is generated at fetch time with every digest recomputed through
  node:crypto as the independent oracle, anchored by the RFC 6234 §8.5
  D.1 "abc" known answer.
- **TurboSHAKE128 / TurboSHAKE256 (RFC 9861)** — the round-reduced
  Keccak-p[1600, 12] leaf function behind KangarooTwelve, needed by the
  PQ HPKE draft's KDF ids 0x0012/0x0013. `keccakF1600` gains a rounds
  parameter (the reduced permutation runs the LAST 12 round constants
  per the Keccak-p generalization — RFC 9861's KP table starts at
  0x000000008000808b); the sponge absorbs D as message data with a plain
  zeros+0x80 pad, exactly per the RFC's pseudocode. Validated against all
  31 RFC 9861 §5 official KATs (D = 0x1f, 0x01, 0x06, 0x07, 0x0b, 0x30,
  0x7f; multi-block ptn(17^k) inputs; 10,032-byte squeezes), vendored via
  `vectors/hashes/turboshake-rfc9861.json`. Output compatibility for the
  existing SHA-3/SHAKE paths is bit-identical (24-round default unchanged;
  full suite green).
- **Public P-256 / P-384 ECDH** — the nominal-group curves behind the CG
  hybrids are now exported from the package root (`p256`, `p384`) with
  `ecdh` registry rows `p-256` / `p-384` (registry 26 → 28 rows,
  parity-gated). Same validated core as 0.4.0 (Wycheproof ECDH suites +
  OpenSSL differential): uncompressed SEC 1 keys, rejection-sampled
  scalars, X-coordinate shared secrets, invalid points throw. Export-only
  change; no algorithm code touched.
- P-256/P-384 remain NOT constant-time (BigInt, documented in
  SECURITY.md). Docs: README hash rows, sizes tables, registry counts.

## 0.4.0

- **CG hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems)** — the two
  curve-growing hybrids promised by the roadmap: `ml_kem768_p256`
  (ML-KEM-768 + P-256) and `ml_kem1024_p384` (ML-KEM-1024 + P-384). Same
  surface as X-Wing: `keygen(seed?)` from a 32-byte root seed (the secret
  key IS the seed), `getPublicKey`, `encapsulate(pk, randomness?)` with
  160/80-byte randomness (32 ML-KEM coins || curve rejection-sampling
  seed), `decapsulate(ct, sk)`; composite sizes 1,249/1,153 and 1,665/1,665
  bytes. The combiner is the draft's SHA3-256 over
  `ss_mlkem ‖ ss_curve ‖ ct_curve ‖ pk_curve ‖ label` with the registered
  ASCII labels `MLKEM768-P256` / `MLKEM1024-P384`.
- **Owned NIST-curve core (`src/ec/nist.ts`)** — P-256/P-384 short
  Weierstrass arithmetic in pure TypeScript: Jacobian-coordinate scalar
  multiplication, uncompressed-SEC-1-only point decode (wrong prefix,
  out-of-range coordinates, and off-curve points all throw — cofactor 1, so
  the on-curve check is also the subgroup check), and the CG nominal-group
  conventions: rejection-sampled scalars from fixed-size big-endian windows
  (0 and ≥ order rejected, seed exhaustion throws), X-coordinate-only
  shared secrets. NOT constant-time (BigInt, like X25519) — documented in
  SECURITY.md. Internal building block; not exported from the root.
- **Validation evidence**: the official draft Appendix-A vectors (10 cases
  per instance) pass byte-exact for keygen, encapsulate AND decapsulate;
  Google Project Wycheproof's ECDH suites for both curves (330+771 valid
  cases reproduced; every invalid and edge case rejected — the single
  "acceptable" case per curve is a compressed key, rejected by
  construction); a 20-pair-per-curve OpenSSL (`node:crypto`) differential
  for keys and shared secrets; ≥25 fresh-entropy roundtrips per set in the
  unit gates plus the regime's ≥100 via the fuzz; curve-half tampering
  throws, ML-KEM-half tampering implicitly rejects deterministically.
- **Cross-language**: the Dart twin ships the same two hybrids in the same
  release; 8 new live differential cases per direction plus two new
  `cg-hybrid-chain` golden cases pin the twins byte-for-byte; the fuzz's
  cross-platform rejection differential now flips bits only inside the
  ML-KEM half of hybrid ciphertexts (the curve half must stay a valid
  point — invalid points throw instead of rejecting).
- **Registry**: 26 rows (24 → 26), parity-gated against the Dart twin;
  new rows reference the draft by name
  (`draft-irtf-cfrg-concrete-hybrid-kems`).
- **Vectors**: Wycheproof ECDH P-256/P-384 (the `_ecpoint` variants, from
  the project's current C2SP home) are now vendored under `vectors/wycheproof/`
  via `scripts/fetch-vectors.mjs`, with case-count floors recorded in the
  script; the MLKEM768-P256 / MLKEM1024-P384 vector files were already
  committed and are byte-identical to the draft's Appendix A.
- Benchmarks: CG hybrid keygen/encapsulate/decapsulate added to both bench
  harnesses (P-256 set: ~3–7 ms/op; P-384 set: ~6–13 ms/op on a modern
  laptop — the pure-JS Weierstrass scalar mult dominates; markedly slower
  than X-Wing, documented in the README performance section).
- Playground/docs: README family table, size tables, API reference,
  failure-mode contract, migration name table, validation-regime and
  security notes updated for the hybrids (including an explicit
  "draft-stage" caveat); SECURITY.md names the new non-constant-time
  surface.

## 0.3.1

- **Faster SHA-2** — the message-schedule W buffers and the block view are
  now reused across compression blocks instead of allocated per block
  (~+11% SHA-256, ~+4% SHA-512 throughput on 1 KiB inputs; SLH-DSA `*f`
  variants hash megabytes per signature). Keccak permutation scratch is
  hoisted to module level (neutral-to-positive; kept for the cleaner
  allocation profile).
- **Faster ML-DSA sign/verify** — fused NTT multiply-accumulate
  (`polyMulAdd`) replaces `polyAdd(MultiplyNTTs(...))` intermediates on the
  hot paths, and HighBits/LowBits run as whole-poly loops instead of
  per-coefficient `map` closures.
- **Faster Falcon sign** — the FFT/iFFT transform closures are built once
  per parameter-set instance instead of rebuilt on every FFT call inside
  the signing hot loop.
- **Misc micro-optimizations**: `copyBytes` uses `slice()`, the ML-KEM
  modulus check no longer copies the public key, `shakePRF`'s nonce byte
  rides in reusable scratch.
- **API additions (non-breaking)**: streaming SHA-3 was already exposed via
  `sha3_*.create()`; the registry now ships `algorithmByName(name)`; the
  ML-DSA/SLH-DSA frozen parameter tables are exported as `ML_DSA_PARAMS` /
  `SLH_DSA_PARAMS`; `KeccakSponge` is exported for bit-level absorb
  (mirrors the Dart twin's export).
- **Type fix**: one-shot `shake256(msg, opts)` now requires `{ dkLen }` in
  its type — the runtime always required it; the type no longer pretends
  otherwise.
- **Cleanup**: removed a duplicate z-norm check in ML-DSA verify (z is never
  mutated between the two sites), a dead `SHA512_K[i] * 0` term in the
  SHA-512 round loop, a dead `abytes` re-check on an internally-fixed digest,
  an empty-buffer mislabeled decode error in the Falcon header coder, and
  stale doc comments (noble devDependency oracle references).
- **Deduplication**: `bytesToNumberLE`/`bytesToNumberBE`/`numberToBytesBE`
  consolidated into `utils` (were local copies in falcon/x25519/slh-dsa);
  `hash.ts`'s one-shot concatenation reuses `concatBytes`.
- **New tests**: 62 committed bit-level Keccak KATs (extracted verbatim from
  the vendored NIST CAVP ShortMsgKAT files — the absorbFinal spill paths
  stay covered even when `vectors/` is not fetched), `utils` unit tests
  (masks, coders, opts validation, number/bytes helpers), Falcon padded-mode
  negative paths (non-zero padding tail, detached tag mismatch).
- Output compatibility: every operation is byte-for-byte identical to 0.3.0
  (golden fixtures and the cross-language sweep unchanged and green).

## 0.3.0

- **Falcon signatures (round 3)** — all four parameter sets: `falcon512`,
  `falcon1024` (compact, variable-length signatures ≤ 666/1280 bytes) and
  `falcon512padded`, `falcon1024padded` (fixed-length 666/1280-byte
  signatures, PQClean-compatible). Keygen (48-byte seed), getPublicKey,
  sign (hedged by default), verify, `attached.seal`/`open`, plus the
  registry's `lengths.signature` convention (padded = fixed length,
  compact = parameter-set maximum). Falcon has no context input by design —
  a `context` option is rejected rather than ignored. Scope: Falcon round 3
  as submitted to NIST; FN-DSA (FIPS 206) is not yet final.
- **Validation evidence for Falcon**: 200 official round-3 KAT cases
  (100+100 per set) byte-exact for keygen AND sign — sign reproduces the
  official attached signatures through a pure-TypeScript port of the
  submission's AES256-CTR DRBG (katrng.c), so the whole KAT protocol runs
  without any external code; PQClean padded NISTKATs (4, including the
  padded resampling/retry path); Algorand Deterministic-Falcon KATs
  (32+16); every float-constant table machine-verified bit-for-bit (u64
  patterns) against the reference `fpr.h`/`fpr.c`, sha256-pinned to the
  NIST round-3 archive; ≥100 fresh-entropy roundtrips per set;
  decode/re-encode idempotence over all 204 vector signatures + 48
  deterministic lines.
- **Cross-language**: the Dart twin ships the same four sets in the same
  release; a 45-case live differential (including Falcon-1024 keygen — the
  implementation-defined NTRU solve — agreeing on identical seeds) plus
  committed golden Falcon chains pin the twins byte-for-byte.
- **Zero dependencies — now including devDependencies.** `@noble/hashes`
  was removed; the hash gate now runs against the committed NIST CAVP
  ShortMsgKATs and ACVP SHA-2/HMAC AFT vectors (fetch-time sanity
  recomputes every AFT case with node:crypto), with structural
  self-consistency (streaming == one-shot at every chunk split, clone ==
  uninterrupted, HMAC vs the RFC definition inlined) replacing the noble
  differential. The package has no third-party code paths at build, test,
  or runtime.
- Playground: all four Falcon parameter sets are playable (signs in
  milliseconds); size table rows come from the registry.
- Registry: 24 rows (20 → 24), parity-gated against the Dart twin; weekly
  full-vector sweep now runs untrimmed upstream ACVP sets (`--full`), with
  suite count pins holding as floors during that sweep.
- **README rewrite**: a Highlights section, a systematic API reference,
  a documented failure-mode contract (what throws vs what returns false vs
  implicit rejection), a migration guide for noble-style APIs (same
  instance/method names), a TypeScript-twin interop table, an FAQ, and the
  NIST IR 8547 transition timeline (classical algorithms deprecated after
  2030, disallowed after 2035) in the motivation section.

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
