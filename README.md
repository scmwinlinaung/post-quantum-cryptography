# post-quantum-cryptography

One repository, two twin packages for post-quantum cryptography:

| Package | Registry | Language |
| --- | --- | --- |
| [`@winlinaung/post-quantum`](packages/post-quantum) | npm | TypeScript (Node ≥ 20.19 and browsers) |
| [`post_quantum_cryptography`](packages/post_quantum_cryptography) | pub.dev | Dart (VM and Flutter) |

The twins share one API shape, one set of official test vectors, and one
validation regime — every public operation is asserted byte-for-byte
identical across both languages by CI.

## Algorithms

| Family | Algorithms | Standard |
| --- | --- | --- |
| KEM | ML-KEM-512 / 768 / 1024 | FIPS 203 |
| KEM | ML-KEM-768 + X25519 (X-Wing) | X-Wing draft |
| KEM | ML-KEM-768 + P-256, ML-KEM-1024 + P-384 | CG draft (draft-irtf-cfrg-concrete-hybrid-kems) |
| Signature | ML-DSA-44 / 65 / 87 | FIPS 204 |
| Signature | SLH-DSA-SHA2/SHAKE-128f/128s/192f/192s/256f/256s | FIPS 205 |
| Signature | Falcon-512 / 1024 (+ padded variants) | Falcon round 3 (FN-DSA pending FIPS 206) |
| Hash | SHA3-256/384/512, SHAKE128/256, TurboSHAKE128/256 | FIPS 202 / RFC 9861 |
| Hash | SHA-256 / SHA-384 / SHA-512 / HMAC | FIPS 180-4 / RFC 2104 |
| HPKE | DHKEM(X25519, HKDF-SHA256), all 4 modes (base/PSK/auth/auth-PSK) | RFC 9180 |
| HPKE (PQ) | draft-ietf-hpke-pq-05 suites (ML-KEM, CG hybrids, MLKEM768-X25519, DHKEM P-256/P-384/X25519 × HKDF-SHA2 / SHAKE / TurboSHAKE) | draft-ietf-hpke-pq-05 |
| AEAD box | `hpkeBoxSeal` / `hpkeBoxOpen` / `hpkeBoxPack` / `hpkeBoxUnpack` (MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM) | package convention over draft-ietf-hpke-pq-05 |
| AEAD / KDF | AES-GCM (128/192/256), ChaCha20, Poly1305, ChaCha20-Poly1305, HKDF | SP 800-38D / RFC 8439 / RFC 5869 |
| Key encoding | ML-DSA COSE_Key (RFC 9964); ML-KEM & ML-DSA SPKI, PKCS#8, PEM | RFC 9052 / 9935 / 9881 / 7468 |

HQC is intentionally out of scope (draft spec, no settled standard).
Algorithms ship per release phase as their validation completes; see each
package's README for the phase table.

## Repository layout

```
packages/post_quantum_cryptography     Dart package (pub.dev)
packages/post-quantum    TypeScript package (npm)
apps/demo-web            browser playground for the npm package
apps/demo_flutter        Flutter demo app for the Dart package
vectors/                 official test vectors (single source of truth, never published)
scripts/                 fetch-vectors, cross-language checks, registry parity, fuzz
```

## Development

```sh
npm install                       # TS workspaces + deps
node scripts/fetch-vectors.mjs    # vendor official test vectors into vectors/
npm test -w @winlinaung/post-quantum
cd packages/post_quantum_cryptography && dart pub get && dart test --test-randomize-ordering-seed=random
node scripts/cross-check.mjs      # Dart == JS byte-for-byte proof
node scripts/bench-ts.mjs         # TS benchmarks (build dist first)
dart --packages=packages/post_quantum_cryptography/.dart_tool/package_config.json scripts/bench-dart.dart  # Dart benchmarks
node scripts/local-ci.mjs         # pre-push gate: every workflow step, locally (--fast skips full suites)
node scripts/check-registry-parity.mjs
```

## Attribution & status

The algorithm implementations are derived from the MIT-licensed
[noble-post-quantum](https://github.com/paulmillr/noble-post-quantum)
(portions derived from noble-post-quantum, Copyright (c) 2024 Paul Miller,
MIT) and pinned against official NIST / spec vectors.

**Not constant-time, not independently audited.** See
[SECURITY.md](SECURITY.md) for the honest caveats and the disclosure
policy before using this in production.

## License

MIT.
