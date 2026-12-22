# Falcon test vectors

Vendored by `scripts/fetch-vectors.mjs` from the noble-post-quantum 0.8.0 tag
(test/vectors/falcon), which pins everything back to the official round-3
sources. Files are stored verbatim; fetch-time sanity checks parse the KAT
framing and sha256-verify the reference float core.

- `round3/falcon{512,1024}-KAT.rsp` — official round-3 KATs (100 cases per
  set). Each case's 48-byte `seed` instantiates the NIST AES256-CTR DRBG from
  the submission's `katrng.c`: the first 48-byte draw is the keygen seed,
  later draws feed signing randomness (40-byte nonce, 48-byte sampler seed,
  then the encoding stream). Vendored sha256:
  - falcon512-KAT.rsp `dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd`
  - falcon1024-KAT.rsp `036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d`
- `round3/fpr.h`, `round3/fpr.c` — the reference implementation's float core
  (Thomas Pornin), the exact source oracle for every u64 float-constant table
  (fpr_gm_tab, fpr_inv_sigma, fpr_sigma_min, fpr_bnorm_max). Vendored sha256:
  - fpr.h  `f1ee79aa9cb59c6ac901820b95bcce9d32b9a2d845d26e94489bb3e05073ab84`
  - fpr.c  `98bb71888ccc8a7095d6af8785c6563ee9d8dbdfc383dc2c47edf2725a346043`
- `round3/katrng.c`, `round3/katrng.h` — the KAT generator's NIST AES256-CTR
  DRBG (Bassham 2017, with its own perfunctory non-constant-time AES-256 for
  tests). Both test suites port this file line-for-line into a test-only
  module; the 200-vector keygen/sign equality is the end-to-end check that
  the port is faithful. Vendored sha256:
  - katrng.c `573256baf179062eebc2eae5a6fc6575306e9b2b58deb024f983f744a4948132`
  - katrng.h `3e8cc11f2d21672f094b9e4f6d210e00f985ac78b2299454e6b906b9779c8f00`
- `pqclean/nistkat_out_falcon-*.txt` — PQClean clean-implementation NISTKATs
  (one per set). The padded variants exercise the padded encoder's resampling
  path end-to-end.
- `algorand-det/falcon-det{512,1024}-KAT.txt` — Deterministic Falcon
  (github.com/algorand/falcon) signatures, one lowercase-hex line per case:
  header (0x30+logn | 0x80), salt-version byte 0x00, then the compressed s2.

Upstream NIST archive:
https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Falcon-Round3.zip
(sha256 fd58f0454f6bfb4713734e60b2d2d75d96fbae62d5180fceeef1039df5362f44;
internal paths Falcon/falcon-round3/Reference_Implementation/falcon{512,1024}/
falcon{512,1024}int/fpr.{h,c}).
