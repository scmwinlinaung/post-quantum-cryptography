# Security policy

This document states, plainly, what these packages are and are not. Read it
before relying on them.

## Reporting a vulnerability

**Report privately — do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting on this repository
(Security → Report a vulnerability). Please include:

- affected package(s) and version,
- a minimal reproduction (test vectors are especially helpful),
- the security property you believe is violated.

You will get an acknowledgement within 7 days and a fix-or-mitigation plan
within 30 days for confirmed issues. Coordinated disclosure windows are
negotiable; 90 days is the default. We credit reporters in the CHANGELOG
unless they prefer to remain anonymous.

## Scope

In scope: correctness against the published specifications (FIPS 203/204/205,
Falcon round 3, X-Wing/CG drafts, FIPS 202, RFC 9180 (HPKE),
draft-ietf-hpke-pq-05, RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305),
SP 800-38D / FIPS 197 (AES-GCM / AES), and the key encodings RFC 9964 /
RFC 9935 / RFC 9881 / RFC 7468 / RFC 4648 / RFC 9052), API misuse hazards,
failure to meet the documented behavior (implicit rejection, never-throw
properties, canonical-only DER/CBOR decoding, HPKE failure to throw on
tampered AEAD input), and supply-chain issues in this repository's
workflows.

Out of scope: timing side channels (see below), the underlying mathematical
security of the NIST algorithms themselves, and attacks requiring physical
access.

## Honest limitations

**Not constant-time.** These implementations are pure TypeScript and pure
Dart running under JIT compilers with garbage collection. Branches, memory
layout, and GC pauses leak timing information; nothing here can promise
constant-time execution — including the v0.4.0 Weierstrass scalar
multiplication added for the CG hybrids (P-256/P-384), which uses plain
BigInt arithmetic like the X25519 Montgomery ladder. Do not use these
packages in threat models that
include a timing-capable co-tenant (shared VMs, shared hosting, same-host
attackers).

**No reliable zeroization.** JavaScript `Uint8Array`s and Dart `Uint8List`s
cannot be reliably wiped: JITs may keep copies in registers or on the stack,
GC may move objects leaving stale copies, and string conversion can duplicate
contents. `wipe()` is best-effort only — treat secrets in these runtimes as
having an unbounded lifetime once created.

**Not independently audited.** The implementation is derived from the
audited MIT-licensed noble-post-quantum (portions derived from
noble-post-quantum, Copyright (c) 2024 Paul Miller, MIT) and pinned against
official NIST ACVP/CAVP vectors, Wycheproof groups, and spec test files.
That is a strong correctness signal, not an audit of this code.

**Randomness.** Key generation without an explicit seed uses the platform
CSPRNG (`crypto.getRandomValues` / `Random.secure()`). Hedged ML-DSA signing
mixes real randomness with the secret key, so a broken CSPRNG degrades to
deterministic security rather than catastrophic failure.

**Hybrid guidance.** Pure ML-KEM deployments bet entirely on lattice
cryptography. The hybrid KEMs (X-Wing, curve-growing) combine ML-KEM with
X25519/P-256/P-384 so that security holds if either component holds. For
anything with a long migration horizon, prefer hybrids.

**Draft-stage HPKE suites.** The `draft.*` module implements
**draft-ietf-hpke-pq-05**, an active Internet-Draft. Its wire formats,
suite ids and KDF interface can still change before RFC publication, and
artifacts produced against one revision will not decrypt under another —
both peers must implement the same revision (the KEM-DEM box pins one for
this reason, with `DRAFT_SPEC`/`draftSpec` identifying it). The RFC 9180
module, the symmetric primitives and the underlying KEMs are fully
standardized; only the *combination* the draft defines is not. Do not treat
draft-mode ciphertexts as interoperable or as settled security commitments.

**HPKE misuse notes.** HPKE authenticates only what you feed it: the `aad`
and `info` parameters are integrity-protected but not authenticated out of
band — a sender that accepts `aad` it did not choose has no sender
authentication unless an auth mode (RFC 9180 module) is used. The KEM-DEM
box deliberately exposes no randomness parameter: never feed deterministic
seeds as message randomness; if you need reproducible ciphertexts, use the
draft module's explicit-randomness API and understand that its
deterministic artifacts are for testing, not production traffic.

## What the tests guarantee

Every release passes, before publishing:

1. 100% of the official vectors committed in `vectors/` (one failing case
   blocks the release).
2. Roundtrip loops (≥100 fresh-entropy iterations per parameter set) with
   every artifact length-checked.
3. Adversarial inputs: corrupted ciphertexts never crash and produce the
   same implicit-rejection secret on both platforms; flipped
   signatures/messages/contexts/keys always fail verification.
4. Determinism: identical seeds give identical keys cross-platform;
   deterministic mode gives byte-identical signatures cross-platform.
5. Cross-language differential checks in both directions (Dart computes →
   JS verifies; JS computes → Dart verifies).
6. The full suite runs with randomized test ordering; publish workflows
   re-run everything before releasing.
