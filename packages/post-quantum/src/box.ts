// KEM-DEM box: one-call hybrid post-quantum seal/open over the draft PQ
// HPKE module. A line-for-line twin of the Dart package's lib/src/box.dart.
//
// The suite is FROZEN — versioned by HPKE_BOX_ID so it can never drift:
//   KEM  0x647a MLKEM768-X25519 (draft-ietf-hpke-pq; X-Wing lineage)
//   KDF  0x0001 HKDF-SHA256
//   AEAD 2       AES-256-GCM
//   mode 0x00    base (no PSK; the revised draft interface has no auth
//                modes and a box needs none)
// This is draft-ietf-cfrg-hpke-pq's MLKEM768-X25519 suite in exactly the
// shape TLS 1.3's X25519MLKEM768 uses for key agreement, plus an AEAD.
//
// Design rules (intentional API constraints):
//   - FRESH RANDOMNESS ONLY: there is no randomness parameter. Key-reuse
//     accidents are impossible by construction; deterministic artifacts
//     (vector reproduction) belong to the draft module, which takes a
//     randomness override.
//   - skRm is the 32-byte ROOT SEED (the MLKEM768-X25519 serialized
//     decapsulation key); hpkeBoxKeyPair expands it via the draft KEM's
//     DeriveKeyPair.
//   - hpkeBoxPack/hpkeBoxUnpack round-trip a single blob:
//     0x01 || enc || ciphertext || tag (the version byte pins the suite
//     bundle above).
//
// Every failure throws with a `box:` prefix.

import { DRAFT_KDF_HKDF_SHA256, DRAFT_KEM_MLKEM768_X25519, DRAFT_MODE_BASE, draftDeriveKeyPair, draftNewReceiverContext, draftNewSenderContext, DRAFT_SPEC } from './draft.js';
import { bytesEqual, concatBytes } from './utils.js';

/** Suite bundle version packed into hpkeBoxPack blobs. */
export const HPKE_BOX_ID = 1;

/** The frozen suite's codepoints (all three exported for suite pinning). */
export const HPKE_BOX_KEM_ID = DRAFT_KEM_MLKEM768_X25519; // 0x647a
export const HPKE_BOX_KDF_ID = DRAFT_KDF_HKDF_SHA256; // 0x0001
export const HPKE_BOX_AEAD_ID = 2; // AES-256-GCM
export const HPKE_BOX_MODE = DRAFT_MODE_BASE; // 0

const N_PK = 1216; // MLKEM768-X25519 public key
const N_SK = 32; // root seed
const N_ENC = 1120; // encapsulated key
const N_TAG = 16; // AES-256-GCM tag

/** draft-ietf-hpke-pq spec string the box suite is defined against. */
export const HPKE_BOX_SPEC = DRAFT_SPEC;

function boxParams(info: Uint8Array) {
  return { kemId: HPKE_BOX_KEM_ID, kdfId: HPKE_BOX_KDF_ID, aeadId: HPKE_BOX_AEAD_ID, mode: HPKE_BOX_MODE, info };
}

export interface HpkeBoxKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** Expand the 32-byte root seed into the recipient key pair. */
export function hpkeBoxKeyPair(seed: Uint8Array): HpkeBoxKeyPair {
  if (seed.length !== N_SK) throw new Error(`box: seed must be ${N_SK} bytes, got ${seed.length}`);
  const { secretKey, publicKey } = draftDeriveKeyPair(HPKE_BOX_KEM_ID, seed);
  return { publicKey, secretKey };
}

export interface HpkeBoxSealed {
  enc: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

/** Seal to a recipient public key with fresh randomness. */
export function hpkeBoxSeal(pkRm: Uint8Array, plaintext: Uint8Array, aad: Uint8Array = new Uint8Array(0)): HpkeBoxSealed {
  if (pkRm.length !== N_PK) throw new Error(`box: public key must be ${N_PK} bytes, got ${pkRm.length}`);
  const session = draftNewSenderContext(boxParams(new Uint8Array(0)), pkRm);
  const sealed = session.context.seal(plaintext, aad);
  return { enc: session.enc, ciphertext: sealed.ciphertext, tag: sealed.tag };
}

/** Open a box: verify the tag and decrypt, or throw. */
export function hpkeBoxOpen(enc: Uint8Array, skRm: Uint8Array, ciphertext: Uint8Array, tag: Uint8Array, aad: Uint8Array = new Uint8Array(0)): Uint8Array {
  if (enc.length !== N_ENC) throw new Error(`box: enc must be ${N_ENC} bytes, got ${enc.length}`);
  if (skRm.length !== N_SK) throw new Error(`box: seed must be ${N_SK} bytes, got ${skRm.length}`);
  if (tag.length !== N_TAG) throw new Error(`box: tag must be ${N_TAG} bytes, got ${tag.length}`);
  const receiver = draftNewReceiverContext(boxParams(new Uint8Array(0)), enc, skRm);
  return receiver.open(ciphertext, tag, aad);
}

/** Serialize a sealed box to one transport blob: 0x01 || enc || ct || tag. */
export function hpkeBoxPack(sealed: HpkeBoxSealed): Uint8Array {
  if (sealed.enc.length !== N_ENC) throw new Error(`box: enc must be ${N_ENC} bytes, got ${sealed.enc.length}`);
  if (sealed.tag.length !== N_TAG) throw new Error(`box: tag must be ${N_TAG} bytes, got ${sealed.tag.length}`);
  return concatBytes(Uint8Array.of(HPKE_BOX_ID), sealed.enc, sealed.ciphertext, sealed.tag);
}

/** Parse and open a packed box in one call. */
export function hpkeBoxUnpack(blob: Uint8Array, skRm: Uint8Array, aad: Uint8Array = new Uint8Array(0)): Uint8Array {
  if (blob.length < 1 + N_ENC + N_TAG) {
    throw new Error(`box: blob too short (${blob.length} bytes; minimum ${1 + N_ENC + N_TAG})`);
  }
  if (blob[0] !== HPKE_BOX_ID) throw new Error(`box: unsupported box version ${blob[0]}`);
  const enc = blob.subarray(1, 1 + N_ENC);
  const tag = blob.subarray(blob.length - N_TAG);
  const ciphertext = blob.subarray(1 + N_ENC, blob.length - N_TAG);
  return hpkeBoxOpen(enc, skRm, ciphertext, tag, aad);
}

/** Constant-time helper for applications that compare boxes (unused
 * internally; exported so callers don't reach for ===). */
export function hpkeBoxEqual(a: Uint8Array, b: Uint8Array): boolean {
  return bytesEqual(a, b);
}
