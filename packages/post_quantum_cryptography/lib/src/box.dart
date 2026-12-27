// KEM-DEM box: one-call hybrid post-quantum seal/open over the draft PQ
// HPKE module. A line-for-line twin of the TypeScript package's src/box.ts.
//
// The suite is FROZEN — versioned by hpkeBoxId so it can never drift:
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

import 'dart:typed_data';

import 'draft.dart';
import 'utils.dart';

/// Suite bundle version packed into [hpkeBoxPack] blobs.
const int hpkeBoxId = 1;

/// The frozen suite's codepoints (all three exported for suite pinning).
const int hpkeBoxKemId = draftKemMlkem768X25519; // 0x647a
const int hpkeBoxKdfId = draftKdfHkdfSha256; // 0x0001
const int hpkeBoxAeadId = 2; // AES-256-GCM
const int hpkeBoxMode = draftModeBase; // 0

const int _nPk = 1216; // MLKEM768-X25519 public key
const int _nSk = 32; // root seed
const int _nEnc = 1120; // encapsulated key
const int _nTag = 16; // AES-256-GCM tag

/// draft-ietf-hpke-pq spec string the box suite is defined against.
const String hpkeBoxSpec = draftSpec;

DraftHpkeParams _boxParams(Uint8List info) => DraftHpkeParams(
    // mode stays at its draftModeBase default == hpkeBoxMode.
    kemId: hpkeBoxKemId,
    kdfId: hpkeBoxKdfId,
    aeadId: hpkeBoxAeadId,
    info: info);

/// The root-seed key pair: `publicKey` is what senders seal to, `secretKey`
/// is the seed itself.
typedef HpkeBoxKeyPair = ({Uint8List publicKey, Uint8List secretKey});

/// Expand the 32-byte root seed into the recipient key pair.
HpkeBoxKeyPair hpkeBoxKeyPair(Uint8List seed) {
  if (seed.length != _nSk) {
    throw ArgumentError('box: seed must be $_nSk bytes, got ${seed.length}');
  }
  final kp = draftDeriveKeyPair(hpkeBoxKemId, seed);
  return (publicKey: kp.publicKey, secretKey: kp.secretKey);
}

/// The seal result: encapsulated key, ciphertext and tag.
typedef HpkeBoxSealed = ({Uint8List enc, Uint8List ciphertext, Uint8List tag});

/// Seal to a recipient public key with fresh randomness.
HpkeBoxSealed hpkeBoxSeal(Uint8List pkRm, Uint8List plaintext,
    [Uint8List? aad]) {
  if (pkRm.length != _nPk) {
    throw ArgumentError(
        'box: public key must be $_nPk bytes, got ${pkRm.length}');
  }
  final session = draftNewSenderContext(_boxParams(Uint8List(0)), pkRm);
  final sealed = session.context.seal(plaintext, aad ?? Uint8List(0));
  return (enc: session.enc, ciphertext: sealed.ciphertext, tag: sealed.tag);
}

/// Open a box: verify the tag and decrypt, or throw.
Uint8List hpkeBoxOpen(
    Uint8List enc, Uint8List skRm, Uint8List ciphertext, Uint8List tag,
    [Uint8List? aad]) {
  if (enc.length != _nEnc) {
    throw ArgumentError('box: enc must be $_nEnc bytes, got ${enc.length}');
  }
  if (skRm.length != _nSk) {
    throw ArgumentError('box: seed must be $_nSk bytes, got ${skRm.length}');
  }
  if (tag.length != _nTag) {
    throw ArgumentError('box: tag must be $_nTag bytes, got ${tag.length}');
  }
  final receiver = draftNewReceiverContext(_boxParams(Uint8List(0)), enc, skRm);
  return receiver.open(ciphertext, tag, aad ?? Uint8List(0));
}

/// Serialize a sealed box to one transport blob: 0x01 || enc || ct || tag.
Uint8List hpkeBoxPack(HpkeBoxSealed sealed) {
  if (sealed.enc.length != _nEnc) {
    throw ArgumentError(
        'box: enc must be $_nEnc bytes, got ${sealed.enc.length}');
  }
  if (sealed.tag.length != _nTag) {
    throw ArgumentError(
        'box: tag must be $_nTag bytes, got ${sealed.tag.length}');
  }
  return concatBytes([
    Uint8List.fromList([hpkeBoxId]),
    sealed.enc,
    sealed.ciphertext,
    sealed.tag,
  ]);
}

/// Parse and open a packed box in one call.
Uint8List hpkeBoxUnpack(Uint8List blob, Uint8List skRm, [Uint8List? aad]) {
  if (blob.length < 1 + _nEnc + _nTag) {
    throw ArgumentError(
        'box: blob too short (${blob.length} bytes; minimum ${1 + _nEnc + _nTag})');
  }
  if (blob[0] != hpkeBoxId) {
    throw ArgumentError('box: unsupported box version ${blob[0]}');
  }
  final enc = Uint8List.sublistView(blob, 1, 1 + _nEnc);
  final tag = Uint8List.sublistView(blob, blob.length - _nTag);
  final ciphertext =
      Uint8List.sublistView(blob, 1 + _nEnc, blob.length - _nTag);
  return hpkeBoxOpen(enc, skRm, ciphertext, tag, aad);
}

/// Constant-time helper for applications that compare boxes (unused
/// internally; exported so callers don't reach for ==).
bool hpkeBoxEqual(Uint8List a, Uint8List b) => bytesEqual(a, b);
