// X-Wing: the ML-KEM-768 + X25519 hybrid KEM
// (draft-connolly-cfrg-xwing-kem, as implemented in noble-post-quantum).
//
// Construction (identical to the TS twin, which composes the same way):
//   - 32-byte ROOT SEED -> SHAKE256(seed, 96) -> [ML-KEM-768 seed 64 B ||
//     X25519 seed 32 B]; the composite secret key IS the root seed, so
//     decapsulate() re-derives both child keys on every call.
//   - publicKey = ek_mlkem || pk_x25519 (1216 B); cipherText = ct_mlkem ||
//     ct_x25519 (1120 B).
//   - Combiner: SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 ||
//     "\\.//^\\") — the X25519 parts are hashed, the ML-KEM parts are not
//     (ML-KEM already binds them internally).
//
// Unlike ML-KEM, decapsulate() CAN throw: a low-order X25519 ciphertext
// point raises ArgumentError (the draft forbids the all-zero X25519 secret).
//
// Ported from hybrid.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller).

import 'dart:typed_data';

import 'hashes/sha3.dart';
import 'hashes/shake.dart';
import 'ml_kem.dart';
import 'utils.dart';
import 'x25519.dart';

/// Domain-separation label: the ASCII bytes of `\.//^\`.
final Uint8List _xwingLabel = Uint8List.fromList([
  0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c, //
]);

/// A composite KEM built from ML-KEM-768 and X25519.
class HybridKem {
  const HybridKem();

  static const int seedLength = 32; // root seed = secret key
  static const int publicKeyLength = 1184 + 32; // ek_mlkem || pk_x25519
  static const int secretKeyLength = 32; // root seed
  static const int cipherTextLength = 1088 + 32; // ct_mlkem || ct_x25519
  static const int sharedSecretLength = 32;

  /// Encapsulation randomness: 32 B ML-KEM coins || 32 B X25519 ephemeral seed.
  static const int randomnessLength = 64;

  Uint8List _expandSeed(Uint8List rootSeed) {
    if (rootSeed.length != seedLength) {
      throw ArgumentError(
        'root seed must be $seedLength bytes, got ${rootSeed.length}',
      );
    }
    // One SHAKE256 stream split as mlKemSeed (64) || x25519Seed (32).
    return shake256([rootSeed], 64 + 32);
  }

  ({Uint8List publicKey, List<Uint8List> childSecrets}) _expandDecapsulationKey(
      Uint8List rootSeed) {
    final expanded = _expandSeed(rootSeed);
    final mlSeed = Uint8List.sublistView(expanded, 0, 64);
    final xSeed = Uint8List.sublistView(expanded, 64, 96);
    final kem = mlKem768.keygen(mlSeed);
    final xKeys = X25519.keygen(xSeed);
    final publicKey = Uint8List(publicKeyLength)
      ..setRange(0, 1184, kem.publicKey)
      ..setRange(1184, publicKeyLength, xKeys.publicKey);
    final childSecrets = [kem.secretKey, xKeys.secretKey];
    wipe(kem.publicKey);
    wipe(xKeys.publicKey);
    wipe(expanded);
    return (publicKey: publicKey, childSecrets: childSecrets);
  }

  /// Generates a keypair. `seed` (32 bytes) is the root seed; omit it to
  /// draw from the platform CSPRNG. The secret key IS the root seed, so the
  /// caller is free to store just those 32 bytes.
  KemKeyPair keygen([Uint8List? seed]) {
    final root = seed ?? randomBytes(seedLength);
    if (root.length != seedLength) {
      throw ArgumentError('seed must be $seedLength bytes, got ${root.length}');
    }
    final keys = _expandDecapsulationKey(root);
    wipe(keys.childSecrets[0]);
    wipe(keys.childSecrets[1]);
    return KemKeyPair(
      publicKey: keys.publicKey,
      secretKey: Uint8List.fromList(root),
    );
  }

  /// Derives the public key from a root-seed secret key (re-runs expansion).
  Uint8List getPublicKey(Uint8List secretKey) {
    return keygen(secretKey).publicKey;
  }

  /// Encapsulates to `publicKey` (1216 B). `randomness` (64 bytes) splits as
  /// 32 B ML-KEM coins || 32 B X25519 ephemeral seed; omit it to draw fresh
  /// randomness.
  EncapResult encapsulate(Uint8List publicKey, [Uint8List? randomness]) {
    if (publicKey.length != publicKeyLength) {
      throw ArgumentError(
        'publicKey must be $publicKeyLength bytes, got ${publicKey.length}',
      );
    }
    final rand = randomness ?? randomBytes(randomnessLength);
    if (rand.length != randomnessLength) {
      throw ArgumentError(
        'randomness must be $randomnessLength bytes, got ${rand.length}',
      );
    }
    final pkMlkem = Uint8List.sublistView(publicKey, 0, 1184);
    final pkX25519 = Uint8List.sublistView(publicKey, 1184, publicKeyLength);
    final mlkemCoins = Uint8List.sublistView(rand, 0, 32);
    final xSeed = Uint8List.fromList(
      Uint8List.sublistView(rand, 32, 64),
    ); // detach: X25519.keygen exports its seed verbatim
    final enc = mlKem768.encapsulate(pkMlkem, mlkemCoins);
    final ssX25519 = X25519.getSharedSecret(xSeed, pkX25519); // may throw
    final ctX25519 = X25519.getPublicKey(xSeed);
    final cipherText = Uint8List(cipherTextLength)
      ..setRange(0, 1088, enc.cipherText)
      ..setRange(1088, cipherTextLength, ctX25519);
    final sharedSecret = sha3_256([
      enc.sharedSecret,
      ssX25519,
      ctX25519,
      pkX25519,
      _xwingLabel,
    ]);
    wipe(enc.sharedSecret);
    wipe(ssX25519);
    wipe(xSeed);
    return EncapResult(cipherText: cipherText, sharedSecret: sharedSecret);
  }

  /// Recovers the shared secret. `secretKey` is the 32-byte root seed; both
  /// child keys are re-derived from it. Throws on malformed lengths and on
  /// low-order X25519 ciphertext points (unlike ML-KEM, which never throws).
  Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey) {
    if (cipherText.length != cipherTextLength) {
      throw ArgumentError(
        'cipherText must be $cipherTextLength bytes, got ${cipherText.length}',
      );
    }
    if (secretKey.length != secretKeyLength) {
      throw ArgumentError(
        'secretKey must be $secretKeyLength bytes, got ${secretKey.length}',
      );
    }
    final keys = _expandDecapsulationKey(secretKey);
    final skMlkem = keys.childSecrets[0];
    final skX25519 = keys.childSecrets[1];
    final ctMlkem = Uint8List.sublistView(cipherText, 0, 1088);
    final ctX25519 = Uint8List.sublistView(cipherText, 1088, cipherTextLength);
    final ssMlkem = mlKem768.decapsulate(ctMlkem, skMlkem);
    final ssX25519 = X25519.getSharedSecret(skX25519, ctX25519); // may throw
    final sharedSecret = sha3_256([
      ssMlkem,
      ssX25519,
      ctX25519,
      Uint8List.sublistView(keys.publicKey, 1184, publicKeyLength),
      _xwingLabel,
    ]);
    wipe(keys.childSecrets[0]);
    wipe(keys.childSecrets[1]);
    wipe(ssMlkem);
    wipe(ssX25519);
    return sharedSecret;
  }
}

/// X-Wing: ML-KEM-768 + X25519 hybrid KEM.
final HybridKem mlKem768X25519 = const HybridKem();
