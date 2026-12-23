// Hybrid KEMs: X-Wing plus the CG "curve-growing" hybrids
// (draft-irtf-cfrg-concrete-hybrid-kems, as implemented in
// noble-post-quantum).
//
// Construction (X-Wing shown; the CG hybrids have the same shape):
//   - 32-byte ROOT SEED -> SHAKE256(seed, 96) -> [ML-KEM-768 seed 64 B ||
//     X25519 seed 32 B]; the composite secret key IS the root seed, so
//     decapsulate() re-derives both child keys on every call.
//   - publicKey = ek_mlkem || pk_x25519 (1216 B); cipherText = ct_mlkem ||
//     ct_x25519 (1120 B).
//   - Combiner: SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 ||
//     "\\.//^\\") — the X25519 parts are hashed, the ML-KEM parts are not
//     (ML-KEM already binds them internally).
//
// The CG hybrids (MLKEM768-P256, MLKEM1024-P384) differ from X-Wing in the
// classical component: a NIST curve nominal group with rejection-sampled
// scalars, uncompressed SEC 1 points, X-coordinate-only shared secrets, and
// a SHAKE256 expansion of 64 + curveSeed bytes (the curve seed is only a
// rejection-sampling budget, not the exported key).
//
// Unlike ML-KEM, decapsulate() CAN throw: a low-order X25519 ciphertext
// point raises ArgumentError (the draft forbids the all-zero X25519 secret),
// and the CG hybrids raise ArgumentError on any off-curve or out-of-range
// ciphertext point. A tampered ML-KEM half never throws — deterministic
// implicit rejection.
//
// Ported from hybrid.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller).

import 'dart:typed_data';

import 'ec/nist.dart';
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

// ---- CG hybrids (draft-irtf-cfrg-concrete-hybrid-kems) ---------------------
//
// Same combiner shape as X-Wing, but the classical side is a NIST curve
// "nominal group": the curve seed from the SHAKE256 expansion is only a
// rejection-sampling budget (CG Nseed = 128 for P-256, 48 for P-384), the
// shared secret is the X coordinate of the shared point, and points are
// uncompressed SEC 1. Verified byte-exact against the draft's Appendix A
// vectors (10 cases per instance, vendored under vectors/hybrids/).

/// CG-framework hybrid KEM combining ML-KEM with a NIST-curve nominal group
/// (P-256 or P-384). Same API surface as [HybridKem]; lengths are instance
/// getters because the two parameter sets differ.
class CgHybridKem {
  final String _label;
  final MlKem _kem;
  final NistCurve _curve;

  /// ML-KEM half sizes (ek/ct), needed to split the composite encodings.
  final int _mlkemPkLen;
  final int _mlkemCtLen;

  CgHybridKem._(
      this._label, this._kem, this._curve, this._mlkemPkLen, this._mlkemCtLen);

  final int seedLength = 32; // root seed = secret key
  int get publicKeyLength => _mlkemPkLen + _curve.pointBytes; // 1249 / 1665
  final int secretKeyLength = 32; // root seed
  int get cipherTextLength => _mlkemCtLen + _curve.pointBytes; // 1153 / 1665
  final int sharedSecretLength = 32;

  /// Encapsulation randomness: 32 B ML-KEM coins || Nseed curve bytes
  /// (160 for the P-256 set, 80 for the P-384 set).
  int get randomnessLength => 32 + _curve.seedBytes;

  Uint8List _expandSeed(Uint8List rootSeed) {
    if (rootSeed.length != seedLength) {
      throw ArgumentError(
        'root seed must be $seedLength bytes, got ${rootSeed.length}',
      );
    }
    // One SHAKE256 stream split as mlKemSeed (64) || curveSeed (nseed).
    return shake256([rootSeed], 64 + _curve.seedBytes);
  }

  ({Uint8List publicKey, List<Uint8List> childSecrets}) _expandDecapsulationKey(
      Uint8List rootSeed) {
    final expanded = _expandSeed(rootSeed);
    final mlSeed = Uint8List.sublistView(expanded, 0, 64);
    final curveSeed = Uint8List.sublistView(expanded, 64, expanded.length);
    final kem = _kem.keygen(mlSeed);
    // curve.keygen rejection-samples the scalar from the trailing bytes.
    final cKeys = _curve.keygen(curveSeed);
    final publicKey = Uint8List(publicKeyLength)
      ..setRange(0, _mlkemPkLen, kem.publicKey)
      ..setRange(_mlkemPkLen, publicKeyLength, cKeys.publicKey);
    final childSecrets = [kem.secretKey, cKeys.secretKey];
    wipe(kem.publicKey);
    wipe(cKeys.publicKey);
    wipe(expanded);
    return (publicKey: publicKey, childSecrets: childSecrets);
  }

  Uint8List _combiner(Uint8List ssMlkem, Uint8List ssCurve, Uint8List ctCurve,
      Uint8List pkCurve) {
    final label = Uint8List.fromList(_label.codeUnits);
    return sha3_256([ssMlkem, ssCurve, ctCurve, pkCurve, label]);
  }

  /// Generates a keypair. `seed` (32 bytes) is the root seed; omit it to
  /// draw from the platform CSPRNG. The secret key IS the root seed.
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

  /// Encapsulates to `publicKey`. `randomness` splits as 32 B ML-KEM coins
  /// || Nseed curve rejection-sampling bytes; omit it to draw fresh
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
    final pkMlkem = Uint8List.sublistView(publicKey, 0, _mlkemPkLen);
    final pkCurve =
        Uint8List.sublistView(publicKey, _mlkemPkLen, publicKeyLength);
    final enc = _kem.encapsulate(pkMlkem, Uint8List.sublistView(rand, 0, 32));
    final curveEnc =
        _curve.encapsulate(pkCurve, Uint8List.sublistView(rand, 32));
    final cipherText = Uint8List(cipherTextLength)
      ..setRange(0, _mlkemCtLen, enc.cipherText)
      ..setRange(_mlkemCtLen, cipherTextLength, curveEnc.cipherText);
    final sharedSecret = _combiner(
      enc.sharedSecret,
      curveEnc.sharedSecret,
      curveEnc.cipherText,
      pkCurve,
    );
    wipe(enc.sharedSecret);
    wipe(curveEnc.sharedSecret);
    return EncapResult(cipherText: cipherText, sharedSecret: sharedSecret);
  }

  /// Recovers the shared secret. `secretKey` is the 32-byte root seed; both
  /// child keys are re-derived from it. Throws ArgumentError on malformed
  /// lengths and on off-curve / out-of-range ciphertext points (unlike
  /// ML-KEM, which never throws — a tampered ML-KEM half implicitly rejects
  /// deterministically).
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
    final skCurve = keys.childSecrets[1];
    final ctCurve =
        Uint8List.sublistView(cipherText, _mlkemCtLen, cipherTextLength);
    final ssMlkem = _kem.decapsulate(
      Uint8List.sublistView(cipherText, 0, _mlkemCtLen),
      skMlkem,
    );
    final ssCurve = _curve.decapsulate(ctCurve, skCurve); // may throw
    final sharedSecret = _combiner(
      ssMlkem,
      ssCurve,
      ctCurve,
      Uint8List.sublistView(keys.publicKey, _mlkemPkLen, publicKeyLength),
    );
    wipe(keys.childSecrets[0]);
    wipe(keys.childSecrets[1]);
    wipe(ssMlkem);
    wipe(ssCurve);
    return sharedSecret;
  }
}

/// MLKEM768-P256: ML-KEM-768 + P-256 hybrid KEM (CG framework).
final CgHybridKem mlKem768P256 = CgHybridKem._(
  'MLKEM768-P256',
  mlKem768,
  p256,
  1184,
  1088,
);

/// MLKEM1024-P384: ML-KEM-1024 + P-384 hybrid KEM (CG framework).
final CgHybridKem mlKem1024P384 = CgHybridKem._(
  'MLKEM1024-P384',
  mlKem1024,
  p384,
  1568,
  1568,
);
