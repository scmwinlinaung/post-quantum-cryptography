// SHAKE128/256 extendable-output functions (FIPS 202). ML-KEM, ML-DSA and
// SLH-DSA use these pervasively, so the streaming absorb/squeeze API matters
// more than convenience helpers.
//
// Rates: SHAKE128 -> 168 B, SHAKE256 -> 136 B. Domain byte 0x1f.

import 'dart:typed_data';

import 'keccak.dart';

/// A streaming SHAKE instance. Typical FIPS-algorithm usage:
///
/// ```dart
/// final xof = Shake256()..absorb(seed)..absorbFinal();
/// xof.squeezeInto(out1); // continues from the same output stream
/// xof.squeezeInto(out2);
/// ```
class ShakeXof {
  ShakeXof.shake128()
      : _sponge = KeccakSponge(rateBytes: 168, domainByte: 0x1f);
  ShakeXof.shake256()
      : _sponge = KeccakSponge(rateBytes: 136, domainByte: 0x1f);

  final KeccakSponge _sponge;

  /// Absorbs `data`. Must not be called after [absorbFinal].
  void absorb(Uint8List data) => _sponge.absorb(data);

  /// Seals absorption with multi-rate padding; after this the XOF produces
  /// an unbounded output stream.
  void absorbFinal() => _sponge.absorbFinal(Uint8List(0));

  /// Squeezes exactly `out.length` bytes from the output stream.
  void squeezeInto(Uint8List out) => _sponge.squeezeInto(out);

  /// Squeezes `n` bytes into a fresh buffer.
  Uint8List squeeze(int n) {
    final out = Uint8List(n);
    squeezeInto(out);
    return out;
  }
}

/// One-shot SHAKE128: absorbs `parts`, then squeezes `n` bytes.
Uint8List shake128(List<Uint8List> parts, int n) {
  final xof = ShakeXof.shake128();
  for (final part in parts) {
    xof.absorb(part);
  }
  xof.absorbFinal();
  return xof.squeeze(n);
}

/// One-shot SHAKE256: absorbs `parts`, then squeezes `n` bytes.
Uint8List shake256(List<Uint8List> parts, int n) {
  final xof = ShakeXof.shake256();
  for (final part in parts) {
    xof.absorb(part);
  }
  xof.absorbFinal();
  return xof.squeeze(n);
}
