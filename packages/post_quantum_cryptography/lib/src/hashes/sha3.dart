// SHA3-256/384/512 (FIPS 202). Fixed-output hashes built on the Keccak
// sponge. Rates: 256 -> 136 B, 384 -> 104 B, 512 -> 72 B.

import 'dart:typed_data';

import 'keccak.dart';

Uint8List _sha3(int rateBytes, List<Uint8List> parts, int outLen) {
  final sponge = KeccakSponge(rateBytes: rateBytes, domainByte: 0x06);
  for (final part in parts) {
    sponge.absorb(part);
  }
  sponge.absorbFinal(Uint8List(0));
  final out = Uint8List(outLen);
  sponge.squeezeInto(out);
  return out;
}

/// SHA3-256 over the concatenation of `parts`.
Uint8List sha3_256(List<Uint8List> parts) => _sha3(136, parts, 32);

/// SHA3-384 over the concatenation of `parts`.
Uint8List sha3_384(List<Uint8List> parts) => _sha3(104, parts, 48);

/// SHA3-512 over the concatenation of `parts`.
Uint8List sha3_512(List<Uint8List> parts) => _sha3(72, parts, 64);

/// Streaming SHA-3 instance — the Dart twin of the TS package's `Keccak`
/// class, with the same surface shape as the Dart SHA-2 streaming classes.
/// Create via [Sha3.sha3_256] (or 384/512), absorb with [update] (chainable),
/// finish with [digest]. Instances are single-use: digest() consumes them.
class Sha3 {
  Sha3._(this._rate, this._outLen);

  /// `sha3_256(...parts)` as a streaming instance (rate 136).
  factory Sha3.sha3_256() => Sha3._(136, 32);

  /// `sha3_384(...parts)` as a streaming instance (rate 104).
  factory Sha3.sha3_384() => Sha3._(104, 48);

  /// `sha3_512(...parts)` as a streaming instance (rate 72).
  factory Sha3.sha3_512() => Sha3._(72, 64);

  /// Bytes absorbed per permutation: 136/104/72.
  final int _rate;
  final int _outLen;
  late final KeccakSponge _sponge =
      KeccakSponge(rateBytes: _rate, domainByte: 0x06);
  bool _digested = false;

  /// Absorbs `data`; chainable. Throws after [digest].
  Sha3 update(Uint8List data) {
    if (_digested) throw StateError('digest was already called');
    _sponge.absorb(data);
    return this;
  }

  /// Fixed-output finish: returns the configured digest length. The instance
  /// cannot absorb afterwards.
  Uint8List digest() {
    if (_digested) throw StateError('digest was already called');
    _digested = true;
    final out = Uint8List(_outLen);
    _sponge.absorbFinal(Uint8List(0));
    _sponge.squeezeInto(out);
    return out;
  }

  /// Digest length: 32/48/64.
  int get outputLen => _outLen;
}
