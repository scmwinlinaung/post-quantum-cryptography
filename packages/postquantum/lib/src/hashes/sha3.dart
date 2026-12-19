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
