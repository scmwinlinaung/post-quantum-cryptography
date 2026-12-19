// X25519 Diffie-Hellman (RFC 7748), Curve25519 in Montgomery form.
//
// Behavior mirrors @noble/curves' Montgomery ECDH (the TS twin's backend):
//  - the peer u-coordinate's most significant bit is masked and
//    non-canonical encodings are reduced mod p;
//  - the five known low-order u-coordinates are rejected BEFORE the ladder
//    runs (libsodium's blocklist), and an all-zero result is rejected after
//    it — both throw instead of returning a useless shared secret;
//  - `keygen` returns the RAW seed bytes as the secret key (clamping happens
//    inside the ladder), which is what the X-Wing hybrid relies on.
//
// NOT constant-time: Dart BigInt leaks timing. This is documented in
// SECURITY.md; X-Wing's shared secrets are then hashed, but the scalar is
// still worth protecting — do not use where timing side channels apply.

import 'dart:typed_data';

import 'ml_kem.dart' show KemKeyPair;
import 'utils.dart';

const int _keyLen = 32;

final BigInt _p = (BigInt.one << 255) - BigInt.from(19);
final BigInt _lowOrder1 = _p - BigInt.one;
// Order-8 points on the curve / quadratic twist (libsodium blocklist).
final BigInt _lowOrder4 = BigInt.parse(
  '325606250916557431795983626356110631294008115727848805560023387167927233504',
);
final BigInt _lowOrder5 = BigInt.parse(
  '39382357235489614581723060781553021112529911719440698176882885853963445705823',
);

BigInt _modP(BigInt a) => a % _p; // Dart % is non-negative for positive modulus

/// Little-endian unsigned integer from `bytes[start]`..`bytes[end]`.
BigInt _bytesToNumberLE(Uint8List bytes, [int start = 0, int? end_]) {
  final end = end_ ?? bytes.length;
  BigInt r = BigInt.zero;
  for (int i = end - 1; i >= start; i--) {
    r = (r << 8) | BigInt.from(bytes[i]);
  }
  return r;
}

Uint8List _numberToBytesLE(BigInt n, int length) {
  final out = Uint8List(length);
  var v = n;
  for (int i = 0; i < length; i++) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}

/// RFC 7748 §5: clamp the scalar byte string in place.
Uint8List _clampScalar(Uint8List scalar) {
  final k = Uint8List.fromList(scalar);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return k;
}

/// RFC 7748 §5 Montgomery ladder: returns x_2 / z_2 as a field element.
BigInt _ladder(BigInt u, BigInt k) {
  final x1 = u;
  var x2 = BigInt.one;
  var z2 = BigInt.zero;
  var x3 = u;
  var z3 = BigInt.one;
  var swap = 0;
  for (int t = 254; t >= 0; t--) {
    final kt = (k >> t) & BigInt.one == BigInt.one ? 1 : 0;
    swap ^= kt;
    if (swap == 1) {
      (x2, x3) = (x3, x2);
      (z2, z3) = (z3, z2);
    }
    swap = kt;

    final a = _modP(x2 + z2);
    final aa = _modP(a * a);
    final b = _modP(x2 - z2);
    final bb = _modP(b * b);
    final e = _modP(aa - bb);
    final c = _modP(x3 + z3);
    final d = _modP(x3 - z3);
    final da = _modP(d * a);
    final cb = _modP(c * b);
    final dacb = _modP(da + cb);
    final daCb = _modP(da - cb);
    x3 = _modP(dacb * dacb);
    z3 = _modP(x1 * _modP(daCb * daCb));
    x2 = _modP(aa * bb);
    z2 = _modP(e * _modP(aa + _modP(BigInt.from(121665) * e)));
  }
  if ((k & BigInt.one) == BigInt.one) {
    (x2, x3) = (x3, x2);
    (z2, z3) = (z3, z2);
  }
  final z2Inv = z2.modPow(_p - BigInt.from(2), _p);
  return _modP(x2 * z2Inv);
}

BigInt _decodeU(Uint8List u) {
  if (u.length != _keyLen) {
    throw ArgumentError('uCoordinate must be $_keyLen bytes, got ${u.length}');
  }
  final uu = Uint8List.fromList(u);
  uu[31] &= 127; // X25519 masks the most significant bit
  return _modP(_bytesToNumberLE(uu));
}

BigInt _decodeScalar(Uint8List scalar) {
  if (scalar.length != _keyLen) {
    throw ArgumentError('scalar must be $_keyLen bytes, got ${scalar.length}');
  }
  return _bytesToNumberLE(_clampScalar(scalar));
}

Never _throwInvalid() {
  throw ArgumentError('invalid private or public key received');
}

/// X25519 key agreement (RFC 7748). All methods are synchronous; a [seed] or
/// secret key is used raw (the ladder clamps it internally).
class X25519 {
  /// RFC 7748 scalar multiplication against an arbitrary u-coordinate.
  /// Throws on low-order peer points and all-zero results.
  static Uint8List scalarMult(Uint8List scalar, Uint8List u) {
    final pointU = _decodeU(u);
    if (pointU == BigInt.zero ||
        pointU == BigInt.one ||
        pointU == _lowOrder1 ||
        pointU == _lowOrder4 ||
        pointU == _lowOrder5) {
      _throwInvalid();
    }
    final pu = _ladder(pointU, _decodeScalar(scalar));
    if (pu == BigInt.zero) {
      _throwInvalid();
    }
    return _numberToBytesLE(pu, _keyLen);
  }

  /// Public key for a secret key: scalar multiplication by the base point
  /// u=9. Secret key bytes are used raw (clamped internally).
  static Uint8List getPublicKey(Uint8List secretKey) {
    final gu = Uint8List(_keyLen)..[0] = 9;
    return scalarMult(secretKey, gu);
  }

  /// Diffie-Hellman shared secret. Throws on low-order public keys and
  /// all-zero results (unlike ML-KEM's implicit rejection — callers of the
  /// X-Wing hybrid should let this propagate, matching the spec).
  static Uint8List getSharedSecret(Uint8List secretKey, Uint8List publicKey) =>
      scalarMult(secretKey, publicKey);

  /// Generates a keypair. `seed` (32 bytes) is used verbatim as the secret
  /// key (no clamping at rest); omit it to draw from the platform CSPRNG.
  static KemKeyPair keygen([Uint8List? seed]) {
    final sk = seed ?? randomBytes(_keyLen);
    if (sk.length != _keyLen) {
      throw ArgumentError('seed must be $_keyLen bytes, got ${sk.length}');
    }
    final publicKey = getPublicKey(sk);
    // The exported secret key must not alias caller-owned bytes.
    return KemKeyPair(publicKey: publicKey, secretKey: Uint8List.fromList(sk));
  }
}
