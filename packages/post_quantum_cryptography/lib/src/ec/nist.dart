// NIST P-256 / P-384 short Weierstrass curves (SP 800-186, SEC 1) — owned
// pure-Dart implementation, the exact twin of the TS package's
// src/ec/nist.ts. The CG hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems)
// use these curves as "nominal groups": uncompressed SEC 1 point encodings,
// big-endian scalars, and X-coordinate-only shared secrets.
//
// Behavior (mirror of the TS twin):
//  - points are decoded/encoded in UNCOMPRESSED SEC 1 form (0x04 || x || y);
//    compressed encodings are rejected (the CG drafts never produce them);
//  - decoded points are range-checked and verified on-curve; a degenerate
//    all-zero shared secret or an out-of-range scalar throws ArgumentError;
//  - `keygen` derives the scalar by REJECTION SAMPLING over fixed-size
//    big-endian windows of the seed (CG RandomScalar): windows equal to 0 or
//    >= curve order are skipped; exhausting the seed throws;
//  - `getSharedSecret` returns the X coordinate of the shared point only
//    (CG ElementToSharedSecret), NOT x || y.
//
// NOT constant-time: Dart BigInt leaks timing (same caveat as x25519.dart,
// documented in SECURITY.md); hybrid shared secrets are hashed afterwards,
// but the scalar is still worth protecting — do not use where timing side
// channels apply.

import 'dart:typed_data';

import '../utils.dart';

/// Curve parameters (verified against the Wycheproof ECDH vectors and, via
/// the TS twin's node:crypto differential, OpenSSL — do not edit by hand).
class CurveParams {
  final BigInt p;
  final BigInt n;
  final BigInt b;
  final BigInt gx;
  final BigInt gy;
  final int fieldBytes; // Nscalar == Nss
  final int seedBytes; // rejection-sampling byte budget (CG Nseed)
  const CurveParams(this.p, this.n, this.b, this.gx, this.gy, this.fieldBytes,
      this.seedBytes);
}

final _p256Params = CurveParams(
  BigInt.parse(
      'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
      radix: 16),
  BigInt.parse(
      'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
      radix: 16),
  BigInt.parse(
      '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
      radix: 16),
  BigInt.parse(
      '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
      radix: 16),
  BigInt.parse(
      '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',
      radix: 16),
  32,
  128,
);

final _p384Params = CurveParams(
  BigInt.parse(
      'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff',
      radix: 16),
  BigInt.parse(
      'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
      radix: 16),
  BigInt.parse(
      'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef',
      radix: 16),
  BigInt.parse(
      'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7',
      radix: 16),
  BigInt.parse(
      '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f',
      radix: 16),
  48,
  48,
);

/// a = -3 short Weierstrass point in Jacobian coordinates (z = 0 is infinity).
class Jacobian {
  final BigInt x;
  final BigInt y;
  final BigInt z;
  const Jacobian(this.x, this.y, this.z);
}

final _jacobianInfinity = Jacobian(BigInt.one, BigInt.one, BigInt.zero);

Never _throwInvalid() =>
    throw ArgumentError('invalid private or public key received');

class EcPoint {
  final BigInt x;
  final BigInt y;
  const EcPoint(this.x, this.y);
}

/// One NIST curve's nominal-group operations (P-256 or P-384). Internal
/// building block of the CG hybrids — not exported from the package root.
class NistCurve {
  final CurveParams _c;
  final String name;
  final int fieldBytes;
  final int seedBytes;
  final int pointBytes;

  /// Registry-facing length aliases (the `p-256` / `p-384` rows describe
  /// these): the keygen seed is the rejection-sampling budget, the secret
  /// key and shared secret are field-element sized, the public key is an
  /// uncompressed SEC 1 point.
  int get seedLength => seedBytes;
  int get publicKeyLength => pointBytes;
  int get secretKeyLength => fieldBytes;
  int get sharedSecretLength => fieldBytes;

  /// Group order n (scalar range is [1, n); exposed for spec-defined
  /// derivation loops such as HPKE DeriveKeyPair's candidate scan).
  BigInt get order => _c.n;

  late final BigInt _p = _c.p;
  late final BigInt _n = _c.n;
  late final Jacobian _generator = Jacobian(_c.gx, _c.gy, BigInt.one);

  NistCurve._(this.name, this._c)
      : fieldBytes = _c.fieldBytes,
        seedBytes = _c.seedBytes,
        pointBytes = 1 + 2 * _c.fieldBytes;

  BigInt _mod(BigInt a) {
    // Dart's % is already non-negative for a positive modulus (unlike the
    // JS `%` — see the 0.3.1 _useHint lesson), but keep the explicit wrap so
    // the twin stays line-comparable with the TS mod.
    final r = a % _p;
    return r >= BigInt.zero ? r : r + _p;
  }

  /// Jacobian point doubling for a = -3 (SEC 1 / classic formulas).
  Jacobian _double(Jacobian q) {
    if (q.z == BigInt.zero || q.y == BigInt.zero) return _jacobianInfinity;
    final delta = _mod(q.z * q.z);
    final gamma = _mod(q.y * q.y);
    final beta = _mod(q.x * gamma);
    final alpha = _mod(BigInt.from(3) * (q.x - delta) * (q.x + delta));
    final beta8 = _mod(BigInt.from(8) * (gamma * gamma));
    final x3 = _mod(alpha * alpha - BigInt.from(8) * beta);
    final z3 = _mod((q.y + q.z) * (q.y + q.z) - gamma - delta);
    final y3 = _mod(alpha * (BigInt.from(4) * beta - x3) - beta8);
    return Jacobian(x3, y3, z3);
  }

  /// General Jacobian addition.
  Jacobian _add(Jacobian a, Jacobian b) {
    if (a.z == BigInt.zero) return b;
    if (b.z == BigInt.zero) return a;
    final z1z1 = _mod(a.z * a.z);
    final z2z2 = _mod(b.z * b.z);
    final u1 = _mod(a.x * z2z2);
    final u2 = _mod(b.x * z1z1);
    final s1 = _mod(a.y * b.z * z2z2);
    final s2 = _mod(b.y * a.z * z1z1);
    final h = _mod(u2 - u1);
    final r = _mod(s2 - s1);
    if (h == BigInt.zero) {
      return r == BigInt.zero ? _double(a) : _jacobianInfinity;
    }
    final hh = _mod(h * h);
    final hhh = _mod(h * hh);
    final u1hh = _mod(u1 * hh);
    final x3 = _mod(r * r - hhh - BigInt.from(2) * u1hh);
    final y3 = _mod(r * (u1hh - x3) - s1 * hhh);
    final z3 = _mod(a.z * b.z * h);
    return Jacobian(x3, y3, z3);
  }

  EcPoint _toAffine(Jacobian q) {
    if (q.z == BigInt.zero) {
      throw ArgumentError('point at infinity');
    }
    final zInv = q.z.modPow(_p - BigInt.from(2), _p);
    final zInv2 = _mod(zInv * zInv);
    final zInv3 = _mod(zInv2 * zInv);
    return EcPoint(_mod(q.x * zInv2), _mod(q.y * zInv3));
  }

  BigInt _validateScalar(BigInt scalar) {
    if (scalar <= BigInt.zero || scalar >= _n) _throwInvalid();
    return scalar;
  }

  /// Classic MSB-first double-and-add: double the accumulator, then add the
  /// point on a set bit. The group order's bit length bounds every valid
  /// scalar (_validateScalar rejects s >= n before we get here).
  Jacobian _scalarMult(Jacobian point, BigInt scalar) {
    var acc = _jacobianInfinity;
    for (var t = _n.bitLength - 1; t >= 0; t--) {
      acc = _double(acc);
      if ((scalar >> t) & BigInt.one == BigInt.one) acc = _add(acc, point);
    }
    return acc;
  }

  /// Scalar multiplication by the generator (keygen / ephemeral keys).
  EcPoint scalarBaseMult(BigInt scalar) {
    return _toAffine(_scalarMult(_generator, _validateScalar(scalar)));
  }

  /// Shared-point multiplication for arbitrary valid peer points.
  EcPoint scalarMultPoint(BigInt scalar, EcPoint point) {
    return _toAffine(_scalarMult(
        Jacobian(point.x, point.y, BigInt.one), _validateScalar(scalar)));
  }

  /// Uncompressed SEC 1 encode.
  Uint8List encodePoint(EcPoint q) {
    final out = Uint8List(pointBytes);
    out[0] = 0x04;
    _writeBE(out, q.x, 1, fieldBytes);
    _writeBE(out, q.y, 1 + fieldBytes, fieldBytes);
    return out;
  }

  EcPoint decodePoint(Uint8List bytes) {
    assertLen(bytes, pointBytes, 'point');
    if (bytes[0] != 0x04) _throwInvalid();
    final x = bytesToNumberBE(Uint8List.sublistView(bytes, 1, 1 + fieldBytes));
    final y = bytesToNumberBE(Uint8List.sublistView(bytes, 1 + fieldBytes));
    if (x >= _p || y >= _p) _throwInvalid();
    // On-curve: y^2 = x^3 - 3x + b (cofactor 1, so this is also the
    // subgroup check — no small-subgroup sanitize step exists on P-256/P-384).
    final lhs = _mod(y * y);
    final rhs = _mod((x * x + _mod(-BigInt.from(3))) * x + _c.b);
    if (lhs != rhs) _throwInvalid();
    return EcPoint(x, y);
  }

  /// CG RandomScalar: rejection-sample one scalar from fixed-size windows.
  BigInt randomScalarFromSeed(Uint8List seed) {
    for (var start = 0, end = fieldBytes;; start = end, end += fieldBytes) {
      if (end > seed.length) {
        throw ArgumentError('rejection sampling failed');
      }
      final sk = bytesToNumberBE(Uint8List.sublistView(seed, start, end));
      if (sk > BigInt.zero && sk < _n) return sk;
    }
  }

  /// X-coordinate as fixed-length big-endian bytes (CG shared-secret form).
  Uint8List encodeSharedSecret(BigInt x) {
    final out = Uint8List(fieldBytes);
    _writeBE(out, x, 0, fieldBytes);
    return out;
  }

  /// Keypair; `seed` is [seedBytes] of rejection-sampling material; omit it
  /// to draw from the platform CSPRNG. The secret key is the scalar encoded
  /// big-endian ([fieldBytes] bytes).
  ({Uint8List publicKey, Uint8List secretKey}) keygen([Uint8List? seed]) {
    final material = seed ?? randomBytes(seedBytes);
    assertLen(material, seedBytes, 'seed');
    final scalar = randomScalarFromSeed(material);
    final secretKey = Uint8List(fieldBytes);
    _writeBE(secretKey, scalar, 0, fieldBytes);
    final publicKey = encodePoint(scalarBaseMult(scalar));
    return (publicKey: publicKey, secretKey: secretKey);
  }

  /// Uncompressed SEC 1 public key for big-endian scalar bytes.
  Uint8List getPublicKey(Uint8List secretKey) {
    assertLen(secretKey, fieldBytes, 'secretKey');
    return encodePoint(scalarBaseMult(bytesToNumberBE(secretKey)));
  }

  /// X coordinate of the shared point as [fieldBytes] big-endian bytes.
  /// Throws ArgumentError on invalid scalars or peer points.
  Uint8List getSharedSecret(Uint8List secretKey, Uint8List publicKey) {
    assertLen(secretKey, fieldBytes, 'secretKey');
    final point = decodePoint(publicKey);
    final shared = scalarMultPoint(bytesToNumberBE(secretKey), point);
    return encodeSharedSecret(shared.x);
  }

  /// CG encapsulation over this group. Throws on invalid peer points.
  ({Uint8List sharedSecret, Uint8List cipherText}) encapsulate(
      Uint8List publicKey,
      [Uint8List? seed]) {
    final ek = keygen(seed);
    final sharedSecret = getSharedSecret(ek.secretKey, publicKey); // may throw
    return (sharedSecret: sharedSecret, cipherText: ek.publicKey);
  }

  /// CG decapsulation. Throws on invalid ciphertext points.
  Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey) {
    return getSharedSecret(secretKey, cipherText);
  }
}

/// Big-endian write of a BigInt into [bytes] at [offset], exactly [length].
void _writeBE(Uint8List bytes, BigInt value, int offset, int length) {
  var v = value;
  for (var i = length - 1; i >= 0; i--) {
    bytes[offset + i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
}

BigInt bytesToNumberBE(Uint8List bytes) {
  var r = BigInt.zero;
  for (final b in bytes) {
    r = (r << 8) | BigInt.from(b);
  }
  return r;
}

/// NIST P-256 (secp256r1 / prime256v1) nominal group.
final NistCurve p256 = NistCurve._('P-256', _p256Params);

/// NIST P-384 (secp384r1) nominal group.
final NistCurve p384 = NistCurve._('P-384', _p384Params);
