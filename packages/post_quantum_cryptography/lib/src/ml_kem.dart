// ML-KEM: Module-Lattice-based Key Encapsulation Mechanism (FIPS 203),
// a.k.a. CRYSTALS-Kyber.
//
// Decapsulate NEVER throws on a wrong ciphertext: it returns an
// implicit-rejection shared secret (FIPS 203 Algorithms 18/21), which is
// the CCA-security property applications should rely on.
//
// Ported from ml-kem.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller), with hash/XOF calls wired to this package's own
// FIPS 202 implementation so both twins share identical semantics.

import 'dart:typed_data';

import 'crystals.dart';
import 'hashes/sha3.dart';
import 'hashes/shake.dart';
import 'utils.dart';

const int _n = 256;
const int _q = 3329;
const int _f = 3303; // 128^-1 mod q
const int _rootOfUnity = 17; // primitive 256th root of unity mod q

/// ML-KEM parameter set (FIPS 203 Table 2).
class MlKemParams {
  const MlKemParams({
    required this.name,
    required this.k,
    required this.eta1,
    required this.eta2,
    required this.du,
    required this.dv,
  });

  final String name;

  /// Module rank.
  final int k;

  /// CBD parameter for secret-key noise.
  final int eta1;

  /// CBD parameter for error noise.
  final int eta2;

  /// Compression width for the u vector.
  final int du;

  /// Compression width for the v polynomial.
  final int dv;
}

/// Key pair with fresh, caller-owned buffers.
class KemKeyPair {
  const KemKeyPair({required this.publicKey, required this.secretKey});

  final Uint8List publicKey;
  final Uint8List secretKey;
}

/// Result of encapsulation: ciphertext plus the encapsulated shared secret.
class EncapResult {
  const EncapResult({required this.cipherText, required this.sharedSecret});

  final Uint8List cipherText;
  final Uint8List sharedSecret;
}

/// Poly coefficients stay reduced in [0, Q), so 12 bits suffice; the
/// concrete storage is Uint16List (a subtype of `List<int>`, the type the
/// shared Crystals/NTT layer works in — ML-DSA uses Int32List instead).
typedef _Poly = List<int>;

// FIPS 203 compress/decompress. d=12 is ByteEncode12 (not lossy): ByteDecode12
// reduces mod q so the encapsulate() modulus check actually rejects malformed
// coefficients like 4095.
PolyCoder _compressCoder(Crystals cr, int d) {
  if (d >= 12) {
    return cr.bitsCoder(
      d,
      encode: (i) => i,
      decode: (i) => i >= _q ? i - _q : i,
    );
  }
  final a = 1 << (d - 1);
  final halfQ = _q / 2; // 1664.5 — matches noble's float division + truncation
  return cr.bitsCoder(
    d,
    encode: (i) => (((i << d) + halfQ) / _q).truncate(),
    decode: (i) => (i * _q + a) >>> d,
  );
}

// FIPS 203: product of degree-one polys w.r.t. the quadratic modulus.
// Reduce a1*b1 before multiplying by zeta so every intermediate stays int32.
(int, int) _baseCaseMultiply(
    Crystals cr, int a0, int a1, int b0, int b1, int zeta) {
  final c0 = cr.mod(cr.mod(a1 * b1) * zeta + a0 * b0);
  final c1 = cr.mod(a0 * b1 + a1 * b0);
  return (c0, c1);
}

/// In-place product of two polynomials already in NTT form (`f` mutated).
_Poly _multiplyNTTs(Crystals cr, _Poly f, _Poly g) {
  for (int i = 0; i < _n ~/ 2; i++) {
    int z = cr.nttZetas[64 + (i >> 1)];
    if (i & 1 == 1) z = -z;
    final (c0, c1) = _baseCaseMultiply(
        cr, f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1], cr.mod(z));
    f[2 * i] = c0;
    f[2 * i + 1] = c1;
  }
  return f;
}

void _polyAdd(_Poly a, _Poly b) {
  for (int i = 0; i < _n; i++) {
    final r = a[i] + b[i];
    a[i] = r >= _q ? r - _q : r;
  }
}

void _polySub(_Poly a, _Poly b) {
  for (int i = 0; i < _n; i++) {
    final r = a[i] - b[i];
    a[i] = r < 0 ? r + _q : r;
  }
}

/// FIPS 203 Algorithm 7: rejection-sample a uniform poly in NTT form from
/// seed||j||i bytes already bound on the XOF reader (blocks of 168 B, a
/// multiple of 3).
_Poly _sampleNTT(XofBlockReader xof) {
  final r = Uint16List(_n);
  for (int j = 0; j < _n;) {
    final b = xof.read();
    if (b.length % 3 != 0) {
      throw StateError('SampleNTT: unaligned block');
    }
    for (int i = 0; j < _n && i + 3 <= b.length; i += 3) {
      final d1 = ((b[i] >> 0) | (b[i + 1] << 8)) & 0xfff;
      final d2 = ((b[i + 1] >> 4) | (b[i + 2] << 4)) & 0xfff;
      if (d1 < _q) {
        r[j++] = d1;
      }
      if (j < _n && d2 < _q) {
        r[j++] = d2;
      }
    }
  }
  return r;
}

/// FIPS 203 Algorithm 8: centered binomial distribution. `buf` holds the
/// PRF output of exactly 64*eta bytes.
_Poly _sampleCBDBytes(Crystals cr, Uint8List buf, int eta) {
  final r = Uint16List(_n);
  int len = 0, p = 0, bb = 0, t0 = 0;
  for (final byte in buf) {
    int b = byte;
    for (int j = 0; j < 8; j++) {
      bb += b & 1;
      b >>= 1;
      len += 1;
      if (len == eta) {
        t0 = bb;
        bb = 0;
      } else if (len == 2 * eta) {
        r[p++] = cr.mod(t0 - bb);
        bb = 0;
        len = 0;
      }
    }
  }
  if (len != 0) {
    throw StateError('sampleCBD: leftover bits: $len');
  }
  return r;
}

_Poly _sampleCBD(Crystals cr, Uint8List seed, int nonce, int eta) {
  final prfOut = shake256([
    seed,
    Uint8List.fromList([nonce])
  ], (eta * _n) ~/ 4);
  return _sampleCBDBytes(cr, prfOut, eta);
}

/// A concrete ML-KEM instance (ML-KEM-512/768/1024). All operations are
/// synchronous; randomness comes from the platform CSPRNG unless a seed /
/// message is supplied explicitly.
class MlKem {
  MlKem(this.p)
      : _cr = Crystals(
          N: _n,
          Q: _q,
          F: _f,
          rootOfUnity: _rootOfUnity,
          brvBits: 7,
          isKyber: true,
          newPoly: Uint16List.new,
        ) {
    _poly1 = _compressCoder(_cr, 1);
    _polyV = _compressCoder(_cr, p.dv);
    _polyU = _compressCoder(_cr, p.du);
    _kpkePublicBytesLen = 12 * (_n ~/ 8) * p.k + 32;
    _kpkeSecretBytesLen = 12 * (_n ~/ 8) * p.k;
    _cipherBytesLen = p.du * (_n ~/ 8) * p.k + p.dv * (_n ~/ 8);
    seedLength = 64;
    msgLength = 32;
    publicKeyLength = _kpkePublicBytesLen;
    secretKeyLength = _kpkeSecretBytesLen + _kpkePublicBytesLen + 32 + 32;
    cipherTextLength = _cipherBytesLen;
    sharedSecretLength = 32;
  }

  final MlKemParams p;
  final Crystals _cr;
  late final PolyCoder _poly1;
  late final PolyCoder _polyV;
  late final PolyCoder _polyU;
  late final int _kpkePublicBytesLen;
  late final int _kpkeSecretBytesLen;
  late final int _cipherBytesLen;

  /// Registry lengths in bytes.
  late final int seedLength; // 64 (d || z)
  late final int msgLength; // 32 (encapsulation randomness m)
  late final int publicKeyLength;
  late final int secretKeyLength;
  late final int cipherTextLength;
  late final int sharedSecretLength;

  // ---- K-PKE (FIPS 203 Algorithms 13-15) ----------------------------------

  (Uint8List, Uint8List) _kpkeKeygen(Uint8List seed32) {
    if (seed32.length != 32) {
      throw ArgumentError('seed must be 32 bytes');
    }
    // Algorithm 13 appends the parameter-set byte k before G(d || k), so the
    // same seed under different sets yields unrelated keys.
    final seedDst = Uint8List(33)
      ..setRange(0, 32, seed32)
      ..[32] = p.k;
    final seedHash = sha3_512([seedDst]);
    final rho = Uint8List.sublistView(seedHash, 0, 32);
    final sigma = Uint8List.sublistView(seedHash, 32, 64);
    final sHat = <_Poly>[];
    final tHat = <_Poly>[];
    for (int i = 0; i < p.k; i++) {
      sHat.add(_cr.nttEncode(_sampleCBD(_cr, sigma, i, p.eta1)));
    }
    final x = Xof.shake128(rho);
    for (int i = 0; i < p.k; i++) {
      final e = _cr.nttEncode(_sampleCBD(_cr, sigma, p.k + i, p.eta1));
      for (int j = 0; j < p.k; j++) {
        final aji = _sampleNTT(x.get(j, i)); // A[i][j] via transposed access
        _polyAdd(e, _multiplyNTTs(_cr, aji, sHat[j]));
      }
      tHat.add(e); // t = A ∘ s + e
    }
    x.clean();
    final publicKey = Uint8List(_kpkePublicBytesLen);
    final tHatBytes = _vecEncode(_poly12, tHat);
    publicKey.setRange(0, tHatBytes.length, tHatBytes);
    publicKey.setRange(tHatBytes.length, publicKey.length, rho);
    final secretKey = _vecEncode(_poly12, sHat);
    return (publicKey, secretKey);
  }

  late final PolyCoder _poly12 = _cr.bitsCoder(
    12,
    encode: (i) => i,
    decode: (i) => i >= _q ? i - _q : i,
  );

  Uint8List _vecEncode(PolyCoder c, List<_Poly> polys) {
    final out = Uint8List(c.bytesLen * polys.length);
    for (int i = 0; i < polys.length; i++) {
      final b = c.encode(polys[i]);
      out.setRange(i * c.bytesLen, (i + 1) * c.bytesLen, b);
    }
    return out;
  }

  List<_Poly> _vecDecode(PolyCoder c, Uint8List bytes) {
    if (bytes.length != c.bytesLen * (bytes.length ~/ c.bytesLen)) {
      throw ArgumentError('vecDecode: wrong length');
    }
    final r = <_Poly>[];
    for (int i = 0; i + c.bytesLen <= bytes.length; i += c.bytesLen) {
      r.add(c.decode(Uint8List.sublistView(bytes, i, i + c.bytesLen)));
    }
    return r;
  }

  /// K-PKE.Encrypt core (Algorithm 14), after ek parsing.
  Uint8List _encryptCore(
    List<_Poly> tHat,
    _Poly Function(int i, int j) getA,
    Uint8List msg,
    Uint8List seed,
  ) {
    final rHat = <_Poly>[];
    for (int i = 0; i < p.k; i++) {
      rHat.add(_cr.nttEncode(_sampleCBD(_cr, seed, i, p.eta1)));
    }
    final tmp2 = Uint16List(_n);
    final u = <_Poly>[];
    for (int i = 0; i < p.k; i++) {
      final e1 = _sampleCBD(_cr, seed, p.k + i, p.eta2);
      final tmp = Uint16List(_n);
      for (int j = 0; j < p.k; j++) {
        final aij = getA(i, j);
        _polyAdd(tmp, _multiplyNTTs(_cr, aij, rHat[j]));
      }
      _polyAdd(e1, _cr.nttDecode(tmp)); // e1 += tmp
      u.add(e1);
      _polyAdd(tmp2, _multiplyNTTs(_cr, tHat[i], rHat[i]));
    }
    final e2 = _sampleCBD(_cr, seed, 2 * p.k, p.eta2);
    _polyAdd(e2, _cr.nttDecode(tmp2));
    final v = _poly1.decode(msg);
    _polyAdd(v, e2);
    // ciphertext = ByteEncode(du)(u) || ByteEncode(dv)(v)
    final out = Uint8List(_cipherBytesLen);
    for (int i = 0; i < p.k; i++) {
      final b = _polyU.encode(u[i]);
      out.setRange(i * _polyU.bytesLen, (i + 1) * _polyU.bytesLen, b);
    }
    final vb = _polyV.encode(v);
    out.setRange(p.k * _polyU.bytesLen, out.length, vb);
    return out;
  }

  Uint8List _kpkeEncrypt(Uint8List publicKey, Uint8List msg, Uint8List seed) {
    final tHat = _vecDecode(
        _poly12, Uint8List.sublistView(publicKey, 0, _kpkeSecretBytesLen));
    final rho = Uint8List.sublistView(
        publicKey, _kpkeSecretBytesLen, _kpkePublicBytesLen);
    final x = Xof.shake128(rho);
    final res =
        _encryptCore(tHat, (i, j) => _sampleNTT(x.get(i, j)), msg, seed);
    x.clean();
    return res;
  }

  Uint8List _kpkeDecrypt(Uint8List cipherText, Uint8List privateKey) {
    final u = <_Poly>[];
    for (int i = 0; i < p.k; i++) {
      u.add(_polyU.decode(
        Uint8List.sublistView(
            cipherText, i * _polyU.bytesLen, (i + 1) * _polyU.bytesLen),
      ));
    }
    final v =
        _polyV.decode(Uint8List.sublistView(cipherText, p.k * _polyU.bytesLen));
    final sk = _vecDecode(_poly12, privateKey);
    final tmp = Uint16List(_n);
    for (int i = 0; i < p.k; i++) {
      _polyAdd(tmp, _multiplyNTTs(_cr, sk[i], _cr.nttEncode(u[i])));
    }
    _polySub(v, _cr.nttDecode(tmp)); // w = v' - tmp
    return _poly1.encode(v);
  }

  // ---- FIPS 203 Algorithms 16-21 ------------------------------------------

  /// Generates a keypair. `seed` (64 bytes, d || z) makes generation
  /// deterministic; omit it to draw from the platform CSPRNG.
  KemKeyPair keygen([Uint8List? seed]) {
    final s = seed ?? randomBytes(seedLength);
    if (s.length != seedLength) {
      throw ArgumentError('seed must be $seedLength bytes');
    }
    final d = Uint8List.sublistView(s, 0, 32);
    final (publicKey, sk) = _kpkeKeygen(d);
    final publicKeyHash = sha3_256([publicKey]);
    // secretKey = dkPKE || ek || H(ek) || z
    final secretKey = Uint8List(secretKeyLength);
    secretKey.setRange(0, sk.length, sk);
    secretKey.setRange(sk.length, sk.length + publicKey.length, publicKey);
    secretKey.setRange(
        sk.length + publicKey.length, secretKey.length - 32, publicKeyHash);
    secretKey.setRange(
        secretKey.length - 32, secretKey.length, Uint8List.sublistView(s, 32));
    wipe(sk);
    wipe(publicKeyHash);
    return KemKeyPair(publicKey: publicKey, secretKey: secretKey);
  }

  /// Derives the public key embedded in a secret key (cheap; no math).
  Uint8List getPublicKey(Uint8List secretKey) {
    _checkSecretKeyLength(secretKey);
    return Uint8List.fromList(
      Uint8List.sublistView(secretKey, _kpkeSecretBytesLen,
          _kpkeSecretBytesLen + publicKeyLength),
    );
  }

  void _checkSecretKeyLength(Uint8List secretKey) {
    if (secretKey.length != secretKeyLength) {
      throw ArgumentError(
          'secretKey must be $secretKeyLength bytes, got ${secretKey.length}');
    }
  }

  void _validateModulus(Uint8List publicKey, String fn) {
    if (publicKey.length != publicKeyLength) {
      throw ArgumentError(
          'publicKey must be $publicKeyLength bytes, got ${publicKey.length}');
    }
    // (Modulus check.) ek == ByteEncode12(ByteDecode12(ek)) must hold.
    final eke = Uint8List.fromList(
      Uint8List.sublistView(publicKey, 0, _kpkeSecretBytesLen),
    );
    final decoded = _vecDecode(_poly12, eke);
    final ek = _vecEncode(_poly12, decoded);
    final ok = bytesEqual(ek, eke);
    wipe(ek);
    if (!ok) {
      throw ArgumentError('ML-KEM: wrong publicKey modulus ($fn)');
    }
  }

  /// Encapsulates to `publicKey`. `msg` (32 bytes) is the deterministic
  /// randomness m of Algorithm 17 — the shared-secret preimage, not a
  /// plaintext; omit it to draw fresh randomness.
  EncapResult encapsulate(Uint8List publicKey, [Uint8List? msg]) {
    _validateModulus(publicKey, 'encapsulate');
    final m = msg ?? randomBytes(msgLength);
    if (m.length != msgLength) {
      throw ArgumentError('message must be $msgLength bytes');
    }
    // kr = G(m || H(ek)); r = kr[32:64], K = kr[0:32]
    final publicKeyHash = sha3_256([publicKey]);
    final kr = sha3_512([m, publicKeyHash]);
    wipe(publicKeyHash);
    final cipherText =
        _kpkeEncrypt(publicKey, m, Uint8List.sublistView(kr, 32, 64));
    final sharedSecret = Uint8List.fromList(Uint8List.sublistView(kr, 0, 32));
    wipe(kr); // sharedSecret is an independent copy
    return EncapResult(cipherText: cipherText, sharedSecret: sharedSecret);
  }

  /// Recovers the shared secret. A tampered ciphertext does NOT throw:
  /// the result is the deterministic implicit-rejection secret
  /// J(z || ct), identical across implementations (both twins).
  Uint8List decapsulate(Uint8List cipherText, Uint8List secretKey) {
    if (cipherText.length != cipherTextLength) {
      throw ArgumentError(
        'cipherText must be $cipherTextLength bytes, got ${cipherText.length}',
      );
    }
    _checkSecretKeyLength(secretKey);
    // test = H(ek) must equal the stored hash (dk[384k : 768k+32] IS ek)
    final k768 = _kpkeSecretBytesLen;
    final hashStart = k768 + publicKeyLength;
    final storedHash =
        Uint8List.sublistView(secretKey, hashStart, hashStart + 32);
    final computedHash = sha3_256([
      Uint8List.sublistView(secretKey, k768, hashStart),
    ]);
    if (!bytesEqual(computedHash, storedHash)) {
      throw ArgumentError('invalid secretKey: hash check failed');
    }
    wipe(computedHash);
    final publicKey =
        Uint8List.sublistView(secretKey, k768, k768 + publicKeyLength);
    final publicKeyHash =
        Uint8List.sublistView(secretKey, hashStart, hashStart + 32);
    final z = Uint8List.sublistView(secretKey, secretKeyLength - 32);
    final msg =
        _kpkeDecrypt(cipherText, Uint8List.sublistView(secretKey, 0, k768));
    final kr = sha3_512([msg, publicKeyHash]);
    final kHat = Uint8List.fromList(Uint8List.sublistView(kr, 0, 32));
    final cipherText2 = _kpkeEncrypt(
      publicKey,
      msg,
      Uint8List.sublistView(kr, 32, 64),
    );
    final isValid = bytesEqual(cipherText, cipherText2);
    final kBar = shake256([z, cipherText], 32);
    wipe(msg);
    wipe(cipherText2);
    wipe(kr); // kHat is an independent copy
    if (isValid) {
      wipe(kBar);
      return kHat;
    }
    wipe(kHat);
    return kBar;
  }
}

/// ML-KEM-512: k=2, η1=3, η2=2, du=10, dv=4.
final MlKem mlKem512 = MlKem(const MlKemParams(
    name: 'ML-KEM-512', k: 2, eta1: 3, eta2: 2, du: 10, dv: 4));

/// ML-KEM-768: k=3, η1=2, η2=2, du=10, dv=4.
final MlKem mlKem768 = MlKem(const MlKemParams(
    name: 'ML-KEM-768', k: 3, eta1: 2, eta2: 2, du: 10, dv: 4));

/// ML-KEM-1024: k=4, η1=2, η2=2, du=11, dv=5.
final MlKem mlKem1024 = MlKem(const MlKemParams(
    name: 'ML-KEM-1024', k: 4, eta1: 2, eta2: 2, du: 11, dv: 5));
