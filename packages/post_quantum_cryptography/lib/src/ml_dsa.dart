// ML-DSA: Module Lattice-based Digital Signature Algorithm (FIPS 204),
// a.k.a. CRYSTALS-Dilithium.
//
// Scope (v1): the FIPS 204 pure (non-prehash) ML-DSA signature interface —
// keygen, getPublicKey, sign (hedged by default, `extraEntropy: false` for
// deterministic), verify. HashML-DSA (`prehash`) and `externalMu` are out of
// scope and not exposed.
//
// Ported from ml-dsa.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller), sharing this package's crystals/NTT layer with
// ML-KEM (Dilithium mode: Int32 polynomials, 8-bit bit-reversal).

import 'dart:typed_data';

import 'crystals.dart';
import 'hashes/shake.dart';
import 'utils.dart';

const int _n = 256;
// 2**23 - 2**13 + 1: coefficients multiply to 46 bits — safe in Dart's 64-bit ints.
const int _q = 8380417;
const int _f = 8347681; // 256**-1 mod q
const int _rootOfUnity = 1753; // primitive 256th root of unity mod q
const int _d = 13; // dropped low bits for Power2Round on t
const int _gamma2_1 = (8380417 - 1) ~/ 88; // (q-1)/88 for ML-DSA-44
const int _gamma2_2 = (8380417 - 1) ~/ 32; // (q-1)/32 for ML-DSA-65/87
const int _trBytes = 64; // H(pk) length: tr
const int _crhBytes = 64; // CRH width: mu / rho'
const int _shake256Block = 136;

/// ML-DSA parameter set (FIPS 204 Table 1 lattice constants + Table 2
/// byte-length choices).
class MlDsaParams {
  const MlDsaParams({
    required this.name,
    required this.k,
    required this.l,
    required this.gamma1,
    required this.gamma2,
    required this.tau,
    required this.eta,
    required this.omega,
    required this.cTildeBytes,
  });

  final String name;

  /// Matrix row count.
  final int k;

  /// Matrix column count.
  final int l;

  /// Bound for the `y` mask sampling range.
  final int gamma1;

  /// Bound for decomposition and hints.
  final int gamma2;

  /// Challenge Hamming weight.
  final int tau;

  /// Secret noise bound.
  final int eta;

  /// Maximum number of hint bits in a signature.
  final int omega;

  /// Commitment-hash byte length (2λ/8).
  final int cTildeBytes;
}

/// Key pair for signature algorithms; buffers are fresh, caller-owned.
class SigKeyPair {
  const SigKeyPair({required this.publicKey, required this.secretKey});

  final Uint8List publicKey;
  final Uint8List secretKey;
}

/// Poly storage: centered representatives go negative and gamma1 exceeds
/// 16 bits, so ML-DSA needs Int32List (ML-KEM uses Uint16List).
typedef _Poly = List<int>;

/// One concrete ML-DSA instance (ML-DSA-44/65/87).
class MlDsa {
  MlDsa(this.p, {required this.securityLevel})
      : _cr = Crystals(
          N: _n,
          Q: _q,
          F: _f,
          rootOfUnity: _rootOfUnity,
          brvBits: 8,
          isKyber: false,
          newPoly: Int32List.new,
        ),
        beta = p.tau * p.eta {
    if (p.eta != 2 && p.eta != 4) throw ArgumentError('Wrong ETA: ${p.eta}');
    if (p.gamma1 != 1 << 17 && p.gamma1 != 1 << 19) {
      throw ArgumentError('Wrong GAMMA1: ${p.gamma1}');
    }
    if (p.gamma2 != _gamma2_1 && p.gamma2 != _gamma2_2) {
      throw ArgumentError('Wrong GAMMA2: ${p.gamma2}');
    }
    _zBits = p.gamma1 == 1 << 17 ? 18 : 20;
    _w1Bits = p.gamma2 == _gamma2_1 ? 6 : 4;
    _etaBits = p.eta == 2 ? 3 : 4;
    publicKeyLength = 32 + 10 * (_n ~/ 8) * p.k;
    secretKeyLength = 32 +
        32 +
        _trBytes +
        (_etaBits * (_n ~/ 8)) * (p.l + p.k) +
        13 * (_n ~/ 8) * p.k;
    signatureLength =
        p.cTildeBytes + (_zBits * (_n ~/ 8)) * p.l + p.omega + p.k;
    seedLength = 32;
    signRandLength = 32;
  }

  final MlDsaParams p;
  final Crystals _cr;

  /// BETA = TAU * ETA: offset in the rejection-sampling bounds.
  final int beta;
  final int securityLevel;

  late final int _zBits;
  late final int _w1Bits;
  late final int _etaBits;

  /// Byte lengths (mirrors the registry).
  late final int seedLength; // 32 (xi)
  late final int publicKeyLength;
  late final int secretKeyLength;
  late final int signatureLength;
  late final int signRandLength; // hedged-signature randomness

  // ---- best-effort wiping (see SECURITY.md for the GC limits) --------------

  void _wipePolys(Iterable<List<int>?> polys) {
    for (final poly in polys) {
      if (poly != null) poly.fillRange(0, poly.length, 0);
    }
  }

  // ---- FIPS 204 §7.4 decomposition helpers --------------------------------

  /// Decomposes r into (r1, r0) with r ≡ r1·(2γ2) + r0 mod q.
  (int, int) _decompose(int r) {
    final rPlus = _cr.mod(r);
    final r0 = _cr.smod(rPlus, 2 * p.gamma2);
    // FIPS 204 Algorithm 36 folds the top bucket q-1 back to (0, r0-1).
    if (rPlus - r0 == _q - 1) return (0, r0 - 1);
    final r1 = (rPlus - r0) ~/ (2 * p.gamma2);
    return (r1, r0);
  }

  int _highBits(int r) => _decompose(r).$1;
  int _lowBits(int r) => _decompose(r).$2;

  /// HighBits/LowBits of every coefficient, written directly into a fresh
  /// poly — plain loops avoid the lazy-iterable + record indirection of
  /// `_Poly.from(poly.map(...))` on the signing hot path.
  _Poly _highBitsPoly(_Poly poly) {
    final out = _cr.newPoly(_n);
    for (int i = 0; i < _n; i++) {
      out[i] = _highBits(poly[i]);
    }
    return out;
  }

  _Poly _lowBitsPoly(_Poly poly) {
    final out = _cr.newPoly(_n);
    for (int i = 0; i < _n; i++) {
      out[i] = _lowBits(poly[i]);
    }
    return out;
  }

  /// Hint bit: does adding z to r alter the high bits of r? Uses the
  /// round-3 Dilithium predicate on the transformed §5.1 inputs at the
  /// call site (not a literal Algorithm 39 replacement for arbitrary
  /// (z, r) pairs) — required so the ACVP vectors pass.
  bool _makeHint(int z, int r) {
    return !(z <= p.gamma2 ||
        z > _q - p.gamma2 ||
        (z == _q - p.gamma2 && r == 0));
  }

  int get _hintM =>
      (_q - 1) ~/ (2 * p.gamma2); // 44 for ML-DSA-44, 16 for 65/87

  /// UseHint: high bits of r adjusted per hint bit h.
  int _useHint(int h, int r) {
    final (r1, r0) = _decompose(r);
    // h=1: (r1 ± 1) mod m, sign chosen by the centered low bit. The `+m`
    // guards Dart's sign-of-dividend `%` when r1 == 0 (r1-1 would yield -1
    // instead of the spec's m-1; FIPS 204 Alg. 38 wants wraparound — PQClean
    // computes (r1∓1+m) % m the same way). Unreachable via verified vectors
    // today; defensive for crafted external inputs.
    if (h == 1) {
      return r0 > 0 ? (r1 + 1) % _hintM : (r1 - 1 + _hintM) % _hintM;
    }
    return r1;
  }

  /// Power2Round: r ≡ r1·2^d + r0 mod q.
  (int, int) _power2Round(int r) {
    final rPlus = _cr.mod(r);
    final r0 = _cr.smod(rPlus, 1 << _d);
    final r1 = (rPlus - r0) ~/ (1 << _d);
    return (r1, r0);
  }

  // ---- coders ---------------------------------------------------------------

  /// FIPS 204 SimpleBitPack / BitPack coefficient maps wrapped around the
  /// shared d-bit packer; `verify` rejects malformed key material.
  PolyCoder _polyCoder(int d,
      {int Function(int)? compress, int Function(int)? verify}) {
    final enc = compress ?? (i) => i;
    final ver = verify ?? (i) => i;
    return _cr.bitsCoder(
      d,
      encode: (i) => enc(ver(i)),
      decode: (i) => ver(enc(i)),
    );
  }

  PolyCoder get _etaCoder => _polyCoder(
        _etaBits,
        compress: (i) => p.eta - i,
        verify: (i) {
          if (i < -p.eta || i > p.eta) {
            throw ArgumentError(
              'malformed key s1/s2 $i outside of ETA range [-${p.eta}, ${p.eta}]',
            );
          }
          return i;
        },
      );

  PolyCoder get _t0Coder =>
      _polyCoder(13, compress: (i) => (1 << (_d - 1)) - i);
  PolyCoder get _t1Coder => _polyCoder(10);
  PolyCoder get _zCoder =>
      _polyCoder(_zBits, compress: (i) => _cr.smod(p.gamma1 - i, _q));
  PolyCoder get _w1Coder => _polyCoder(_w1Bits);

  // ---- sampling -------------------------------------------------------------

  /// FIPS 204 Algorithm 14: uniform poly in NTT form (rejection sampling).
  _Poly _rejNTTPoly(XofBlockReader xof) {
    final r = _cr.newPoly(_n);
    for (int j = 0; j < _n;) {
      final b = xof.read();
      if (b.length % 3 != 0) throw StateError('RejNTTPoly: unaligned block');
      for (int i = 0; j < _n && i + 3 <= b.length; i += 3) {
        // Algorithm 14 clears the top bit of b2 before the 23-bit candidate.
        final t = (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)) & 0x7fffff;
        if (t < _q) {
          r[j++] = t;
        }
      }
    }
    return r;
  }

  int? _coefFromHalfByte(int nb) {
    if (p.eta == 2) {
      return nb < 15 ? 2 - (nb % 5) : null;
    }
    return nb < 9 ? 4 - nb : null;
  }

  /// FIPS 204 Algorithm 17: poly with coefficients in [-eta, eta].
  _Poly _rejBoundedPoly(XofBlockReader xof) {
    final r = _cr.newPoly(_n);
    for (int j = 0; j < _n;) {
      final b = xof.read();
      for (int i = 0; j < _n && i < b.length; i += 1) {
        final d1 = _coefFromHalfByte(b[i] & 0x0f);
        final d2 = _coefFromHalfByte((b[i] >> 4) & 0x0f);
        if (d1 != null) {
          r[j++] = d1;
        }
        if (j < _n && d2 != null) {
          r[j++] = d2;
        }
      }
    }
    return r;
  }

  /// FIPS 204 Algorithm 29: challenge poly over {-1, 0, 1} with Hamming
  /// weight tau; the first 8 squeezed bytes carry the 64 sign bits, then
  /// coefficient positions are rejection-sampled from the XOF stream.
  _Poly _sampleInBall(Uint8List seed) {
    final pre = _cr.newPoly(_n);
    final s = ShakeXof.shake256()
      ..absorb(seed)
      ..absorbFinal();
    final buf = Uint8List(_shake256Block);
    s.squeezeInto(buf);
    final masks = buf.sublist(0, 8); // copy: `buf` is refilled below
    for (int i = _n - p.tau, pos = 8, maskPos = 0, maskBit = 0; i < _n; i++) {
      int b = i + 1;
      for (; b > i;) {
        b = buf[pos++];
        if (pos < _shake256Block) continue;
        s.squeezeInto(buf);
        pos = 0;
      }
      pre[i] = pre[b];
      pre[b] = 1 - (((masks[maskPos] >> maskBit++) & 1) << 1);
      if (maskBit >= 8) {
        maskPos++;
        maskBit = 0;
      }
    }
    return pre;
  }

  // ---- polynomial helpers ---------------------------------------------------

  /// In-place product of two NTT-form polys.
  _Poly _multiplyNTTs(_Poly a, _Poly b) {
    final c = _cr.newPoly(_n);
    for (int i = 0; i < _n; i++) {
      c[i] = _cr.mod(a[i] * b[i]);
    }
    return c;
  }

  /// Fused NTT multiply-accumulate: `t[i] += a[i]·b[i] (mod q)` in place —
  /// no intermediate poly per product on the sign/verify hot paths.
  void _polyMulAdd(_Poly t, _Poly a, _Poly b) {
    for (int i = 0; i < _n; i++) {
      t[i] = _cr.mod(t[i] + a[i] * b[i]);
    }
  }

  /// Adds b into a, in place.
  void _polyAdd(_Poly a, _Poly b) {
    for (int i = 0; i < _n; i++) {
      a[i] = _cr.mod(a[i] + b[i]);
    }
  }

  /// Subtracts b from a, in place, returning a.
  _Poly _polySubRet(_Poly a, _Poly b) {
    for (int i = 0; i < _n; i++) {
      a[i] = _cr.mod(a[i] - b[i]);
    }
    return a;
  }

  /// ||p||∞ >= B (centered representatives)?
  bool _polyChknorm(_Poly poly, int bound) {
    for (int i = 0; i < _n; i++) {
      if (_cr.smod(poly[i], _q).abs() >= bound) {
        return true;
      }
    }
    return false;
  }

  (_Poly, _Poly) _polyPowerRound(_Poly poly) {
    final r0 = _cr.newPoly(_n);
    final r1 = _cr.newPoly(_n);
    for (int i = 0; i < _n; i++) {
      final (hi, lo) = _power2Round(poly[i]);
      r1[i] = hi;
      r0[i] = lo;
    }
    return (r1, r0);
  }

  /// Hint vector + popcount for one polynomial.
  (_Poly, int) _polyMakeHint(_Poly a, _Poly b) {
    final v = _cr.newPoly(_n);
    int cnt = 0;
    for (int i = 0; i < _n; i++) {
      final h = _makeHint(a[i], b[i]) ? 1 : 0;
      v[i] = h;
      cnt += h;
    }
    return (v, cnt);
  }

  /// UseHint across a polynomial, in place on `u`.
  void _polyUseHint(_Poly u, _Poly h) {
    for (int i = 0; i < _n; i++) {
      u[i] = _useHint(h[i], u[i]);
    }
  }

  /// Shifts t1 coefficients left by d bits, in place.
  void _polyShiftl(_Poly poly) {
    for (int i = 0; i < _n; i++) {
      poly[i] <<= _d;
    }
  }

  // ---- key encode/decode ----------------------------------------------------

  Uint8List _encodePublicKey(Uint8List rho, List<_Poly> t1) {
    final out = Uint8List(publicKeyLength);
    out.setRange(0, 32, rho);
    final c = _t1Coder;
    for (int i = 0; i < p.k; i++) {
      out.setRange(
          32 + i * c.bytesLen, 32 + (i + 1) * c.bytesLen, c.encode(t1[i]));
    }
    return out;
  }

  (Uint8List, List<_Poly>) _decodePublicKey(Uint8List publicKey) {
    if (publicKey.length != publicKeyLength) {
      throw ArgumentError(
          'publicKey must be $publicKeyLength bytes, got ${publicKey.length}');
    }
    final t1 = <_Poly>[];
    for (int i = 0; i < p.k; i++) {
      t1.add(_t1Coder.decode(Uint8List.sublistView(
        publicKey,
        32 + i * _t1Coder.bytesLen,
        32 + (i + 1) * _t1Coder.bytesLen,
      )));
    }
    return (Uint8List.sublistView(publicKey, 0, 32), t1);
  }

  Uint8List _encodeSecretKey(
    Uint8List rho,
    Uint8List kKey,
    Uint8List tr,
    List<_Poly> s1,
    List<_Poly> s2,
    List<_Poly> t0,
  ) {
    final out = Uint8List(secretKeyLength);
    int pos = 0;
    out.setRange(pos, pos + 32, rho);
    pos += 32;
    out.setRange(pos, pos + 32, kKey);
    pos += 32;
    out.setRange(pos, pos + _trBytes, tr);
    pos += _trBytes;
    final ec = _etaCoder;
    for (final poly in s1) {
      out.setRange(pos, pos + ec.bytesLen, ec.encode(poly));
      pos += ec.bytesLen;
    }
    for (final poly in s2) {
      out.setRange(pos, pos + ec.bytesLen, ec.encode(poly));
      pos += ec.bytesLen;
    }
    final tc = _t0Coder;
    for (final poly in t0) {
      out.setRange(pos, pos + tc.bytesLen, tc.encode(poly));
      pos += tc.bytesLen;
    }
    assert(pos == secretKeyLength);
    return out;
  }

  /// Decodes (rho, K, tr, s1, s2, t0); throws ArgumentError on malformed keys.
  (Uint8List, Uint8List, Uint8List, List<_Poly>, List<_Poly>, List<_Poly>)
      _decodeSecretKey(Uint8List secretKey) {
    if (secretKey.length != secretKeyLength) {
      throw ArgumentError(
          'secretKey must be $secretKeyLength bytes, got ${secretKey.length}');
    }
    int pos = 0;
    final rho = Uint8List.sublistView(secretKey, pos, pos + 32);
    pos += 32;
    final kKey = Uint8List.sublistView(secretKey, pos, pos + 32);
    pos += 32;
    final tr = Uint8List.sublistView(secretKey, pos, pos + _trBytes);
    pos += _trBytes;
    final ec = _etaCoder;
    final s1 = <_Poly>[];
    for (int i = 0; i < p.l; i++) {
      s1.add(
          ec.decode(Uint8List.sublistView(secretKey, pos, pos + ec.bytesLen)));
      pos += ec.bytesLen;
    }
    final s2 = <_Poly>[];
    for (int i = 0; i < p.k; i++) {
      s2.add(
          ec.decode(Uint8List.sublistView(secretKey, pos, pos + ec.bytesLen)));
      pos += ec.bytesLen;
    }
    final tc = _t0Coder;
    final t0 = <_Poly>[];
    for (int i = 0; i < p.k; i++) {
      t0.add(
          tc.decode(Uint8List.sublistView(secretKey, pos, pos + tc.bytesLen)));
      pos += tc.bytesLen;
    }
    assert(pos == secretKeyLength);
    return (rho, kKey, tr, s1, s2, t0);
  }

  Uint8List _encodeSignature(Uint8List cTilde, List<_Poly> z, List<_Poly> h) {
    final out = Uint8List(signatureLength);
    int pos = 0;
    out.setRange(pos, pos + p.cTildeBytes, cTilde);
    pos += p.cTildeBytes;
    final zc = _zCoder;
    for (final poly in z) {
      out.setRange(pos, pos + zc.bytesLen, zc.encode(poly));
      pos += zc.bytesLen;
    }
    // hint packing: coefficient positions, then per-poly running totals
    // (offsets are hint-region-relative: the region starts at `pos`, not 0)
    for (int i = 0, k = 0; i < p.k; i++) {
      for (int j = 0; j < _n; j++) {
        if (h[i][j] != 0) {
          out[pos + k] = j;
          k += 1;
        }
      }
      out[pos + p.omega + i] = k;
    }
    return out;
  }

  /// Returns null when the hint encoding is malformed (verification => false).
  List<_Poly>? _decodeHint(Uint8List buf) {
    final h = <_Poly>[];
    int k = 0;
    for (int i = 0; i < p.k; i++) {
      final hi = _cr.newPoly(_n);
      final end = buf[p.omega + i];
      if (end < k || end > p.omega) {
        return null;
      }
      for (int j = k; j < end; j++) {
        if (j > k && buf[j] <= buf[j - 1]) {
          return null;
        }
        hi[buf[j]] = 1;
      }
      k = end;
      h.add(hi);
    }
    for (int j = k; j < p.omega; j++) {
      if (buf[j] != 0) {
        return null;
      }
    }
    return h;
  }

  // ---- FIPS 204 Algorithms 1-3 ----------------------------------------------

  /// Generates a keypair. `seed` (32 bytes, ξ) makes generation
  /// deterministic; omit it to draw from the platform CSPRNG.
  SigKeyPair keygen([Uint8List? seed]) {
    // H(ξ || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128): expand seed
    final xi = seed ?? randomBytes(seedLength);
    if (xi.length != seedLength) {
      throw ArgumentError('seed must be $seedLength bytes, got ${xi.length}');
    }
    final seedDst = Uint8List(34)
      ..setRange(0, 32, xi)
      ..[32] = p.k
      ..[33] = p.l;
    if (seed == null) wipe(xi); // only wipe entropy we generated
    final expanded = shake256([seedDst], 128);
    final rho = Uint8List.sublistView(expanded, 0, 32);
    final rhoPrime = Uint8List.sublistView(expanded, 32, 96);
    final kKey = Uint8List.sublistView(expanded, 96, 128);
    final xofPrime = Xof.shake256(rhoPrime);
    final s1 = <_Poly>[];
    for (int i = 0; i < p.l; i++) {
      s1.add(_rejBoundedPoly(xofPrime.get(i & 0xff, (i >> 8) & 0xff)));
    }
    final s2 = <_Poly>[];
    for (int i = p.l; i < p.l + p.k; i++) {
      s2.add(_rejBoundedPoly(xofPrime.get(i & 0xff, (i >> 8) & 0xff)));
    }
    final s1Hat = <_Poly>[
      for (final poly in s1) _cr.nttEncode([...poly])
    ];
    final t0 = <_Poly>[];
    final t1 = <_Poly>[];
    final xof = Xof.shake128(rho);
    final t = _cr.newPoly(_n);
    for (int i = 0; i < p.k; i++) {
      // t ← NTT−1(A ∘ NTT(s1)) + s2
      t.fillRange(0, _n, 0); // don't reallocate
      for (int j = 0; j < p.l; j++) {
        final aij = _rejNTTPoly(xof.get(j, i));
        _polyMulAdd(t, aij, s1Hat[j]);
      }
      _cr.nttDecode(t);
      final (r1, r0) = _polyPowerRound(_polyAddRet(t, s2[i])); // (t1, t0)
      t0.add(r0);
      t1.add(r1);
    }
    final publicKey = _encodePublicKey(rho, t1); // pk ← pkEncode(ρ, t1)
    final tr = shake256([publicKey], _trBytes); // tr ← H(BytesToBits(pk), 512)
    final secretKey = _encodeSecretKey(rho, kKey, tr, s1, s2, t0);
    xof.clean();
    xofPrime.clean();
    // rho/rhoPrime/K_ are views into `expanded`; zeroing it covers them.
    wipe(expanded);
    wipe(tr);
    wipe(seedDst);
    _wipePolys([t, ...s1, ...s2, ...s1Hat, ...t0, ...t1]);
    return SigKeyPair(publicKey: publicKey, secretKey: secretKey);
  }

  /// Adds b into a, in place, returning a.
  _Poly _polyAddRet(_Poly a, _Poly b) {
    _polyAdd(a, b);
    return a;
  }

  /// Derives the public key from a secret key (re-runs seed expansion).
  Uint8List getPublicKey(Uint8List secretKey) {
    final (rho, _, _, s1, s2, _) = _decodeSecretKey(secretKey);
    final xof = Xof.shake128(rho);
    final s1Hat = <_Poly>[
      for (final poly in s1) _cr.nttEncode([...poly])
    ];
    final t1 = <_Poly>[];
    final tmp = _cr.newPoly(_n);
    for (int i = 0; i < p.k; i++) {
      tmp.fillRange(0, _n, 0);
      for (int j = 0; j < p.l; j++) {
        final aij = _rejNTTPoly(xof.get(j, i)); // A_ij in NTT form
        _polyMulAdd(tmp, aij, s1Hat[j]);
      }
      _cr.nttDecode(tmp); // NTT⁻¹
      _polyAdd(tmp, s2[i]); // t_i = A·s1 + s2
      t1.add(_polyPowerRound(tmp).$1); // r1 = t1
    }
    xof.clean();
    _wipePolys([tmp, ...s1Hat, ...s1, ...s2]);
    return _encodePublicKey(rho, t1);
  }

  /// FIPS 204 §5.3 message formatting: M' = 0x00 || len(ctx) || ctx || msg.
  Uint8List _getMessage(Uint8List msg, Uint8List? ctx) =>
      // Shared `0x00 || len || ctx || msg` formatter (same shape as SLH-DSA).
      formatContextMessage(msg, ctx);

  /// `extraEntropy`: null = hedged (32 fresh random bytes, default),
  /// `false` = deterministic (all-zero randomness), Uint8List = fixed 32
  /// bytes of caller-chosen randomness.
  Uint8List _resolveEntropy(Object? extraEntropy) {
    if (extraEntropy == null) return randomBytes(signRandLength);
    if (extraEntropy == false) return Uint8List(signRandLength);
    if (extraEntropy is Uint8List) {
      if (extraEntropy.length != signRandLength) {
        throw ArgumentError(
          'extraEntropy must be $signRandLength bytes, got ${extraEntropy.length}',
        );
      }
      return extraEntropy;
    }
    throw ArgumentError(
      'extraEntropy must be null, false, or a $signRandLength-byte Uint8List',
    );
  }

  /// Signs `msg` (≤ 255-byte `context` per FIPS 204 §5.3).
  Uint8List sign(
    Uint8List msg,
    Uint8List secretKey, {
    Uint8List? context,
    Object? extraEntropy,
  }) {
    final rnd = _resolveEntropy(extraEntropy);
    final formatted = _getMessage(msg, context);
    try {
      return _signImpl(formatted, secretKey, rnd, ownRnd: extraEntropy == null);
    } finally {
      wipe(formatted);
    }
  }

  /// Internal interface: signs the message bytes AS-IS (no `0x00 || len ||
  /// ctx` prefix — callers format M' themselves), per FIPS 204 §5.4.
  Uint8List signInternal(Uint8List msg, Uint8List secretKey,
      {Object? extraEntropy}) {
    final rnd = _resolveEntropy(extraEntropy);
    return _signImpl(msg, secretKey, rnd, ownRnd: extraEntropy == null);
  }

  Uint8List _signImpl(
    Uint8List msg,
    Uint8List secretKey,
    Uint8List rnd, {
    required bool ownRnd,
  }) {
    // (ρ, K, tr, s1, s2, t0) ← skDecode(sk)
    final (rho, kKey, tr, s1, s2, t0) = _decodeSecretKey(secretKey);
    // A ← ExpandA(ρ), cached for the rejection loop
    final a = <List<_Poly>>[];
    final xof = Xof.shake128(rho);
    for (int i = 0; i < p.k; i++) {
      final row = <_Poly>[];
      for (int j = 0; j < p.l; j++) {
        row.add(_rejNTTPoly(xof.get(j, i)));
      }
      a.add(row);
    }
    xof.clean();
    for (int i = 0; i < p.l; i++) {
      _cr.nttEncode(s1[i]); // ŝ1 ← NTT(s1)
    }
    for (int i = 0; i < p.k; i++) {
      _cr.nttEncode(s2[i]); // ŝ2 ← NTT(s2)
      _cr.nttEncode(t0[i]); // t̂0 ← NTT(t0)
    }
    // µ ← H(tr || M', 512)
    final mu = shake256([tr, msg], _crhBytes);
    // ρ' ← H(K || rnd || µ, 512)
    final rhoprime = shake256([kKey, rnd, mu], _crhBytes);
    // Only wipe entropy we generated; caller-provided extraEntropy stays theirs.
    if (ownRnd) wipe(rnd);
    // one y_i poly per get(): ZCoder.bytesLen = (18|20) * 256 / 8
    final x256 = Xof.shake256(rhoprime, (_zBits * _n) ~/ 8);
    // Rejection sampling loop (kappa persists across iterations)
    for (int kappa = 0;;) {
      final y = <_Poly>[];
      // y ← ExpandMask(ρ', κ)
      for (int i = 0; i < p.l; i++, kappa++) {
        y.add(_zCoder.decode(x256.get(kappa & 0xff, kappa >> 8).read()));
      }
      final z = <_Poly>[
        for (final poly in y) _cr.nttEncode([...poly])
      ];
      final w = <_Poly>[];
      for (int i = 0; i < p.k; i++) {
        // w ← NTT−1(A ∘ NTT(y))
        final wi = _cr.newPoly(_n);
        for (int j = 0; j < p.l; j++) {
          _polyMulAdd(wi, a[i][j], z[j]);
        }
        _cr.nttDecode(wi);
        w.add(wi);
      }
      final w1 = <_Poly>[for (final poly in w) _highBitsPoly(poly)];
      final w1Bytes = Uint8List(_w1Coder.bytesLen * p.k);
      for (int i = 0; i < p.k; i++) {
        w1Bytes.setRange(
          i * _w1Coder.bytesLen,
          (i + 1) * _w1Coder.bytesLen,
          _w1Coder.encode(w1[i]),
        );
      }
      // c̃ ← H(µ || w1Encode(w1), 2λ)
      final cTilde = shake256([mu, w1Bytes], p.cTildeBytes);
      final cHat = _cr.nttEncode(_sampleInBall(cTilde));
      // ⟨⟨cs1⟩⟩ ← NTT−1(cˆ ∘ ŝ1)
      final cs1 = <_Poly>[for (final poly in s1) _multiplyNTTs(poly, cHat)];
      var rejected = false;
      for (int i = 0; i < p.l; i++) {
        _polyAdd(_cr.nttDecode(cs1[i]), y[i]); // z ← y + ⟨⟨cs1⟩⟩
        if (_polyChknorm(cs1[i], p.gamma1 - beta)) {
          rejected = true; // ||z||∞ ≥ γ1 − β
          wipe(cTilde);
          _wipePolys([cHat, ...cs1, ...w1, ...w, ...z, ...y]);
          break;
        }
      }
      if (rejected) continue;
      // cs1 is now z (signer's response)
      int cnt = 0;
      final h = <_Poly>[];
      for (int i = 0; i < p.k; i++) {
        final cs2 = _cr.nttDecode(_multiplyNTTs(s2[i], cHat)); // ⟨⟨cs2⟩⟩
        final r0 = _lowBitsPoly(_polySubRet(w[i], cs2)); // LowBits(w−cs2)
        if (_polyChknorm(r0, p.gamma2 - beta)) {
          rejected = true; // ||r0||∞ ≥ γ2 − β
          wipe(cTilde);
          _wipePolys([cHat, ...cs1, ...w1, ...w, ...z, ...y, ...h, cs2, r0]);
          break;
        }
        final ct0 = _cr.nttDecode(_multiplyNTTs(t0[i], cHat)); // ⟨⟨ct0⟩⟩
        if (_polyChknorm(ct0, p.gamma2)) {
          rejected = true; // ||ct0||∞ ≥ γ2
          wipe(cTilde);
          _wipePolys(
              [cHat, ...cs1, ...w1, ...w, ...z, ...y, ...h, cs2, r0, ct0]);
          break;
        }
        _polyAdd(r0, ct0);
        final (hv, hcnt) = _polyMakeHint(r0, w1[i]); // signer's hint
        h.add(hv);
        cnt += hcnt;
      }
      if (rejected) continue;
      if (cnt > p.omega) {
        // the number of 1's in h is greater than ω
        wipe(cTilde);
        _wipePolys([cHat, ...cs1, ...w1, ...w, ...z, ...y, ...h]);
        continue;
      }
      x256.clean();
      final res = _encodeSignature(cTilde, cs1, h); // σ ← sigEncode(c̃, z, h)
      // rho, kKey, tr are views into secretKey — cannot wipe.
      wipe(cTilde);
      wipe(mu);
      wipe(rhoprime);
      wipe(w1Bytes);
      _wipePolys([
        cHat,
        ...cs1,
        ...h,
        ...w1,
        ...w,
        ...z,
        ...y,
        ...s1,
        ...s2,
        ...t0,
        for (final row in a) ...row,
      ]);
      return res;
    }
  }

  /// Verifies `sig` over `msg` under `publicKey`. Returns false on any
  /// malformed signature (never throws for bad signatures).
  bool verify(
    Uint8List sig,
    Uint8List msg,
    Uint8List publicKey, {
    Uint8List? context,
  }) {
    return _verifyImpl(sig, _getMessage(msg, context), publicKey);
  }

  /// Internal interface: verifies over the message bytes AS-IS (no FIPS 204
  /// §5.3 formatting — callers format M' themselves).
  bool verifyInternal(Uint8List sig, Uint8List msg, Uint8List publicKey) {
    return _verifyImpl(sig, msg, publicKey);
  }

  bool _verifyImpl(Uint8List sig, Uint8List msg, Uint8List publicKey) {
    final (rho, t1) = _decodePublicKey(publicKey); // (ρ, t1) ← pkDecode(pk)
    final tr = shake256([publicKey], _trBytes); // tr ← H(BytesToBits(pk), 512)
    if (sig.length != signatureLength) {
      return false; // return false instead of throwing
    }
    // (c̃, z, h) ← sigDecode(σ)
    final cTilde = Uint8List.sublistView(sig, 0, p.cTildeBytes);
    final z = <_Poly>[];
    final zc = _zCoder;
    int pos = p.cTildeBytes;
    for (int i = 0; i < p.l; i++) {
      z.add(zc.decode(Uint8List.sublistView(sig, pos, pos + zc.bytesLen)));
      pos += zc.bytesLen;
    }
    final h = _decodeHint(Uint8List.sublistView(sig, pos));
    if (h == null) {
      return false; // h = ⊥
    }
    for (int i = 0; i < p.l; i++) {
      if (_polyChknorm(z[i], p.gamma1 - beta)) {
        return false;
      }
    }
    // µ ← H(tr || M', 512)
    final mu = shake256([tr, msg], _crhBytes);
    // Verifier's challenge: c ← SampleInBall(c̃); ĉ ← NTT(c)
    final c = _cr.nttEncode(_sampleInBall(cTilde));
    final zNtt = <_Poly>[
      for (final poly in z) _cr.nttEncode([...poly])
    ];
    final wTick1 = <_Poly>[];
    final xof = Xof.shake128(rho);
    for (int i = 0; i < p.k; i++) {
      final t1Shifted = [...t1[i]];
      _polyShiftl(t1Shifted); // t1 * 2^d
      final ct12d = _multiplyNTTs(_cr.nttEncode(t1Shifted), c); // c · t1 · 2^d
      final az = _cr.newPoly(_n); // A * z
      for (int j = 0; j < p.l; j++) {
        final aij = _rejNTTPoly(xof.get(j, i));
        _polyMulAdd(az, aij, zNtt[j]);
      }
      // wApprox = A·z − c·t1·2^d
      final wApprox = _cr.nttDecode(_polySubRet(az, ct12d));
      // Reconstruction of signer's commitment: w' ← UseHint(h, wApprox)
      _polyUseHint(wApprox, h[i]);
      wTick1.add(wApprox);
    }
    xof.clean();
    // c̃' ← H(µ || w1Encode(w'1), 2λ) — must equal c̃
    final w1Bytes = Uint8List(_w1Coder.bytesLen * p.k);
    for (int i = 0; i < p.k; i++) {
      w1Bytes.setRange(
        i * _w1Coder.bytesLen,
        (i + 1) * _w1Coder.bytesLen,
        _w1Coder.encode(wTick1[i]),
      );
    }
    final c2 = shake256([mu, w1Bytes], p.cTildeBytes);
    // FIPS 204 additional checks: number of 1's in h ≤ ω, then re-check z norm
    for (final poly in h) {
      int sum = 0;
      for (final coef in poly) {
        sum += coef;
      }
      if (sum > p.omega) {
        return false;
      }
    }
    for (final poly in z) {
      if (_polyChknorm(poly, p.gamma1 - beta)) {
        return false;
      }
    }
    return bytesEqual(cTilde, c2);
  }
}

/// ML-DSA-44: 128-bit security (L2). Not recommended after 2030, as per ASD.
final MlDsa mlDsa44 = MlDsa(
  const MlDsaParams(
    name: 'ML-DSA-44',
    k: 4,
    l: 4,
    gamma1: 1 << 17,
    gamma2: _gamma2_1,
    tau: 39,
    eta: 2,
    omega: 80,
    cTildeBytes: 32,
  ),
  securityLevel: 128,
);

/// ML-DSA-65: 192-bit security (L3). Not recommended after 2030, as per ASD.
final MlDsa mlDsa65 = MlDsa(
  const MlDsaParams(
    name: 'ML-DSA-65',
    k: 6,
    l: 5,
    gamma1: 1 << 19,
    gamma2: _gamma2_2,
    tau: 49,
    eta: 4,
    omega: 55,
    cTildeBytes: 48,
  ),
  securityLevel: 192,
);

/// ML-DSA-87: 256-bit security (L5). OK after 2030, as per ASD.
final MlDsa mlDsa87 = MlDsa(
  const MlDsaParams(
    name: 'ML-DSA-87',
    k: 8,
    l: 7,
    gamma1: 1 << 19,
    gamma2: _gamma2_2,
    tau: 60,
    eta: 2,
    omega: 75,
    cTildeBytes: 64,
  ),
  securityLevel: 256,
);
