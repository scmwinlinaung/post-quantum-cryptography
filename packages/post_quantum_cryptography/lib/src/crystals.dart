// Shared lattice arithmetic for ML-KEM and ML-DSA: modular reduction, the
// number-theoretic transform, bit-packing coders and the SHAKE-based
// extendable-output matrix expander.
//
// Ported from _crystals.ts in noble-post-quantum v0.7.1 (MIT, Copyright
// (c) 2024 Paul Miller), including the radix-2 FFT loop shape from
// @noble/curves' FFTCore, so both twins stay operation-order identical.

import 'dart:typed_data';

import 'hashes/shake.dart';

/// Bit-reversal of the low `bits` bits of `n` (@noble/curves reverseBits).
int reverseBits(int n, int bits) {
  int reversed = 0;
  for (int i = 0; i < bits; i++, n >>>= 1) {
    reversed = (reversed << 1) | (n & 1);
  }
  return reversed;
}

/// One CRYSTALS family instance (ML-KEM: Kyber mode; ML-DSA: Dilithium mode).
class Crystals {
  Crystals({
    required this.N,
    required this.Q,
    required this.F,
    required this.rootOfUnity,
    required this.brvBits,
    required this.isKyber,
    required List<int> Function(int) newPoly,
  })  : _newPoly = newPoly,
        nttZetas = _computeZetas(N, rootOfUnity, Q, brvBits);

  final int N;
  final int Q;

  /// Inverse-transform normalizer: 128^-1 mod q (Kyber) / 256^-1 mod q (Dilithium).
  final int F;
  final int rootOfUnity;
  final int brvBits;

  /// `true` for Kyber/ML-KEM mode, `false` for Dilithium/ML-DSA mode.
  final bool isKyber;

  /// Polynomial factory: Uint16List for ML-KEM, Int32List for ML-DSA
  /// (centered representatives go negative and gamma1 exceeds 16 bits).
  final List<int> Function(int) _newPoly;
  List<int> newPoly(int n) => _newPoly(n);

  /// zetas: ζ^BitRev(i) mod Q (FIPS 203 BitRev_7 table / FIPS 204 §7.5).
  /// Int32List because ML-DSA's Q = 2^23 − 2^13 + 1 exceeds 16 bits
  /// (a Uint16List silently truncates every entry).
  final Int32List nttZetas;

  /// log2(N), computed once — `_fftCore` runs per NTT call and the loop form
  /// of [log2] was re-derived every time.
  int? _log2Cached;

  static Int32List _computeZetas(int n, int root, int q, int brvBits) {
    final out = Int32List(n);
    for (int i = 0; i < n; i++) {
      final b = reverseBits(i, brvBits);
      out[i] = _powMod(root, b, q);
    }
    return out;
  }

  static int _powMod(int base, int exp, int mod) {
    int result = 1;
    int b = base % mod;
    int e = exp;
    while (e > 0) {
      if (e & 1 == 1) result = (result * b) % mod;
      b = (b * b) % mod;
      e >>= 1;
    }
    return result;
  }

  /// Canonical representative in [0, Q). Dart's `%` is already non-negative
  /// for a positive divisor.
  int mod(int a) => a % Q;

  /// Centered representative for FIPS 204 §7.4 low-bit extraction.
  int smod(int a, int modulo) {
    final r = a % modulo;
    return r > modulo >> 1 ? r - modulo : r;
  }

  // Kyber keeps coefficients reduced in [0, Q) so add/sub need one
  // conditional correction; Dilithium keeps the generic mod() path because
  // its first forward NTT stage sees centered (negative) coefficients.
  int fAdd(int a, int b) {
    if (isKyber) {
      final r = a + b;
      return r >= Q ? r - Q : r;
    }
    return mod(a + b);
  }

  int fSub(int a, int b) {
    if (isKyber) {
      final r = a - b;
      return r < 0 ? r + Q : r;
    }
    return mod(a - b);
  }

  int fMul(int a, int b) => mod(a * b);

  /// Forward NTT in place (FIPS 203 Algorithm 9 / FIPS 204 Algorithm 41).
  /// Port of FFTCore(dif, invertButterflies: true, skipStages: kyber?1:0,
  /// brp: false).
  List<int> nttEncode(List<int> r) {
    _fftCore(r, dit: false);
    return r;
  }

  /// Inverse NTT in place, scaled by [F] (FIPS 203 Algorithm 10 line 14).
  List<int> nttDecode(List<int> r) {
    _fftCore(r, dit: true);
    for (int i = 0; i < r.length; i++) {
      r[i] = mod(F * r[i]);
    }
    return r;
  }

  void _fftCore(List<int> values, {required bool dit}) {
    final n = N;
    final bits = _log2Cached ??= log2(n);
    final skipStages = isKyber ? 1 : 0;
    // isDit = dit !== invertButterflies (invertButterflies is always true).
    final isDit = dit != true;
    final roots = nttZetas;
    // The zeta is constant per subarray and walks the table once globally
    // (grp = g++), which matches the Kyber/Dilithium reference NTTs where
    // the twist factor changes per subblock, not per butterfly.
    for (int i = 0, g = 1; i < bits - skipStages; i++) {
      final s = dit ? i + 1 + skipStages : bits - i;
      final m = 1 << s;
      final m2 = m >> 1;
      for (int k = 0; k < n; k += m) {
        final grp = g++;
        for (int j = 0; j < m2; j++) {
          final rootPos = dit ? n - grp : grp;
          final i0 = k + j;
          final i1 = k + j + m2;
          final omega = roots[rootPos];
          final b = values[i1];
          final a = values[i0];
          if (isDit) {
            final t = fMul(b, omega); // Standard DIT butterfly
            values[i0] = fAdd(a, t);
            values[i1] = fSub(a, t);
          } else {
            // DIT loop + inverted butterflies (Kyber decode)
            values[i0] = fAdd(b, a);
            values[i1] = fMul(fSub(b, a), omega);
          }
        }
      }
    }
  }

  /// Pack one little-endian `d`-bit word per coefficient (FIPS 203
  /// ByteEncode_d/ByteDecode_d, with optional lossy compression folded in).
  PolyCoder bitsCoder(int d,
      {required int Function(int) encode, required int Function(int) decode}) {
    return PolyCoder._(this, d, encode, decode);
  }
}

/// floor(log2(n)) for powers of two. Public so falcon.dart reuses it instead
/// of carrying an identical private copy.
int log2(int n) {
  int l = 0;
  while (1 << (l + 1) <= n) {
    l++;
  }
  return l;
}

/// Fixed-length poly <-> bytes coder produced by [Crystals.bitsCoder].
class PolyCoder {
  PolyCoder._(Crystals crystals, this.d, this._encodeCoef, this._decodeCoef)
      : N = crystals.N,
        Q = crystals.Q,
        _newPoly = crystals.newPoly,
        bytesLen = d * (crystals.N ~/ 8) {
    // Validate the carry shape once: accumulators must stay within 32 bits.
    for (int i = 0, bufLen = 0; i < N; i++) {
      bufLen += d;
      assert(bufLen <= 32, 'bitsCoder: d=$d overflows 32-bit accumulator');
      bufLen %= 8;
    }
    mask = d == 32 ? 0xffffffff : ~(-1 << d) & 0xffffffff;
  }

  final int N;
  final int Q;
  final int d;
  final int bytesLen;
  late final int mask;
  final List<int> Function(int) _newPoly;
  final int Function(int) _encodeCoef;
  final int Function(int) _decodeCoef;

  Uint8List encode(List<int> poly) {
    final r = Uint8List(bytesLen);
    for (int i = 0, buf = 0, bufLen = 0, pos = 0; i < poly.length; i++) {
      buf |= (_encodeCoef(poly[i]) & mask) << bufLen;
      bufLen += d;
      for (; bufLen >= 8; bufLen -= 8, buf >>= 8) {
        r[pos++] = buf & 0xff;
      }
    }
    return r;
  }

  List<int> decode(Uint8List bytes) {
    final r = _newPoly(N);
    for (int i = 0, buf = 0, bufLen = 0, pos = 0; i < bytes.length; i++) {
      buf |= bytes[i] << bufLen;
      bufLen += 8;
      for (; bufLen >= d; bufLen -= d, buf >>>= d) {
        r[pos++] = _decodeCoef(buf & mask);
      }
    }
    return r;
  }
}

/// Block reader bound to one (x, y) coordinate pair; successive [read] calls
/// continue the same SHAKE output stream. The returned buffer is reused and
/// must be consumed (or copied) before the next read.
class XofBlockReader {
  XofBlockReader(ShakeXof sponge, int blockLen)
      : _sponge = sponge,
        _buf = Uint8List(blockLen);

  final ShakeXof _sponge;
  final Uint8List _buf;

  Uint8List read() {
    _sponge.squeezeInto(_buf);
    return _buf;
  }
}

/// SHAKE-based extendable-output reader factory (noble _crystals.ts XOF):
/// `get(x, y)` rebinds the shared sponge to `seed || x || y`. One coordinate
/// stream is live at a time.
class Xof {
  Xof(this._mkShake, int seedLen, this._blockLen)
      : _seedBuf = Uint8List(seedLen + 2),
        _seedLen = seedLen;

  final ShakeXof Function() _mkShake;
  final Uint8List _seedBuf;
  final int _seedLen;
  final int _blockLen;

  factory Xof.shake128(Uint8List seed, [int? blockLen]) {
    final x = Xof(ShakeXof.shake128, seed.length, blockLen ?? 168);
    x._seedBuf.setRange(0, seed.length, seed);
    return x;
  }

  factory Xof.shake256(Uint8List seed, [int? blockLen]) {
    final x = Xof(ShakeXof.shake256, seed.length, blockLen ?? 136);
    x._seedBuf.setRange(0, seed.length, seed);
    return x;
  }

  XofBlockReader get(int x, int y) {
    _seedBuf[_seedLen] = x;
    _seedBuf[_seedLen + 1] = y;
    final sponge = _mkShake()
      ..absorb(_seedBuf)
      ..absorbFinal();
    return XofBlockReader(sponge, _blockLen);
  }

  /// Best-effort wipe of buffered state.
  void clean() {
    _seedBuf.fillRange(0, _seedBuf.length, 0);
  }
}
