// Falcon (round 3) signature algorithm — FN-DSA candidate, FIPS 206 not
// finalized. Four parameter sets: Falcon-512, Falcon-1024 and their padded
// fixed-size variants.
//
// Read this before using Falcon:
//
// - **Keys are implementation-specific.** The spec under-specifies keygen
//   (the NTRU solve pins details like the 25-bit scale_k and several
//   implementation-specific skips), so a seed does not produce portable
//   keys across libraries. Signatures and verification ARE portable: any
//   Falcon verifier accepts signatures produced by any conformant keygen.
//
// - **Float determinism.** Falcon's solver and sampler run on binary64
//   arithmetic with operation-order sensitivity; this port stores every
//   float table as an exact u64 bit pattern (src/falcon_tables.dart, pinned
//   bit-for-bit against the round-3 reference fpr.h/fpr.c) and keeps the
//   reference op order. Dart doubles are IEEE-754 binary64 on every
//   supported platform.
//
// - **Validation.** Byte-exact against the official round-3 KATs (200),
//   PQClean padded NIST KATs (4) and Algorand deterministic vectors (48) —
//   see vectors/falcon/README.md for the provenance chain.
//
// Unlike ML-DSA, Falcon has no standard deterministic signing mode; the
// `extraEntropy: false` path derives its randomness from the key and message
// (documented below), which is stable within this library but not a
// cross-library standard.
//
// Line-for-line twin of packages/post-quantum/src/falcon.ts (ported from
// falcon.ts in noble-post-quantum v0.8.0 — a read-only reference; this
// package has zero dependencies). JS 32-bit idioms are replaced with
// explicit masks; every replaced expression stays far inside 53-bit exact
// integer range so both languages compute identical values.

import 'dart:math' as math;
import 'dart:typed_data';

import 'crystals.dart';
import 'falcon_tables.dart';
import 'hashes/shake.dart';
import 'ml_dsa.dart' show SigKeyPair;
import 'utils.dart';

/// Integer polynomial mod Q (coefficients in [0, Q)).
typedef IPoly = Uint16List;

/// Small polynomial (f/g/F/G), centered representatives.
typedef SPoly = Int8List;

// Falcon's public modulus q = 12289 is also the NTT parameter chosen in round 3.
const int qFalcon = 12289; // 12 * 1024 + 1
const int qhalfFalcon = qFalcon >> 1;
// This 16-bit Montgomery kernel uses R = 2^16, so mul(x, R2) converts x into
// Montgomery form.
const int r2Falcon = 10952; // 2^32 mod q
const int q0iFalcon = 12287; // -1/q mod 2^16

final BigInt _qBig = BigInt.from(qFalcon);

// Deterministic Falcon (Lazar-Peikert, github.com/algorand/falcon) fixed salt,
// version 0: salt_version || logn || "FALCON_DET" || zero padding to 40 bytes.
const int _detSaltVersion = 0;
const List<int> _detSaltLabel = [
  70,
  65,
  76,
  67,
  79,
  78,
  95,
  68,
  69,
  84
]; // FALCON_DET

// Domain separator for the hedged signing stream. Kept byte-identical to the
// reference implementation's label on purpose: deterministic Falcon is
// implementation-defined (the spec fixes no derivation), and matching bytes
// keep this twin interoperable with it.
final Uint8List _signDeriveLabel = Uint8List.fromList(<int>[
  110, 111, 98, 108, 101, 45, 102, 97, 108, 99, 111, 110, 45, 115, 105, 103,
  110, 45, 118, 49, // noble-falcon-sign-v1
]);

/// Modular inverse of `x` modulo `y` (extended Euclid; y > 0).
BigInt falconInvert(BigInt x, BigInt y) {
  // Invariant: oldR = oldS·(x % y) + k·y — when oldR hits gcd = 1, oldS is
  // the inverse of x mod y (x % y ≡ x).
  var oldR = x % y;
  var r = y;
  var oldS = BigInt.one;
  var s = BigInt.zero;
  while (r != BigInt.zero) {
    final q = oldR ~/ r;
    final tmpR = oldR - q * r;
    oldR = r;
    r = tmpR;
    final tmpS = oldS - q * s;
    oldS = s;
    s = tmpS;
  }
  if (oldR != BigInt.one) {
    throw ArgumentError('falconInvert: not invertible');
  }
  return (oldS % y + y) % y;
}

/// Falcon's q-field Montgomery kernel: [mul] operates on Montgomery residues
/// and returns one. [inv] accepts a normal residue but returns its inverse in
/// Montgomery form, so div(x, y) can stay `mul(x, inv(y))`; callers like
/// [FalconIntPoly.toMontgomery] manage the representation boundaries.
///
/// JS parity: every product here is < 2^28 (q0i·z, Q·w) or < 2^31 (z+w), far
/// inside Dart's exact 64-bit int range, so the masks and shifts produce the
/// same values as the twin's Math.imul-based expression.
int falconIntMul(int x, int y) {
  var z = x * y; // < 2^28: both operands < Q < 2^14
  final w = qFalcon * ((z * q0iFalcon) & 0xffff); // < 2^27
  z = (z + w) >>> 16;
  z -= qFalcon;
  z += qFalcon & (z >> 31);
  return z; // canonical in [0, Q); JS's >>> 0 is a no-op for non-negative values here
}

/// Falcon's q-field inverse: y^(q-2) mod q, returned in Montgomery form.
int falconIntInv(int y) {
  if (y == 0) throw ArgumentError('division by zero');
  final e00 = falconIntMul(y, r2Falcon); // e0 = 1
  final e01 = falconIntMul(e00, e00); // 2 * e0 = 2
  final e02 = falconIntMul(e01, e00); // e1 + e0 = 3
  final e03 = falconIntMul(e02, e01); // e3 = e2 + e1 = 5
  final e04 = falconIntMul(e03, e03); // e4 = 2 * e3 = 10
  final e05 = falconIntMul(e04, e04); // e5 = 2 * e4 = 20
  final e06 = falconIntMul(e05, e05); // e6 = 2 * e5 = 40
  final e07 = falconIntMul(e06, e06); // e7 = 2 * e6 = 80
  final e08 = falconIntMul(e07, e07); // e8 = 2 * e7 = 160
  final e09 = falconIntMul(e08, e02); // e9 = e8 + e2 = 163
  final e10 = falconIntMul(e09, e08); // e10 = e9 + e8 = 323
  final e11 = falconIntMul(e10, e10); // e11 = 2 * e10 = 646
  final e12 = falconIntMul(e11, e11); // e12 = 2 * e11 = 1292
  final e13 = falconIntMul(e12, e09); // e13 = e12 + e9 = 1455
  final e14 = falconIntMul(e13, e13); // e14 = 2 * e13 = 2910
  final e15 = falconIntMul(e14, e14); // e15 = 2 * e14 = 5820
  final e16 = falconIntMul(e15, e10); // e16 = e15 + e10 = 6143
  final e17 = falconIntMul(e16, e16); // e17 = 2 * e16 = 12286
  return falconIntMul(e17, e00); // e18 = e17 + e0 = 12287
}

/// Per-dimension integer (mod-q) polynomial helpers wrapping the shared
/// CRYSTALS NTT: q = 12289, root of unity 7, `brvBits` fixed at 10 — for
/// N < 1024 the 10-bit reversal equals 2·(9-bit reversal), which is exactly
/// the square of the 1024th root, so one zeta table serves every dimension.
/// All mutators change their first argument in place; [div] also runs intt()
/// before returning, so callers treat these as owned temporary transforms,
/// not pure helpers.
class FalconIntPoly {
  FalconIntPoly._(this.logn)
      : n = 1 << logn,
        F = BigInt.from(1 << logn).modInverse(_qBig).toInt() {
    final crystals = Crystals(
      N: n,
      Q: qFalcon,
      F: F,
      rootOfUnity: 7,
      brvBits: 10,
      isKyber: false,
      newPoly: Uint16List.new,
    );
    _mod = crystals.mod;
    _smod = crystals.smod;
    _crystals = crystals;
  }

  final int logn;
  final int n;
  final int F;
  late final Crystals _crystals;
  late final int Function(int) _mod;
  late final int Function(int, int) _smod;

  IPoly create() => Uint16List(n);

  /// Forward NTT in place (mutates and returns `r`).
  IPoly ntt(IPoly r) {
    _crystals.nttEncode(r);
    return r;
  }

  /// Inverse NTT in place, normalized (mutates and returns `r`).
  IPoly intt(IPoly r) {
    _crystals.nttDecode(r);
    return r;
  }

  /// Canonical representative in [0, Q).
  int mod(int a) => _mod(a);

  /// Centered representative in [-6144, 6144] for odd q = 12289,
  /// not a generic [-q/2, q/2] range.
  int smod(int a, [int? modulo]) => _smod(a, modulo ?? qFalcon);

  /// Centered representatives of a mod-q poly (fresh Int16 list).
  Int16List signedEncode(IPoly p) {
    final out = Int16List(n);
    for (var i = 0; i < n; i++) {
      out[i] = _smod(p[i], qFalcon);
    }
    return out;
  }

  /// Mod-q representatives of centered coefficients (fresh poly).
  IPoly signedDecode(List<int> p) {
    final out = Uint16List(n);
    for (var i = 0; i < n; i++) {
      out[i] = _mod(p[i]);
    }
    return out;
  }

  int smallSqnorm(SPoly f) {
    var s = 0;
    var ng = 0;
    for (var u = 0; u < n; u++) {
      final z = f[u];
      s = (s + z * z) & 0xffffffff;
      ng |= s;
    }
    // JS: (s | -(ng >>> 31)) >>> 0 — ng >>> 31 collapses to 1 once any
    // partial sum reached 2^31; the Dart expression below mirrors it exactly.
    final collapse = ng >>> 31;
    return (s | (-collapse)) & 0xffffffff;
  }

  /// Signature-norm check against L2BOUND[logn] (inclusive).
  bool isShort(Int16List s1, Int16List s2) {
    var s = 0;
    var ng = 0;
    for (var u = 0; u < n; u++) {
      final z1 = (s1[u] << 16) >> 16;
      s = (s + (z1 * z1)) & 0xffffffff;
      ng |= s;
      final z2 = (s2[u] << 16) >> 16;
      s = (s + (z2 * z2)) & 0xffffffff;
      ng |= s;
    }
    if (ng & 0x80000000 != 0) s = 0xffffffff;
    return s <= l2Bound[logn];
  }

  IPoly sub(IPoly a, IPoly b) {
    for (var i = 0; i < n; i++) {
      a[i] = _mod(a[i] - b[i]);
    }
    return a;
  }

  IPoly toMontgomery(IPoly d) {
    for (var i = 0; i < n; i++) {
      d[i] = falconIntMul(d[i], r2Falcon);
    }
    return d;
  }

  IPoly mul(IPoly f, IPoly d) {
    for (var i = 0; i < n; i++) {
      f[i] = falconIntMul(f[i], d[i]);
    }
    return f;
  }

  IPoly div(IPoly f, IPoly d) {
    for (var i = 0; i < n; i++) {
      f[i] = falconIntMul(f[i], falconIntInv(d[i]));
    }
    intt(f);
    return f;
  }
}

final Map<int, FalconIntPoly> _intPolys = {};

/// Per-dimension integer poly helpers, cached per logn (Falcon uses logn 9/10).
FalconIntPoly getIntPoly(int logn) =>
    _intPolys.putIfAbsent(logn, () => FalconIntPoly._(logn));

// --- Float core: Falcon's binary64 complex FFT -------------------------------

/// One complex element of Falcon's binary64 float core (the TS twin's
/// `{ re, im }` object).
class _Cplx {
  const _Cplx(this.re, this.im);

  final double re;
  final double im;
}

typedef _CPoly = List<_Cplx>;

// Falcon's binary64 complex field wrapper. One IEEE operation per statement,
// in the reference's evaluation order — float-determinism rule 2. Dart
// performs no FMA contraction, so each `*`/`+`/`-` rounds separately,
// matching JS exactly.
_Cplx _cAdd(_Cplx a, _Cplx b) => _Cplx(a.re + b.re, a.im + b.im);
_Cplx _cSub(_Cplx a, _Cplx b) => _Cplx(a.re - b.re, a.im - b.im);
_Cplx _cMul(_Cplx a, _Cplx b) {
  final re = a.re * b.re - a.im * b.im;
  final im = a.re * b.im + a.im * b.re;
  return _Cplx(re, im);
}

_Cplx _cNeg(_Cplx a) => _Cplx(-a.re, -a.im);
_Cplx _cConj(_Cplx a) => _Cplx(a.re, -a.im);
_Cplx _cScale(_Cplx a, double x) => _Cplx(a.re * x, a.im * x);

// Left association `((a.re² + a.im²) + b.re²) + b.im²` matches the reference exactly.
double _cMagSqSum(_Cplx a, _Cplx b) =>
    a.re * a.re + a.im * a.im + b.re * b.re + b.im * b.im;

/// Falcon-local complex FFT over [_CPoly] — the exact loop shape of the twin's
/// src/fft.ts FFTCore (shared there with the CRYSTALS NTTs), instantiated for
/// complex binary64 elements. Operates in place. Falcon only ever calls it
/// with `invertButterflies: true, skipStages: 0`, the same settings as the
/// twin's fftOpts.
void _fftCoreF(
  _CPoly values, {
  required int n,
  required _CPoly roots,
  required bool dit,
  int skipStages = 0,
}) {
  if (skipStages != 0 && skipStages != 1) {
    throw ArgumentError('FFTCore: skipStages must be 0 or 1');
  }
  // noble semantics: isDit = dit !== invertButterflies, and invertButterflies
  // is always true here — dit:false (forward) uses the standard DIT butterfly.
  const invertButterflies = true;
  final isDit = dit != invertButterflies;
  final bits = log2(n);
  var g = 1;
  for (var i = 0; i < bits - skipStages; i++) {
    final s = dit ? i + 1 + skipStages : bits - i;
    final m = 1 << s;
    final m2 = m >> 1;
    for (var k = 0; k < n; k += m) {
      final grp = g++;
      final rootPos = dit ? n - grp : grp;
      final omega = roots[rootPos];
      for (var j = 0; j < m2; j++) {
        final i0 = k + j;
        final i1 = i0 + m2;
        final b = values[i1];
        final a = values[i0];
        if (isDit) {
          final t = _cMul(b, omega); // standard DIT butterfly
          values[i0] = _cAdd(a, t);
          values[i1] = _cSub(a, t);
        } else {
          // inverted butterflies (inverse direction)
          values[i0] = _cAdd(b, a);
          values[i1] = _cMul(_cSub(b, a), omega);
        }
      }
    }
  }
}

List<_Cplx> _decodeRootsInterleaved() {
  final out = <_Cplx>[];
  for (var i = 0; i < complexRoots.length; i += 2) {
    out.add(_Cplx(complexRoots[i], complexRoots[i + 1]));
  }
  return out;
}

/// Detached copy of the exact round-3 / PQClean fpr_gm_tab payload in
/// original order (ComplexArrInterleaved layout of falcon_tables.complexRoots).
final List<_Cplx> _complexRootsO = _decodeRootsInterleaved();

(Map<int, List<_Cplx>>, Map<int, List<_Cplx>>) _buildFftCoreRootTables() {
  final fwd = <int, List<_Cplx>>{};
  final inv = <int, List<_Cplx>>{};
  // Index 0 stays intentionally unused because _fftCoreF's forward group
  // counter starts at 1. The inverse pass reads roots as `n - grp`, so that
  // table is filled from the end and stores -conj(root) rather than plain
  // conjugates, matching Falcon's split/iFFT sign convention under the local
  // butterfly.
  for (var logn = 0; logn < 10; logn++) {
    final out = List<_Cplx>.filled(1 << logn, _Cplx(0, 0));
    final outC = List<_Cplx>.filled(1 << logn, _Cplx(0, 0));
    var g1 = 1;
    var g2 = 1;
    for (var i = 0; i < logn; i++) {
      final ng = 1 << i;
      for (var k = 0; k < ng; k++) {
        out[g1++] = _complexRootsO[(ng << 1) + k];
      }
      final ng2 = 1 << (logn - i);
      for (var k = 0; k < ng2 >> 1; k++) {
        outC[out.length - g2++] = _cNeg(_cConj(_complexRootsO[ng2 + k]));
      }
    }
    fwd[logn] = out;
    inv[logn] = outC;
  }
  return (fwd, inv);
}

final (Map<int, List<_Cplx>>, Map<int, List<_Cplx>>) _fftCoreRootTables =
    _buildFftCoreRootTables();

/// Mixed float-poly helper surface (twin of getFloatPoly): most methods
/// allocate / return fresh values, but [fft] and [ifft] mutate their _CPoly
/// input in place. Flat Float64List buffers use the [...re, ...im] layout.
class _FloatPoly {
  _FloatPoly._(this.logn)
      : n = 1 << logn,
        nComplex = (1 << logn) >> 1 {
    hn = log2(nComplex);
    inv = 1.0 / nComplex;
    _fwdRoots = _fftCoreRootTables.$1[hn]!;
    _invRoots = _fftCoreRootTables.$2[hn]!;
  }

  final int logn;
  final int n;
  final int nComplex;
  late final int hn;
  late final double inv;
  late final List<_Cplx> _fwdRoots;
  late final List<_Cplx> _invRoots;

  /// ComplexArr decode: [...re, ...im] flat doubles → complex poly.
  _CPoly to(Float64List f) {
    final half = f.length >> 1;
    if (f.length.isOdd) {
      throw ArgumentError(
          'Array length must be even to pair real and imaginary parts.');
    }
    final out = List<_Cplx>.filled(half, _Cplx(0, 0));
    for (var i = 0; i < half; i++) {
      out[i] = _Cplx(f[i], f[i + half]);
    }
    return out;
  }

  /// ComplexArr encode: complex poly → [...re, ...im] flat doubles.
  Float64List from(_CPoly f) {
    final out = Float64List(f.length * 2);
    for (var i = 0; i < f.length; i++) {
      out[i] = f[i].re;
      out[i + f.length] = f[i].im;
    }
    return out;
  }

  /// Numeric ArrayLike → complex poly. Runtime callers also pass HashToPoint's
  /// Uint16List output here (M4).
  _CPoly convSmall(List<int> f) {
    final half = f.length >> 1;
    if (f.length.isOdd) {
      throw ArgumentError(
          'Array length must be even to pair real and imaginary parts.');
    }
    final out = List<_Cplx>.filled(half, _Cplx(0, 0));
    for (var i = 0; i < half; i++) {
      out[i] = _Cplx(f[i].toDouble(), f[i + half].toDouble());
    }
    return out;
  }

  _CPoly add(_CPoly a, _CPoly b) {
    final out = List<_Cplx>.filled(a.length, _Cplx(0, 0));
    for (var j = 0; j < a.length; j++) {
      out[j] = _cAdd(a[j], b[j]);
    }
    return out;
  }

  _CPoly sub(_CPoly a, _CPoly b) {
    final out = List<_Cplx>.filled(a.length, _Cplx(0, 0));
    for (var j = 0; j < a.length; j++) {
      out[j] = _cSub(a[j], b[j]);
    }
    return out;
  }

  _CPoly neg(_CPoly a) {
    final out = List<_Cplx>.filled(a.length, _Cplx(0, 0));
    for (var j = 0; j < a.length; j++) {
      out[j] = _cNeg(a[j]);
    }
    return out;
  }

  _CPoly mul(_CPoly a, _CPoly b) {
    final out = List<_Cplx>.filled(a.length, _Cplx(0, 0));
    for (var j = 0; j < a.length; j++) {
      out[j] = _cMul(a[j], b[j]);
    }
    return out;
  }

  _CPoly conj(_CPoly a) {
    final out = List<_Cplx>.filled(a.length, _Cplx(0, 0));
    for (var j = 0; j < a.length; j++) {
      out[j] = _cConj(a[j]);
    }
    return out;
  }

  _CPoly mulConst(_CPoly a, double x) {
    final out = List<_Cplx>.filled(a.length, _Cplx(0, 0));
    for (var j = 0; j < a.length; j++) {
      out[j] = _cScale(a[j], x);
    }
    return out;
  }

  _CPoly scaleNorm(_CPoly a, Float64List b) {
    final out = List<_Cplx>.filled(a.length, _Cplx(0, 0));
    for (var j = 0; j < a.length; j++) {
      out[j] = _cScale(a[j], b[j]);
    }
    return out;
  }

  Float64List invNorm(_CPoly a, _CPoly b) {
    final out = Float64List(a.length);
    for (var j = 0; j < a.length; j++) {
      out[j] = 1.0 / _cMagSqSum(a[j], b[j]);
    }
    return out;
  }

  _CPoly fft(_CPoly f) {
    _fftCoreF(f, n: nComplex, roots: _fwdRoots, dit: false);
    return f;
  }

  _CPoly ifft(_CPoly f) {
    _fftCoreF(f, n: nComplex, roots: _invRoots, dit: true);
    for (var i = 0; i < f.length; i++) {
      f[i] = _cScale(f[i], inv);
    }
    return f;
  }
}

final Map<int, _FloatPoly> _floatPolys = {};

/// Per-dimension float poly helpers, cached per logn. Fresh-per-call in the TS
/// twin, but the closures are pure over immutable tables — caching changes
/// nothing observable.
_FloatPoly _getFloatPoly(int logn) =>
    _floatPolys.putIfAbsent(logn, () => _FloatPoly._(logn));

// --- Key/sig bit coders ------------------------------------------------------

int _identity(int v) => v;

/// Coefficient mapping applied by the bit coders (the TS twin's CoefCoder).
class _CoefCoder {
  const _CoefCoder(this.encode, this.decode);

  final int Function(int) encode;
  final int Function(int) decode;
}

/// Byte coder with an exact output length (the TS twin's BytesCoderLen).
abstract interface class _BodyCoder<T> {
  int get bytesLen;
  Uint8List encode(T value);
  T decode(Uint8List data);
}

/// Same as the ML-DSA bits coder, but MSB-first packing. Generic over the
/// poly storage (Int8List for small coefficients, Uint16List for mod-q).
class _PolyBitsCoder<T extends List<int>> implements _BodyCoder<T> {
  _PolyBitsCoder({
    required T Function(int) newPoly,
    required int n,
    required int d,
    required _CoefCoder c,
  })  : _newPoly = newPoly,
        _n = n,
        _d = d,
        _mask = (1 << d) - 1,
        _c = c,
        bytesLen = d * (n ~/ 8);

  @override
  final int bytesLen;
  final T Function(int) _newPoly;
  final int _n;
  final int _d;
  final int _mask;
  final _CoefCoder _c;

  @override
  Uint8List encode(T poly) {
    if (poly.length != _n) {
      throw ArgumentError('wrong length: expected $_n, got ${poly.length}');
    }
    final r = Uint8List(bytesLen);
    var buf = 0;
    var bufLen = 0;
    var pos = 0;
    for (var i = 0; i < poly.length; i++) {
      buf = (buf << _d) | (_c.encode(poly[i]) & _mask);
      bufLen += _d;
      for (; bufLen >= 8; bufLen -= 8) {
        r[pos++] = (buf >>> (bufLen - 8)) & 0xff;
      }
    }
    return r;
  }

  @override
  T decode(Uint8List bytes) {
    final r = _newPoly(_n);
    var buf = 0;
    var bufLen = 0;
    var pos = 0;
    for (var i = 0; i < bytes.length; i++) {
      buf = (buf << 8) | bytes[i];
      bufLen += 8;
      for (; bufLen >= _d; bufLen -= _d) {
        r[pos++] = _c.decode((buf >>> (bufLen - _d)) & _mask);
      }
    }
    return r;
  }
}

/// Coder delegates (the TS twin's inline object literals).
class _FnCoder<T> implements _BodyCoder<T> {
  _FnCoder(this.bytesLen,
      {required Uint8List Function(T) encodeFn,
      required T Function(Uint8List) decodeFn})
      : _encodeFn = encodeFn,
        _decodeFn = decodeFn;

  @override
  final int bytesLen;
  final Uint8List Function(T) _encodeFn;
  final T Function(Uint8List) _decodeFn;

  @override
  Uint8List encode(T value) => _encodeFn(value);

  @override
  T decode(Uint8List data) => _decodeFn(data);
}

/// Adds a single leading tag byte. Exact body validation is delegated to
/// [rest].decode(); encode() wipes the temporary encoded body after copying.
class _HeaderCoder<T> implements _BodyCoder<T> {
  _HeaderCoder(this.tag, this.rest);

  final int tag;
  final _BodyCoder<T> rest;

  @override
  int get bytesLen => 1 + rest.bytesLen;

  @override
  Uint8List encode(T value) {
    final body = rest.encode(value);
    final out = Uint8List(1 + body.length);
    out[0] = tag;
    out.setRange(1, out.length, body);
    wipe(body);
    return out;
  }

  @override
  T decode(Uint8List data) {
    if (data.isEmpty || data[0] != tag) {
      throw ArgumentError(
          'wrong tag: expected $tag, got 0x${data.isEmpty ? '-' : data[0].toRadixString(16)}');
    }
    return rest.decode(Uint8List.sublistView(data, 1));
  }
}

/// Concatenation of exactly three small-polynomial coders (the TS twin's
/// splitCoder('falcon.secretKey', fgCoder, fgCoder, FGCoder)).
class _Split3Coder implements _BodyCoder<List<SPoly>> {
  _Split3Coder(this.name, this._a, this._b, this._c);

  final String name;
  final _BodyCoder<SPoly> _a;
  final _BodyCoder<SPoly> _b;
  final _BodyCoder<SPoly> _c;

  @override
  int get bytesLen => _a.bytesLen + _b.bytesLen + _c.bytesLen;

  @override
  Uint8List encode(List<SPoly> from) {
    if (from.length != 3) {
      throw ArgumentError('$name: expected 3 elements, got ${from.length}');
    }
    final out = Uint8List(bytesLen);
    var pos = 0;
    final coders = [_a, _b, _c];
    for (var i = 0; i < 3; i++) {
      final encoded = coders[i].encode(from[i]);
      if (encoded.length != coders[i].bytesLen) {
        throw ArgumentError('$name: coder $i encoded to wrong length');
      }
      out.setRange(pos, pos + encoded.length, encoded);
      pos += encoded.length;
    }
    return out;
  }

  @override
  List<SPoly> decode(Uint8List to) {
    if (to.length != bytesLen) {
      throw ArgumentError(
          '$name: wrong length ${to.length}, expected $bytesLen');
    }
    final out = <SPoly>[];
    var pos = 0;
    for (final coder in [_a, _b, _c]) {
      out.add(
          coder.decode(Uint8List.sublistView(to, pos, pos + coder.bytesLen)));
      pos += coder.bytesLen;
    }
    return out;
  }
}

/// 14-bit MSB coder for public-key mod-q coefficients, with range checks in
/// both directions and a canonical re-encode check on decode.
_BodyCoder<IPoly> _modQCoder(FalconIntPoly intPoly, int n) {
  final coder = _PolyBitsCoder<IPoly>(
    newPoly: Uint16List.new,
    n: n,
    d: 14,
    c: const _CoefCoder(_identity, _identity),
  );
  return _FnCoder<IPoly>(
    coder.bytesLen,
    encodeFn: (poly) {
      // Keep these raw checks in sync with Q:
      // Falcon public-key coefficients must stay in [0, q - 1].
      for (var i = 0; i < poly.length; i++) {
        if (poly[i] >= qFalcon) {
          throw ArgumentError('public key coeff out of range');
        }
      }
      return coder.encode(poly);
    },
    decodeFn: (bytes) {
      // Round-3 Falcon requires exact body length here; otherwise truncated
      // keys decode as zero-padded and overlong keys silently ignore the tail.
      if (bytes.length != coder.bytesLen) {
        throw ArgumentError('wrong public key length');
      }
      final poly = coder.decode(bytes);
      for (var i = 0; i < poly.length; i++) {
        if (poly[i] >= qFalcon) {
          throw ArgumentError('public key coeff out of range');
        }
      }
      final normalized = coder.encode(poly);
      if (normalized.length != bytes.length) {
        throw ArgumentError('wrong public key length');
      }
      for (var i = 0; i < bytes.length; i++) {
        if (bytes[i] != normalized[i]) {
          throw ArgumentError('wrong public key encoding');
        }
      }
      return poly;
    },
  );
}

/// Symmetric signed-range coder reserving the most-negative value as a
/// non-canonical sentinel on decode.
_BodyCoder<SPoly> _trimI8Coder(int bits, int n) {
  // JS sign-extends via ToInt32 wrapping: ((w & m) << (32 - bits)) >> (32 - bits).
  // Dart ints are 64-bit, so that idiom is a no-op here (and on web ints it is
  // neither) — extend the sign width-independently via XOR-halving instead.
  final mask = (1 << bits) - 1;
  final half = 1 << (bits - 1);
  final coder = _PolyBitsCoder<SPoly>(
    newPoly: Int8List.new,
    n: n,
    d: bits,
    c: _CoefCoder(
      (v) => v & mask,
      (w) => ((w & mask) ^ half) - half,
    ),
  );
  return _FnCoder<SPoly>(
    coder.bytesLen,
    encodeFn: (poly) {
      // Secret-key trim encodings keep a symmetric signed range and reserve
      // the most-negative value as a non-canonical sentinel, so encode() and
      // decode() intentionally use different bounds.
      final maxV = (1 << (bits - 1)) - 1;
      final minV = -maxV;
      for (var i = 0; i < poly.length; i++) {
        if (poly[i] < minV || poly[i] > maxV) {
          throw ArgumentError('private key coeff out of range');
        }
      }
      return coder.encode(poly);
    },
    decodeFn: (bytes) {
      final poly = coder.decode(bytes);
      final minV = -(1 << (bits - 1));
      for (var i = 0; i < poly.length; i++) {
        if (poly[i] == minV) throw ArgumentError('forbidden private key coeff');
      }
      return poly;
    },
  );
}

// --- BigInt scalars & float helpers ------------------------------------------

/// Mask for the Gaussian sampler's 63-bit lanes.
const int _mask63 = 0x7fffffffffffffff;

/// JS `2 ** e` for integer e: every intermediate below is an exact power of
/// two, so the loop is correctly rounded — including into the subnormal range
/// (2^-1074) and overflow to Infinity — matching V8/JSC bit-for-bit.
double _pow2(int e) {
  var r = 1.0;
  if (e >= 0) {
    for (var i = 0; i < e; i++) {
      r *= 2.0;
    }
    return r;
  }
  for (var i = 0; i < -e; i++) {
    r /= 2.0;
  }
  return r;
}

/// JS BigInt shift semantics: a negative count flips to the opposite shift
/// (x >> -n === x << n, ECMA-262 Apply the Operator on BigInts). Dart's
/// BigInt.>> throws on negative counts instead. Falcon's reduce() schedule
/// produces negative shifts at the shallow recursion depths by design.
BigInt _bigShr(BigInt x, int sh) => sh >= 0 ? x >> sh : x << -sh;

/// JS `Math.round`: halves toward +∞. Never use Dart's `.round()` (halves
/// away from zero) — the result feeds integer s₂ coefficients.
int _jsRound(double x) => (x + 0.5).floor();

// --- Per-parameter-set instance ----------------------------------------------

/// Second prime for the NTRU basis check (prime, 9 * 2048 + 1; 19 has order
/// 2048, so x^N + 1 splits mod it).
const int _checkModulus = 18433;

const double _reduceBound = 2147483647.0;

/// Falcon instance options (the TS twin's FalconOpts).
class FalconOpts {
  const FalconOpts({
    required this.n,
    required this.padded,
    required this.sigLen,
    required this.fgBits,
    required this.fgLargeBits,
    required this.paddedLen,
    required this.maxS2Len,
  });

  final int n;
  final bool padded;

  /// Table 3.3 fixed padded detached bytes, including the detached header
  /// byte and 40-byte nonce.
  final int sigLen;
  final int fgBits;

  /// TS twin field `FGBits`.
  final int fgLargeBits;

  /// Compressed-s payload bytes only, excluding the detached header byte and
  /// 40-byte nonce.
  final int paddedLen;

  /// Compressed-s payload bytes only, excluding the detached header byte and
  /// 40-byte nonce.
  final int maxS2Len;
}

/// Falcon's NTRU solve (keygen worker): owns the per-keygen SHAKE256 stream
/// and the recursive Galois-division descent with the float LDL reduction.
/// Twin of the TS genFalcon-local NTRU class.
class _Ntru {
  _Ntru(this._falcon, int logn, Uint8List seed)
      : _logn = logn,
        _n = 1 << logn,
        _xof = ShakeXof.shake256()
          ..absorb(seed)
          ..absorbFinal();

  final Falcon _falcon;
  final int _logn;
  final int _n;
  final ShakeXof _xof;

  // Reusable 16-byte draw buffer for the Gaussian sampler — one allocation
  // per Ntru instance instead of two BigInts per draw.
  final Uint8List _drawBuf = Uint8List(16);
  late final ByteData _drawView = ByteData.sublistView(_drawBuf);

  int _gaussSingle() {
    final g = 1 << (10 - _logn);
    var val = 0;
    for (var i = 0; i < g; i++) {
      // 128 random bits as two native u64s (little-endian, matching the
      // BigInt little-endian read this replaces). Bit 63 of the low word is
      // the sign; the low 63 bits of each word are the two thresholds —
      // every value the table compares against fits in 63 bits.
      _xof.squeezeInto(_drawBuf);
      final lo = _drawView.getUint64(0, Endian.little);
      final hi = _drawView.getUint64(8, Endian.little);
      final r1 = lo & _mask63;
      final r2 = hi & _mask63;
      final sign = (lo >>> 63) & 1;
      var f = r1 < gauss1024[0] ? 1 : 0;
      var v = 0;
      for (var k = 1; k < gauss1024.length; k++) {
        final tBit = r2 >= gauss1024[k] ? 1 : 0;
        v |= k & -(tBit & (f ^ 1));
        f |= tBit;
      }
      val += sign == 1 ? -v : v;
    }
    return val;
  }

  SPoly _polyGauss() {
    final n = 1 << _logn;
    var mod2 = 0; // xor sum of previous elements
    final f = Int8List(n);
    for (var u = 0; u < n; u++) {
      var s = 0;
      while (true) {
        s = _gaussSingle();
        if (s < -127 || s > 127) continue;
        if (u == n - 1 && (mod2 ^ (s & 1)) == 0) continue;
        break;
      }
      if (u < n - 1) mod2 ^= s & 1;
      f[u] = s;
    }
    return f;
  }

  List<BigInt> _galoisNorm(int logn, List<BigInt> a) {
    final n = 1 << logn;
    final d = List<BigInt>.filled(n >> 1, BigInt.zero);
    for (var k = 0; k < n; k += 2) {
      var s = BigInt.zero;
      for (var i = 0; i <= k; i += 2) {
        s += a[i] * a[k - i];
      }
      for (var i = k + 2; i < n; i += 2) {
        s -= a[i] * a[k + n - i];
      }
      d[k >>> 1] = s;
    }
    for (var k = 0; k < n; k += 2) {
      var s = BigInt.zero;
      for (var i = 1; i < k; i += 2) {
        s += a[i] * a[k - i];
      }
      for (var i = k + 1; i < n; i += 2) {
        s -= a[i] * a[k + n - i];
      }
      d[k >>> 1] -= s;
    }
    return d;
  }

  void _mulConjD(int logn, List<BigInt> d, List<BigInt> a, List<BigInt> b) {
    final n = 1 << logn;
    for (var k = 0; k < n; k++) {
      var s = BigInt.zero;
      for (var i = 0; i <= k; i += 2) {
        s += b[i >>> 1] * a[k - i];
      }
      for (var i = k + 2 - (k & 1); i < n; i += 2) {
        s -= b[i >>> 1] * a[k + n - i];
      }
      if ((k & 1) == 0) {
        d[k] = s;
      } else {
        d[k] = -s;
      }
    }
  }

  void _subMul(
      int logn, List<BigInt> a, List<BigInt> b, List<BigInt> c, BigInt e) {
    final n = 1 << logn;
    for (var k = 0; k < n; k++) {
      var s = BigInt.zero;
      for (var i = 0; i <= k; i++) {
        s += b[i] * c[k - i];
      }
      for (var i = k + 1; i < n; i++) {
        s -= b[i] * c[k + n - i];
      }
      a[k] -= s <<
          e.toInt(); // JS shifts BigInt by BigInt; Dart needs int (e ≤ 31·llen)
    }
  }

  bool _reduce(
    int logn,
    List<BigInt> f,
    List<BigInt> g,
    List<BigInt> bigF,
    List<BigInt> bigG,
    int lognTop,
  ) {
    // Algorithm 7: Reduce(f, g, F, G) (Page 35): k ← ⌊(Ff*+Gg*)/(ff*+gg*)⌋;
    // F ← F - kf; G ← G - kg; repeat while k ≠ 0. Multiple iterations may
    // be needed if k is computed in small precision.
    final n = 1 << logn;
    final depth = lognTop - logn;
    final floatPoly = _getFloatPoly(logn);
    final slen = maxBlSmall[depth];
    final llen = maxBlLarge[depth];
    var maxFGBits = 31 * llen;
    var fgLen = llen;
    final scalefg = 31 * (slen - 10);
    final (avgBits, stdBits) = bitLength[depth];
    final fgMaxBits = avgBits + 6 * stdBits;
    final fgMinBits = avgBits - 6 * stdBits;
    // JS Math.round of an exact integer — identity, so a plain int in Dart.
    var scaleK = 31 * llen - fgMinBits;
    final fx = Float64List(n);
    final gx = Float64List(n);
    for (var i = 0; i < n; i++) {
      fx[i] = _bigShr(f[i], scalefg).toDouble();
      gx[i] = _bigShr(g[i], scalefg).toDouble();
    }
    final rt3 = floatPoly.conj(floatPoly.fft(floatPoly.to(fx)));
    final rt4 = floatPoly.conj(floatPoly.fft(floatPoly.to(gx)));
    final rt5 = floatPoly.invNorm(rt3, rt4);

    final fx2 = Float64List(n);
    final gx2 = Float64List(n);
    final k = List<BigInt>.filled(n, BigInt.zero);
    while (true) {
      final scaleFG = 31 * (fgLen - 10);
      for (var i = 0; i < n; i++) {
        fx2[i] = _bigShr(bigF[i], scaleFG).toDouble();
        gx2[i] = _bigShr(bigG[i], scaleFG).toDouble();
      }
      final rt2 = floatPoly.mul(floatPoly.fft(floatPoly.to(gx2)), rt4);
      final rt1 = floatPoly.mul(floatPoly.fft(floatPoly.to(fx2)), rt3);
      final rt2f = floatPoly.from(
        floatPoly.ifft(floatPoly.scaleNorm(floatPoly.add(rt2, rt1), rt5)),
      );
      final pdc = _pow2(scaleFG - scalefg - scaleK);
      for (var i = 0; i < n; i++) {
        final val = rt2f[i] * pdc;
        if (val <= -_reduceBound || val >= _reduceBound) return false;
        k[i] = BigInt.from(_jsRound(val));
      }
      _subMul(logn, bigF, f, k, BigInt.from(scaleK)); // 3:     F ← F - kf
      _subMul(logn, bigG, g, k, BigInt.from(scaleK)); // 4:     G ← G - kg
      final maxfgNew = scaleK + fgMaxBits + 10;
      if (maxfgNew < maxFGBits) maxFGBits = maxfgNew;
      if (fgLen > 1 && fgLen * 31 >= maxFGBits + 31) fgLen--;
      if (scaleK <= 0) break;
      scaleK -= 25;
      if (scaleK < 0) scaleK = 0;
    }
    return true;
  }

  /// Recursive descent from logn to 0 (Algorithm 6: NTRUSolve).
  bool _solveBranch(
    int logn,
    List<BigInt> f,
    List<BigInt> g,
    List<BigInt> bigF,
    List<BigInt> bigG, [
    int? lognTop,
  ]) {
    if (logn == 0) {
      // 1: if n = 1 then — extended GCD on the two scalars
      final xf = f[0];
      final xg = g[0];
      // We can rely on 'falconInvert' to throw if they are not coprime.
      if (xf <= BigInt.zero || xg <= BigInt.zero) return false;
      try {
        final u1 = falconInvert(xf, xg); // if gcd(f, g) ≠ 1 then
        final v1 = (BigInt.one - u1 * xf) ~/ xg;
        bigF[0] = -v1 * _qBig; // 5:     (F, G) ← (vq, uq)
        bigG[0] = u1 * _qBig;
        return true;
      } on ArgumentError {
        return false;
      }
    }
    final top = lognTop ?? logn;
    final n = 1 << logn;
    final hn = n >>> 1;
    if (f.length < n || g.length < n) return false;
    final fp = _galoisNorm(logn, f); // 8:     f' ← N(f)
    final gp = _galoisNorm(logn, g); // 9:     g' ← N(g)
    final f2 = List<BigInt>.filled(hn, BigInt.zero); // 10: (F', G') ← NTRUSolve
    final g2 = List<BigInt>.filled(hn, BigInt.zero);
    if (!_solveBranch(logn - 1, fp, gp, f2, g2, top)) return false;
    _mulConjD(logn, bigF, g, f2); // 11:    F ← F'(x²)g(-x)
    _mulConjD(logn, bigG, f, g2); // 12:    G ← G'(x²)f(-x)
    return _reduce(logn, f, g, bigF, bigG, top); // 13: Reduce(f, g, F, G)
  }

  (SPoly, SPoly)? _solve(SPoly f, SPoly g) {
    // Algorithm 5: NTRUGen(φ, q) steps 12–15: NTRUSolve + smallness check.
    final n = 1 << _logn;
    final bf = [for (var i = 0; i < n; i++) BigInt.from(f[i])];
    final bg = [for (var i = 0; i < n; i++) BigInt.from(g[i])];
    final bF = List<BigInt>.filled(n, BigInt.zero);
    final bG = List<BigInt>.filled(n, BigInt.zero);
    if (!_solveBranch(_logn, bf, bg, bF, bG)) return null;
    final bigF = Int8List(n);
    final bigG = Int8List(n);
    for (var i = 0; i < n; i++) {
      final x = bF[i];
      final y = bG[i];
      if (x < _minus127 || x > _plus127 || y < _minus127 || y > _plus127) {
        return null;
      }
      bigF[i] = x.toInt();
      bigG[i] = y.toInt();
    }
    return (bigF, bigG);
  }

  (SPoly, SPoly, SPoly, SPoly, IPoly) generate() {
    // Algorithm 4: Keygen(φ, q) — rejection loop until every check passes.
    const max = 1000000;
    var curr = 0;
    while (true) {
      if (curr++ == max) throw StateError("can't generate key");
      final f = _polyGauss();
      final g = _polyGauss();
      var lim = 1 << (_falcon.opts.fgBits - 1);
      for (var u = 0; u < _n; u++) {
        if (f[u] >= lim || f[u] <= -lim || g[u] >= lim || g[u] <= -lim) {
          lim = -1;
          break;
        }
      }
      if (lim < 0) continue;
      final normf = _falcon.intPoly.smallSqnorm(f);
      final normg = _falcon.intPoly.smallSqnorm(g);
      // JS sums mod 2^32 here; Dart's wider int takes the same branch: the
      // 2^31 overflow flag is unreachable for Falcon's fgBits-bounded
      // coefficients (max squared norm ~2^20), and sums below 2^31 pass
      // through ToInt32 untouched.
      final norm = (normf + normg) | -((normf | normg) >>> 31);
      // Cheap integer prefilter for the same 1.17^2*q Gram-Schmidt bound;
      // ceil(BNORM_MAX) = 16823.
      if (norm >= 16823) continue;
      var rt1 = _falcon._floatPoly.fft(_falcon._floatPoly.convSmall(f));
      var rt2 = _falcon._floatPoly.fft(_falcon._floatPoly.convSmall(g));
      final rt3 = _falcon._floatPoly.invNorm(rt1, rt2);
      rt1 = _falcon._floatPoly.ifft(_falcon._floatPoly.scaleNorm(
        _falcon._floatPoly
            .mulConst(_falcon._floatPoly.conj(rt1), qFalcon.toDouble()),
        rt3,
      ));
      rt2 = _falcon._floatPoly.ifft(_falcon._floatPoly.scaleNorm(
        _falcon._floatPoly
            .mulConst(_falcon._floatPoly.conj(rt2), qFalcon.toDouble()),
        rt3,
      ));
      // Separate reals and then imaginary to enforce numerical stability
      var bnorm = 0.0;
      for (var u = 0; u < rt1.length; u++) {
        bnorm += rt1[u].re * rt1[u].re;
        bnorm += rt2[u].re * rt2[u].re;
      }
      for (var u = 0; u < rt1.length; u++) {
        bnorm += rt1[u].im * rt1[u].im;
        bnorm += rt2[u].im * rt2[u].im;
      }
      if (!(bnorm < bnormMax)) continue;
      IPoly pub;
      try {
        pub = _falcon._computePublic(f, g);
      } catch (_) {
        continue;
      }
      final solved = _solve(f, g);
      if (solved == null) continue;
      return (f, g, solved.$1, solved.$2, pub); // f g F G h
    }
  }
}

final BigInt _minus127 = BigInt.from(-127);
final BigInt _plus127 = BigInt.from(127);

/// Falcon-specific Golomb-Rice compressed format:
/// Vec<[1bit sign, 7 bit low, array(1 terminated).length==high <<7]>.
/// decode() returns only coefficients, so callers must still enforce exact
/// consumed length / canonical framing around the payload.
class _CompCoder {
  _CompCoder(this._n);
  final int _n;
  static const int _limit = 2047;

  /// Algorithm 17: Compress(s, slen) (Page 47).
  Uint8List encode(Int16List data) {
    if (data.length != _n) throw ArgumentError('wrong length');
    final res = BytesBuilder();
    var buf = 0;
    var bufLen = 0;
    // JS writeBits relies on ToInt32 wrapping; bufLen stays <= 23 here, so the
    // value never reaches bit 31 and Dart's 64-bit int computes it exactly.
    void writeBits(int nb, int v) {
      bufLen += nb;
      buf = (buf << nb) | v;
      // flush buffer if bigger than byte; bufLen legitimately reaches 0
      // after the final full byte.
      while (bufLen >= 8) {
        bufLen -= 8;
        res.addByte((buf >>> bufLen) & 0xff);
        if (bufLen > 0) {
          buf &= (1 << bufLen) - 1;
        } else {
          buf = 0;
        }
      }
    }

    for (var i = 0; i < _n; i++) {
      var v = data[i];
      if (v < -_limit || v > _limit) {
        throw ArgumentError('data[$i]=$v out of range');
      }
      final sign = v < 0 ? 1 : 0;
      v = v.abs();
      writeBits(1, sign);
      writeBits(7, v & 0x7f); // low
      writeBits((v >>> 7) + 1, 1); // high (unary)
    }
    if (bufLen > 0) res.addByte((buf << (8 - bufLen)) & 0xff);
    return res.toBytes();
  }

  /// Algorithm 18: Decompress(str, slen) (Page 48). Rejects negative-zero
  /// encodings, unary runs above the LIMIT, and non-zero trailing bits.
  Int16List decode(Uint8List data) {
    final res = Int16List(_n);
    var buf = 0;
    var bufLen = 0;
    var pos = 0;
    int readBits(int nb) {
      for (; bufLen < nb && pos < data.length; bufLen += 8) {
        buf = (buf << 8) | data[pos++];
      }
      if (bufLen < nb) {
        throw ArgumentError(
          'end of buffer: len=$bufLen buf=$buf '
          'lastByte=${pos < data.length ? data[pos] : null}',
        );
      }
      bufLen -= nb;
      final val = buf >>> bufLen;
      if (bufLen > 0) {
        buf &= (1 << bufLen) - 1;
      } else {
        buf = 0;
      }
      return val;
    }

    for (var resPos = 0; resPos < _n; resPos++) {
      final sign = readBits(1);
      final low = readBits(7);
      var high = 0;
      // Reference comp_decode adds 128 for each unary zero and rejects
      // immediately above 2047. Waiting for the terminating one first lets an
      // invalid coefficient scan the entire input.
      while (readBits(1) == 0) {
        high++;
        if (high > _limit >>> 7) {
          throw ArgumentError('limit: ${low | (high << 7)} > $_limit');
        }
      }
      final v = low | (high << 7);
      if (sign == 1 && v == 0) throw ArgumentError('negative zero encoding');
      if (v > _limit) throw ArgumentError('limit: $v > $_limit');
      res[resPos] = sign == 1 ? -v : v;
    }
    if (buf != 0) throw ArgumentError('non-empty accumulator');
    return res;
  }
}

// Falcon padded-signature helper: zero-fills s2 up to the fixed payload
// width. Decode-side padding checks live in _decodePaddedSig.
Uint8List _padEncode(Uint8List data, int len) {
  final res = Uint8List(len);
  res.setRange(0, data.length, data);
  return res;
}

// --- ChaCha20 (RFC 8439 §2.3 block fn) + float helpers for the FFT sampler ---

/// Float scalars scaling FFT-domain products by 1/q — the sign step computes
/// t = FFT(c) ⊙ B̂⁻¹ whose halves carry the ±1/q factor.
final double _fInvQ = 1.0 / qFalcon;
final double _fMinusInvQ = -_fInvQ;

/// sqrt is correctly rounded IEEE-754 in both JS and Dart — safe to share.
double _sqrt(double x) => math.sqrt(x);

/// 32-bit left rotation over canonical-unsigned words.
int _rotl32(int x, int n) => ((x << n) | (x >>> (32 - n))) & 0xffffffff;

/// Falcon's PRNG uses the RFC 8439 §2.3 block function with all 32 bits of
/// state word 12 drawn from SHAKE256. Its own 64-bit counter is mixed into
/// words 14 and 15.
void _chacha20Block(Uint32List state, Uint32List out) {
  out.setAll(0, state);
  void quarterRound(int a, int b, int c, int d) {
    out[a] = out[a] + out[b]; // Uint32List stores wrap mod 2^32
    out[d] = _rotl32(out[d] ^ out[a], 16);
    out[c] = out[c] + out[d];
    out[b] = _rotl32(out[b] ^ out[c], 12);
    out[a] = out[a] + out[b];
    out[d] = _rotl32(out[d] ^ out[a], 8);
    out[c] = out[c] + out[d];
    out[b] = _rotl32(out[b] ^ out[c], 7);
  }

  for (var i = 0; i < 10; i++) {
    quarterRound(0, 4, 8, 12);
    quarterRound(1, 5, 9, 13);
    quarterRound(2, 6, 10, 14);
    quarterRound(3, 7, 11, 15);
    quarterRound(0, 5, 10, 15);
    quarterRound(1, 6, 11, 12);
    quarterRound(2, 7, 8, 13);
    quarterRound(3, 4, 9, 14);
  }
  for (var i = 0; i < 16; i++) {
    out[i] = out[i] + state[i];
  }
}

({List<_Cplx> g00, List<_Cplx> g01, List<_Cplx> g11}) _ldlFFT(
  int logn,
  List<_Cplx> g00t,
  List<_Cplx> g01t,
  List<_Cplx> g11t,
) {
  // Algorithm 8: LDL*(G) (Page 37) — G = LDL* over FFT(Q[x]/(φ)); the tree
  // node then splits D00/D11 per Algorithm 9 (ffLDL*).
  // Recursive calls may alias g00t and g11t, and the top-level arrays persist
  // across signing retries. LDL replaces array entries, so shallow copies
  // keep both kinds of caller state intact.
  g00t = g00t.sublist(0);
  g01t = g01t.sublist(0);
  g11t = g11t.sublist(0);
  final hn = 1 << (logn - 1);
  for (var i = 0; i < hn; i++) {
    final g01 = g01t[i];
    final g11 = g11t[i];
    final mu = _cScale(g01, 1.0 / g00t[i].re);
    g11t[i] = _Cplx(g11.re - (mu.re * g01.re + mu.im * g01.im), g11.im);
    g01t[i] = _cConj(mu);
  }
  return (g00: g00t, g01: g01t, g11: g11t);
}

double _approxExp(double x, double ccs) {
  // Algorithm 13: ApproxExp(x, ccs) (Page 42) — polynomial approximation of
  // ccs · exp(-x); berExp() applies the later 2^63 scaling. FACCT / round-3
  // Falcon's leading 1.0 coefficient is implicit in the return expression,
  // so the table stores the remaining 12 polynomial coefficients only.
  const ev = approxExp;
  final y = -x;
  var z = ev[ev.length - 1];
  for (var i = ev.length - 2; i >= 0; i--) {
    z = z * y + ev[i];
  }
  return ccs * (1.0 + z * y);
}

/// Supplies the public 40-byte nonce and the secret 48-byte sampler seed,
/// in that order (KAT streams depend on it).
typedef _SignCoins = ({Uint8List nonce, Uint8List seed}) Function(
    Uint8List sk, Uint8List msg);

void _cleanCPoly(Iterable<List<_Cplx>> polys) {
  for (final p in polys) {
    for (var i = 0; i < p.length; i++) {
      p[i] = const _Cplx(0, 0);
    }
  }
}

/// Falcon's FFT-domain Gaussian sampler (FFSampling): owns the SHAKE256 seed
/// stream, the ChaCha20 block PRNG it feeds, and the LDL* tree walk. One
/// instance per signing call; [destroy] wipes the secret-derived state. Twin
/// of the TS genFalcon-local FFSampler class.
class _FFsampler {
  _FFsampler(
    this._fp,
    this.logn,
    Uint8List seed,
    List<_Cplx> b00,
    this._b01,
    List<_Cplx> b10,
    this._b11,
  )   : _shake = ShakeXof.shake256()
          ..absorb(seed)
          ..absorbFinal(),
        _shakeBuf = Uint8List(56),
        _buf = Uint8List(8 * 16 * 4),
        _seedWords = Uint32List(12), // 8 key words and 4 nonce words
        _chachaState = Uint32List(16),
        _curBlock = Uint32List(16) {
    _chachaState.setAll(0, chacha20Sigma);
    _shakeView = ByteData.sublistView(_shakeBuf);
    _ctrView = ByteData.sublistView(_shakeBuf, 48, 56);
    _bufView = ByteData.sublistView(_buf);
    pos = _buf.length; // not filled yet!
    final g = _gramFFT(b00, b10);
    _g00 = g.g00;
    _g01 = g.g01;
    _g11 = g.g11;
  }

  final _FloatPoly _fp;
  final int logn;
  final ShakeXof _shake;
  final Uint8List _shakeBuf;
  late final ByteData _shakeView;
  late final ByteData _ctrView;
  final Uint8List _buf;
  late final ByteData _bufView;
  int pos = 0;
  // The 64-bit stream counter lives as two 32-bit halves so every step is a
  // 32-bit operation (the JS twin carries one BigInt; the halves are exactly
  // its `ctr & 0xffffffff` and `ctr >> 32n`).
  int _ctrLo = 0;
  int _ctrHi = 0;
  final Uint32List _seedWords;
  final Uint32List _chachaState;
  final Uint32List _curBlock;
  final List<_Cplx> _b01;
  final List<_Cplx> _b11;
  late final List<_Cplx> _g00;
  late final List<_Cplx> _g01;
  late final List<_Cplx> _g11;

  void destroy() {
    wipe(_shakeBuf);
    wipe(_buf);
    _chachaState.fillRange(0, 16, 0);
    _curBlock.fillRange(0, 16, 0);
    _cleanCPoly([_b01, _b11, _g00, _g01, _g11]);
  }

  void _refill(int minBytes) {
    if (_buf.length - pos >= minBytes) return;
    final state = _chachaState;
    final block32 = _curBlock;
    for (var i = 0; i < 8; i++) {
      state[14] = _seedWords[10] ^ _ctrLo;
      state[15] = _seedWords[11] ^ _ctrHi;
      _chacha20Block(state, block32);
      // Interleave like Falcon's AVX2 layout (by u32 chunks from 8 parallel
      // chacha20 blocks), serialized little-endian so byte-level consumers
      // are host-endian independent. (The reference swaps the u32 view in
      // place on big-endian hosts, which would toggle seedWords across
      // signing retries — here serialization is explicit.)
      for (var j = 0; j < 16; j++) {
        _bufView.setUint32((i + j * 8) * 4, block32[j], Endian.little);
      }
      _ctrLo = (_ctrLo + 1) & 0xffffffff;
      if (_ctrLo == 0) _ctrHi = (_ctrHi + 1) & 0xffffffff;
    }
    pos = 0;
  }

  /// Algorithm 12: BaseSampler() (Page 41) — z0 ∈ {0..18} from the 72-bit
  /// uniform draw and the GAUSS0 CDT.
  int _gaussian0() {
    _refill(9);
    final t0 = _bufView.getUint32(pos, Endian.little);
    final t1 = _bufView.getUint32(pos + 4, Endian.little);
    final t2 = _buf[pos + 8];
    pos += 9;
    final v0 = t0 & 0xffffff;
    final v1 = ((t0 >>> 24) & 0xff) | ((t1 & 0xffff) << 8);
    final v2 = ((t1 >>> 16) & 0xffff) | (t2 << 16);
    var z = 0;
    for (var i = 0; i < gauss0.length; i += 3) {
      // JS compares with ToInt32-wrapped 32-bit differences whose top bit is
      // the branch; masking to 32 bits before >>> 31 keeps that bit exact on
      // Dart's 64-bit ints (and on web's 32-bit emulation).
      var cc = ((v0 - gauss0[i + 2]) & 0xffffffff) >>> 31;
      cc = ((((v1 - gauss0[i + 1]) & 0xffffffff) - cc) & 0xffffffff) >>> 31;
      cc = ((((v2 - gauss0[i]) & 0xffffffff) - cc) & 0xffffffff) >>> 31;
      z += cc;
    }
    return z;
  }

  /// Algorithm 14: BerExp(x, ccs) (Page 43) — a single bit, 1 with
  /// probability ≈ ccs · exp(-x).
  bool _berExp(double x, double ccs) {
    var s = (x * 1.4426950408889633870046509401).truncate();
    final r = x - s * 0.69314718055994530941723212146;
    var e = _approxExp(r, ccs);
    e *= 2147483648.0;
    var z1 = e.truncate(); // e < 2^31, so JS's wrapping `e | 0` is identical
    e = (e - z1) * 4294967296.0;
    var z0 = e.truncate(); // < 2^32: exact even on web's 53-bit ints
    z1 = ((z1 << 1) | (z0 >>> 31)) & 0xffffffff;
    z0 = (z0 << 1) & 0xffffffff;
    // JS `s = (s | ((63 - s) >>> 26)) & 63` clamps s > 63 to 63; the >>> 26
    // high-bits trick collapses to the same value under & 63 for negatives.
    s = (s | ((63 - s) >>> 26)) & 63;
    final sm = -(s >>> 5); // 0 or -1 (all selection bits)
    z0 ^= sm & (z0 ^ z1);
    z1 &= ~sm;
    s &= 31;
    // JS: z0 = (z0 >>> s) | ((z1 << (31 - s)) << 1) — int32 shifts wrap, so
    // mask the low 32 bits of every step (exact on 64-bit ints, and web-safe
    // because every masked intermediate stays below 2^32).
    final hiShift = (z1 << (31 - s)) & 0xffffffff;
    z0 = ((z0 >>> s) | ((hiShift << 1) & 0xffffffff)) & 0xffffffff;
    z1 = (z1 >>> s) & 0xffffffff;
    for (var j = 0; j < 2; j++) {
      for (var i = 24; i >= 0; i -= 8) {
        _refill(1);
        final w = _buf[pos++];
        final bz = (z1 >>> i) & 0xff;
        if (w != bz) return w < bz;
      }
      z1 = z0;
    }
    return false;
  }

  /// Algorithm 15: SamplerZ(μ, σ') (Page 43) — an integer z very close to
  /// D_{Z,μ,σ'}.
  int _samplerZ(double mu, double isigma) {
    final s = mu.floor();
    final r = mu - s;
    final dss = isigma * isigma * 0.5;
    final ccs = isigma * sigmaMin[logn];
    while (true) {
      final z0 = _gaussian0();
      _refill(1);
      final b = _buf[pos++] & 1;
      final z = (((z0 << 1) + 1) & -b) - z0;
      var x = z - r;
      x = x * x * dss - z0 * z0 * 0.1508650488753727203494747755;
      if (_berExp(x, ccs)) return s + z;
    }
  }

  /// Algorithm 1: splitfft(FFT(f)) (Page 29).
  ({List<_Cplx> f0, List<_Cplx> f1}) _splitFFT(int l, List<_Cplx> f) {
    final hn = 1 << (l - 1);
    final qn = hn >> 1;
    if (l == 1) {
      return (
        f0: [_Cplx(f[0].re, 0.0)],
        f1: [_Cplx(f[0].im, 0.0)],
      );
    }
    final f0t = List<_Cplx>.filled(qn, const _Cplx(0, 0));
    final f1t = List<_Cplx>.filled(qn, const _Cplx(0, 0));
    for (var i = 0; i < qn; i++) {
      final a = f[i << 1];
      final b = f[(i << 1) + 1];
      f0t[i] = _cScale(_cAdd(a, b), 0.5);
      f1t[i] = _cScale(_cMul(_cSub(a, b), _cConj(_complexRootsO[i + hn])), 0.5);
    }
    return (f0: f0t, f1: f1t);
  }

  ({List<_Cplx> f0, List<_Cplx> f1}) _splitSelfAdjFFT(int l, List<_Cplx> f) {
    final hn = 1 << (l - 1);
    final qn = hn >> 1;
    if (l == 1) {
      return (f0: [_Cplx(f[0].re, 0.0)], f1: [const _Cplx(0, 0)]);
    }
    final f0t = List<_Cplx>.filled(qn, const _Cplx(0, 0));
    final f1t = List<_Cplx>.filled(qn, const _Cplx(0, 0));
    for (var i = 0; i < qn; i++) {
      final a = f[i << 1];
      final b = f[(i << 1) + 1];
      f0t[i] = _cScale(_cAdd(a, b), 0.5);
      f1t[i] = _cScale(
        _cScale(_cConj(_complexRootsO[i + hn]), _cSub(a, b).re),
        0.5,
      );
    }
    return (f0: f0t, f1: f1t);
  }

  /// Algorithm 2: mergefft(f0, f1) (Page 29).
  List<_Cplx> _mergeFFT(int l, List<_Cplx> f0, List<_Cplx> f1) {
    final hn = 1 << (l - 1);
    final qn = hn >> 1;
    if (l == 1) return [_Cplx(f0[0].re, f1[0].re)];
    final ft = List<_Cplx>.filled(2 * qn, const _Cplx(0, 0));
    for (var i = 0; i < qn; i++) {
      final a = f0[i];
      final c = _cMul(f1[i], _complexRootsO[i + hn]);
      ft[i << 1] = _cAdd(a, c);
      ft[(i << 1) + 1] = _cSub(a, c);
    }
    return ft;
  }

  ({List<_Cplx> g00, List<_Cplx> g01, List<_Cplx> g11}) _gramFFT(
    List<_Cplx> b00,
    List<_Cplx> b10,
  ) {
    final hn = (1 << logn) >> 1;
    final g00 = List<_Cplx>.filled(hn, const _Cplx(0, 0));
    final g01 = List<_Cplx>.filled(hn, const _Cplx(0, 0));
    final g11 = List<_Cplx>.filled(hn, const _Cplx(0, 0));
    for (var i = 0; i < hn; i++) {
      final b00t = b00[i];
      final b01t = _b01[i];
      final b10t = b10[i];
      final b11t = _b11[i];
      final u = _cMul(b00t, _cConj(b10t));
      final v = _cMul(b01t, _cConj(b11t));
      g00[i] = _Cplx(_cMagSqSum(b00t, b01t), 0.0);
      g01[i] = _cAdd(u, v);
      g11[i] = _Cplx(_cMagSqSum(b10t, b11t), 0.0);
    }
    return (g00: g00, g01: g01, g11: g11);
  }

  /// Algorithm 11: ffSamplingₙ(t, T) (Page 40).
  ({List<_Cplx> t0, List<_Cplx> t1}) _ffsampRec(
    int l,
    List<_Cplx> t0,
    List<_Cplx> t1,
    List<_Cplx> g00i,
    List<_Cplx> g01i,
    List<_Cplx> g11i,
  ) {
    if (l == 0) {
      // The dynamic sampler stores 1/σ' instead of σ'. Keygen guarantees this
      // interval, but an imported compact key may reconstruct an invalid
      // basis. Check the actual LDL* leaf before it can drive SamplerZ; the
      // negated comparison also rejects NaN/infinity.
      final leaf = _sqrt(g00i[0].re) * invSigma[logn];
      final sigmaPrime = 1 / leaf;
      if (!(sigmaPrime >= sigmaMin[logn] && sigmaPrime <= sigmaMax)) {
        throw RangeError('invalid secretKey: sampler sigma out of range');
      }
      // Since l == 0, tᵢ = invFFT(tᵢ) ∈ Q and zᵢ = invFFT(zᵢ) ∈ Z.
      final t0re = _samplerZ(t0[0].re, leaf);
      final t1re = _samplerZ(t1[0].re, leaf);
      return (
        t0: [_Cplx(t0re.toDouble(), 0.0)],
        t1: [_Cplx(t1re.toDouble(), 0.0)],
      );
    }
    final g = _ldlFFT(l, g00i, g01i, g11i);
    final g00 = _splitSelfAdjFFT(l, g.g00);
    final g11 = _splitSelfAdjFFT(l, g.g11);
    final t1in = _splitFFT(l, t1);
    final t1out = _ffsampRec(l - 1, t1in.f0, t1in.f1, g11.f0, g11.f1, g11.f0);
    final t1new = _mergeFFT(l, t1out.t0, t1out.t1);
    final t0tmp = _fp.add(t0, _fp.mul(g.g01, _fp.sub(t1, t1new)));
    final t0in = _splitFFT(l, t0tmp);
    final t0out = _ffsampRec(l - 1, t0in.f0, t0in.f1, g00.f0, g00.f1, g00.f0);
    final z1 = _mergeFFT(l, t0out.t0, t0out.t1);
    return (t0: z1, t1: t1new);
  }

  /// Sampling a preimage in FFT domain.
  ({List<_Cplx> t0, List<_Cplx> t1}) sample(Uint16List hm) {
    final t0t = _fp.fft(_fp.convSmall(hm));
    final t0f = _fp.mulConst(_fp.mul(t0t, _b11), _fInvQ);
    final t1f = _fp.mulConst(_fp.mul(t0t, _b01), _fMinusInvQ);
    // Set seed
    _shake.squeezeInto(_shakeBuf);
    // The seed words are serialized little-endian (every byte-level consumer
    // below reads and writes LE), so the stream does not depend on host
    // endianness.
    for (var i = 0; i < 12; i++) {
      _seedWords[i] = _shakeView.getUint32(i * 4, Endian.little);
    }
    _chachaState.setRange(4, 16, _seedWords);
    _ctrLo = _ctrView.getUint32(0, Endian.little);
    _ctrHi = _ctrView.getUint32(4, Endian.little);
    // prng_init starts every attempt on the new stream. Refill on first read.
    pos = _buf.length;
    return _ffsampRec(logn, t0f, t1f, _g00, _g01, _g11);
  }
}

/// One concrete Falcon instance: keygen, signing (compact + padded) and
/// verification over a fixed parameter set. Build one via the top-level
/// [falcon512]/[falcon1024]/[falcon512Padded]/[falcon1024Padded] instances.
class Falcon {
  Falcon(this.opts)
      : n = opts.n,
        logn = log2(opts.n),
        intPoly = getIntPoly(log2(opts.n)),
        _floatPoly = _getFloatPoly(log2(opts.n)) {
    final fgCoder = _trimI8Coder(opts.fgBits, n);
    final fgLargeCoder = _trimI8Coder(opts.fgLargeBits, n);
    // 0x50 + logn || f || g || F
    _secretKeyCoder = _HeaderCoder<List<SPoly>>(
      0x50 + logn,
      _Split3Coder('falcon.secretKey', fgCoder, fgCoder, fgLargeCoder),
    );
    _publicKeyCoder = _HeaderCoder<IPoly>(0x00 + logn, _modQCoder(intPoly, n));
    _compCoder = _CompCoder(n);
    _checkZetas = _buildCheckZetas();
    _detSalt = Uint8List(nonceLen)
      ..[0] = _detSaltVersion
      ..[1] = logn;
    _detSalt.setRange(2, 2 + _detSaltLabel.length, _detSaltLabel);
  }

  final FalconOpts opts;
  final int n;
  final int logn;
  final FalconIntPoly intPoly;
  final _FloatPoly _floatPoly;

  late final _BodyCoder<IPoly> _publicKeyCoder;
  late final _BodyCoder<List<SPoly>> _secretKeyCoder;
  late final _CompCoder _compCoder;
  late final Int32List _checkZetas;
  // Deterministic-Falcon fixed salt (version 0), one per logn.
  late final Uint8List _detSalt;

  int get publicKeyLength => _publicKeyCoder.bytesLen;
  int get secretKeyLength => _secretKeyCoder.bytesLen;

  /// Deterministic-keygen seed length (enforced by [keygen]).
  int get seedLength => 48;

  /// Fixed detached signature length in padded mode; the parameter-set
  /// maximum in compact mode (round-3 compact signatures are variable-length;
  /// actual outputs are ≤ this). Deliberate deviation from the reference,
  /// whose compact instances carry no signature length: the repo registry
  /// pins one number per parameter set. Mirrors the TS `lengths.signature`.
  int get signatureLength => opts.sigLen;

  Int32List _buildCheckZetas() {
    // Dedicated negacyclic NTT zeta table for the NTRU basis check — the
    // bit-reversed powers of a primitive 2N-th root of unity mod 18433.
    int powMod(int b, int e) {
      var r = 1;
      while (e > 0) {
        if (e & 1 == 1) r = (r * b) % _checkModulus;
        e >>>= 1;
        b = (b * b) % _checkModulus;
      }
      return r;
    }

    final psi = powMod(19, 2048 ~/ (2 * n)); // primitive 2N-th root of unity
    final bits = logn;
    final zetas = Int32List(n);
    for (var k = 0; k < n; k++) {
      var rev = 0;
      for (var i = 0; i < bits; i++) {
        rev |= ((k >>> i) & 1) << (bits - 1 - i);
      }
      zetas[k] = powMod(psi, rev);
    }
    return zetas;
  }

  /// Round-3 Falcon rejects non-invertible f before division; otherwise
  /// malformed secret keys leak a raw arithmetic error. Returns NTT(f) after
  /// the nonzero-lane check; callers still apply f⁻¹ via coefficient-wise
  /// division.
  IPoly _invertF(SPoly f) {
    final tt = intPoly.ntt(intPoly.signedDecode(f));
    for (var u = 0; u < n; u++) {
      if (tt[u] == 0) throw RangeError('invalid secretKey: non-invertible f');
    }
    return tt;
  }

  IPoly _computePublic(SPoly f, SPoly g) {
    final tt = _invertF(f);
    final h = intPoly.ntt(intPoly.signedDecode(g));
    // intPoly.div() returns to coefficient form via intt(), so public keys are
    // encoded from the canonical polynomial h = g/f and verifyRaw()
    // re-enters the NTT domain later.
    final res = intPoly.div(h, tt); // h = g/f
    tt.fillRange(0, n, 0);
    return res;
  }

  /// Evaluates a small signed polynomial at every root of x^N + 1 modulo
  /// _checkModulus.
  Int32List _checkNTT(SPoly poly) {
    final a = Int32List(n);
    // Map coefficients into [0, _checkModulus) without branching on secret
    // values (Dart's `>>` sign-extends, same as JS).
    for (var i = 0; i < n; i++) {
      a[i] = poly[i] + (_checkModulus & (poly[i] >> 31));
    }
    for (var len = n >> 1, k = 1; len >= 1; len >>= 1) {
      for (var start = 0; start < n; start += 2 * len) {
        final zeta = _checkZetas[k++];
        for (var j = start; j < start + len; j++) {
          final t = (zeta * a[j + len]) % _checkModulus;
          a[j + len] = (a[j] - t + _checkModulus) % _checkModulus;
          a[j] = (a[j] + t) % _checkModulus;
        }
      }
    }
    return a;
  }

  /// Reconstruct the omitted secret-key limb G as g*F/f mod q, then mirror
  /// round-3 Falcon's centered reduction and small-coefficient check. Validate
  /// the exact basis before using it for signing.
  SPoly _completePrivate(SPoly f, SPoly g, SPoly secretF) {
    var t1 = intPoly.toMontgomery(intPoly.ntt(intPoly.signedDecode(g)));
    final t2 = intPoly.ntt(intPoly.signedDecode(secretF));
    final tt = _invertF(f);
    t1 = intPoly.div(intPoly.mul(t1, t2), tt);
    final gOut = Int8List(n);
    for (var u = 0; u < n; u++) {
      var w = t1[u];
      // This mirrors round-3 Falcon's secret-key G reconstruction, not a
      // generic centered reduction helper: the threshold is floor(q/2), and
      // w = Qhalf maps to -Qhalf - 1 here on purpose. JS uses `>>> 31` over a
      // ToUint32'd negative; Dart's 64-bit ints need the sign bit at 63.
      w -= qFalcon & ~ -((w - qhalfFalcon) >>> 63);
      final gi = w;
      if (gi < -127 || gi > 127) {
        t1.fillRange(0, n, 0);
        t2.fillRange(0, n, 0);
        tt.fillRange(0, n, 0);
        gOut.fillRange(0, n, 0);
        throw ArgumentError('Coefficient out of bounds');
      }
      gOut[u] = gi;
    }
    t1.fillRange(0, n, 0);
    t2.fillRange(0, n, 0);
    tt.fillRange(0, n, 0);
    // In Z[x]/(x^N + 1), f*G - g*F - q vanishes modulo q by construction. Each
    // coefficient has magnitude at most 2 * N * 127^2 + q, below q * 18433.
    // Vanishing modulo the second prime therefore proves exact equality.
    final nf = _checkNTT(f);
    final ng = _checkNTT(g);
    final nF = _checkNTT(secretF);
    final nG = _checkNTT(gOut);
    var mismatch = 0;
    for (var i = 0; i < n; i++) {
      mismatch |= (nf[i] * nG[i] - ng[i] * nF[i] - qFalcon) % _checkModulus;
    }
    nf.fillRange(0, n, 0);
    ng.fillRange(0, n, 0);
    nF.fillRange(0, n, 0);
    nG.fillRange(0, n, 0);
    if (mismatch != 0) {
      gOut.fillRange(0, n, 0);
      throw RangeError('invalid secretKey: invalid NTRU basis');
    }
    return gOut;
  }

  /// No seed-length check inside keygenRaw: third-party vectors seed keygen
  /// with SHAKE256 over arbitrary bytes; the public [keygen] enforces 48.
  ({Uint8List publicKey, Uint8List secretKey}) keygenRaw(Uint8List seed) {
    final (f, g, secretF, secretG, pub) = _Ntru(this, logn, seed).generate();
    final sk = _secretKeyCoder.encode([f, g, secretF]);
    final pk = _publicKeyCoder.encode(pub);
    f.fillRange(0, n, 0);
    g.fillRange(0, n, 0);
    secretF.fillRange(0, n, 0);
    secretG.fillRange(0, n, 0);
    return (publicKey: pk, secretKey: sk);
  }

  /// Generates a keypair. `seed` (48 bytes) makes generation deterministic;
  /// omit it to draw from the platform CSPRNG.
  ///
  /// Caveat: Falcon keygen is implementation-specific (the spec under-pins
  /// the NTRU solve), so seeds are not portable across libraries — see the
  /// library header.
  SigKeyPair keygen([Uint8List? seed]) {
    final randSeed = seed == null;
    final seedBytes = seed ?? randomBytes(48);
    if (seedBytes.length != 48) {
      throw ArgumentError('seed must be 48 bytes, got ${seedBytes.length}');
    }
    final res = keygenRaw(seedBytes);
    if (randSeed) wipe(seedBytes); // only wipe entropy we generated
    return SigKeyPair(publicKey: res.publicKey, secretKey: res.secretKey);
  }

  /// Derives the public key from an encoded secret key (h = g/f).
  Uint8List getPublicKey(Uint8List sk) {
    if (sk.length != _secretKeyCoder.bytesLen) {
      throw ArgumentError(
          'secretKey must be ${_secretKeyCoder.bytesLen} bytes, got ${sk.length}');
    }
    final parts = _secretKeyCoder.decode(sk);
    final f = parts[0];
    final g = parts[1];
    final secretF = parts[2];
    try {
      final h = _computePublic(f, g);
      f.fillRange(0, n, 0);
      g.fillRange(0, n, 0);
      secretF.fillRange(0, n, 0);
      return _publicKeyCoder.encode(h);
    } catch (_) {
      f.fillRange(0, n, 0);
      g.fillRange(0, n, 0);
      secretF.fillRange(0, n, 0);
      rethrow;
    }
  }

  // --- M4: verify ------------------------------------------------------------

  /// The fixed padded form accepts only a canonical compressed payload
  /// followed by an all-zero tail.
  Uint8List _decodePaddedSig(Uint8List s2) {
    final normalized = _compCoder.encode(_compCoder.decode(s2));
    for (var i = normalized.length; i < s2.length; i++) {
      if (s2[i] != 0) throw ArgumentError('non-zero padding');
    }
    return normalized;
  }

  /// Unpadded attached and detached signatures require the compressed payload
  /// to use its exact canonical bitlength. Appending a zero tail and adjusting
  /// the outer container length must still be rejected.
  Uint8List _decodeUnpaddedSig(Uint8List s2) {
    final normalized = _compCoder.encode(_compCoder.decode(s2));
    if (normalized.length != s2.length) {
      throw ArgumentError('wrong signature length');
    }
    return s2;
  }

  Uint8List _decodeSig(Uint8List s2) =>
      opts.padded ? _decodePaddedSig(s2) : _decodeUnpaddedSig(s2);

  /// Attached wire format (compact):
  ///   [ 2B payloadLen ] [ 40B nonce ] [ message ] [ 1B 0x20+logn ] [ compressed s2 ]
  /// where payloadLen = 1 + compressed.length, i.e. everything after msg.
  /// Attached wire format (padded):
  ///   [ 1B 0x30+logn ] [ 40B nonce ] [ paddedLen of compressed s2 ] [ padding? ] [ message ]
  ({Uint8List msg, Uint8List nonce, Uint8List s2}) _attachedDecode(
      Uint8List data) {
    if (opts.padded) {
      final sigLen = opts.paddedLen;
      // The compressed-signature field is fixed-width here; only the message
      // is variable. A container shorter than the fixed part would make the
      // s2 field borrow bytes from nowhere and let a truncated encoding open
      // to the same message.
      final msgLen = data.length - nonceLen - sigLen - 1;
      if (msgLen < 0) throw ArgumentError('signature coder: wrong length');
      if (data[0] != 0x30 + logn) {
        throw ArgumentError(
            'wrong tag: expected 0x${(0x30 + logn).toRadixString(16)}, '
            'got 0x${data[0].toRadixString(16)}');
      }
      final nonce = Uint8List.sublistView(data, 1, 1 + nonceLen);
      final s2 = _decodeSig(
          Uint8List.sublistView(data, 1 + nonceLen, 1 + nonceLen + sigLen));
      final msg = Uint8List.sublistView(data, 1 + nonceLen + sigLen);
      return (msg: msg, nonce: nonce, s2: s2);
    }
    const typeBytePos = 2 + nonceLen;
    if (data.length < nonceLen + 3) {
      throw ArgumentError('signature coder: wrong length');
    }
    final len = (data[0] << 8) | data[1];
    final s2Len = len - 1;
    final msgLen = data.length - nonceLen - 3 - s2Len;
    if (msgLen < 0) throw ArgumentError('signature coder: wrong msg length');
    if (data[typeBytePos + msgLen] != 0x20 + logn) {
      throw ArgumentError('signature coder: wrong type byte');
    }
    final nonce = Uint8List.sublistView(data, 2, 2 + nonceLen);
    final msg = Uint8List.sublistView(data, 2 + nonceLen, typeBytePos + msgLen);
    final s2 = _decodeUnpaddedSig(
        Uint8List.sublistView(data, typeBytePos + msgLen + 1));
    if (s2.length != s2Len) {
      throw ArgumentError('signature coder: wrong s2 length');
    }
    return (msg: msg, nonce: nonce, s2: s2);
  }

  /// Attached encode (used by [seal]; kept next to decode so the wire
  /// format stays mirrored). Compact and padded layouts as in _attachedDecode.
  Uint8List _attachedEncode({
    required Uint8List msg,
    required Uint8List nonce,
    required Uint8List s2,
  }) {
    if (opts.padded) {
      final sigLen = opts.paddedLen;
      if (nonce.length != nonceLen) throw ArgumentError('wrong nonce length');
      final out = Uint8List(1 + nonceLen + sigLen + msg.length);
      out[0] = 0x30 + logn;
      out.setRange(1, 1 + nonceLen, nonce);
      out.setRange(1 + nonceLen, 1 + nonceLen + sigLen, _padEncode(s2, sigLen));
      out.setRange(1 + nonceLen + sigLen, out.length, msg);
      return out;
    }
    final payloadLen = 1 + s2.length;
    final totalLen = 2 + nonceLen + msg.length + payloadLen;
    final out = Uint8List(totalLen);
    var i = 0;
    out[i++] = (payloadLen >> 8) & 0xff;
    out[i++] = payloadLen & 0xff;
    out.setRange(i, i + nonceLen, nonce);
    i += nonceLen;
    out.setRange(i, i + msg.length, msg);
    i += msg.length;
    out[i++] = 0x20 + logn;
    out.setRange(i, i + s2.length, s2);
    return out;
  }

  /// Detached wire format: [ 1B 0x30+logn ] [ 40B nonce ] [ compressed s2 ].
  /// Padded signatures are fixed-length (`opts.sigLen`); compact ones are
  /// variable-length with a parameter-set maximum.
  ({Uint8List nonce, Uint8List s2}) _detachedDecode(Uint8List data) {
    // Unpadded Round-3 signatures have parameter-set maxima (header + nonce +
    // s2): 752 bytes for Falcon-512 and 1462 for Falcon-1024. Reject before
    // creating views or entering the bit decoder so attacker-sized inputs
    // cannot cause proportional work.
    if (!opts.padded && data.length > 1 + nonceLen + opts.maxS2Len) {
      throw ArgumentError('detached signature too long');
    }
    final paddedSigLen = opts.sigLen - 1 - nonceLen;
    // Padded detached signatures are fixed-length; the payload width must come
    // from the parameter set, not from the input: deriving it would accept
    // appended zero bytes and truncated padding as extra valid encodings of
    // the same signature. Unpadded signatures are variable-length;
    // _decodeUnpaddedSig() enforces the exact canonical bitlength of whatever
    // remains.
    final payloadLen = opts.padded ? paddedSigLen : data.length - nonceLen - 1;
    if (payloadLen < 0 || data.length != 1 + nonceLen + payloadLen) {
      throw ArgumentError('detached signature: wrong length');
    }
    if (data[0] != 0x30 + logn) {
      throw ArgumentError(
          'wrong tag: expected 0x${(0x30 + logn).toRadixString(16)}, '
          'got 0x${data[0].toRadixString(16)}');
    }
    final nonce = Uint8List.sublistView(data, 1, 1 + nonceLen);
    final s2 = _decodeSig(Uint8List.sublistView(data, 1 + nonceLen));
    return (nonce: nonce, s2: s2);
  }

  /// Detached encode (used by [sign]; kept next to decode).
  Uint8List _detachedEncode(Uint8List nonce, Uint8List s2) {
    if (nonce.length != nonceLen) throw ArgumentError('wrong nonce length');
    final paddedSigLen = opts.sigLen - 1 - nonceLen;
    final payloadLen = opts.padded ? paddedSigLen : s2.length;
    final out = Uint8List(1 + nonceLen + payloadLen);
    out[0] = 0x30 + logn;
    out.setRange(1, 1 + nonceLen, nonce);
    out.setRange(
      1 + nonceLen,
      1 + nonceLen + payloadLen,
      opts.padded ? _padEncode(s2, paddedSigLen) : s2,
    );
    return out;
  }

  /// Algorithm 3: HashToPoint(str, q, n) (Page 31). SHAKE-256 over
  /// nonce||msg; 16-bit draws are rejected unless < 61445 = 5*q, the largest
  /// 16-bit multiple of q below 2^16 (a literal ceil(2^16/q)*q would accept
  /// every sample).
  IPoly _hashToPoint(Uint8List nonce, Uint8List msg) {
    final xof = ShakeXof.shake256()
      ..absorb(nonce)
      ..absorb(msg)
      ..absorbFinal();
    final c = intPoly.create();
    const kQ = 5 * qFalcon;
    final tmp = Uint8List(2);
    for (var i = 0; i < n;) {
      xof.squeezeInto(tmp); // t ← SHAKE-256-Extract(ctx, 16)
      final w = (tmp[0] << 8) | tmp[1];
      if (w < kQ) c[i++] = w % qFalcon; // cᵢ ← t mod q
    }
    return c;
  }

  /// Algorithm 16: Verify(m, sig, pk, [β²]) (Page 45). Raw helper: malformed
  /// encodings or wrong lengths still throw here; the public [verify]/[open]
  /// wrappers decide whether to translate those failures into false or an
  /// exception.
  bool _verifyRaw(
      Uint8List pk, Uint8List s2comp, Uint8List nonce, Uint8List msg) {
    final s2 = _compCoder.decode(s2comp); // 2: s₂ ← Decompress(s, ...)
    final c0 = _hashToPoint(nonce, msg); // 1: c ← HashToPoint(r||m, q, n)
    final h = intPoly.toMontgomery(intPoly.ntt(_publicKeyCoder.decode(pk)));
    final s1 =
        intPoly.intt(intPoly.mul(intPoly.ntt(intPoly.signedDecode(s2)), h));
    intPoly.sub(s1, c0); // 5: s₁ ← c - s₂h mod q
    return intPoly.isShort(
        intPoly.signedEncode(s1), s2); // 6: ||(s₁, s₂)||² < [β²]
  }

  /// Verifies one detached Falcon signature. Returns false for malformed
  /// detached signature encodings, non-canonical detached signatures or
  /// public keys, and well-formed signatures that do not validate. Throws on
  /// wrong-length fixed-size inputs (public key; signature in padded mode).
  bool verify(Uint8List sig, Uint8List msg, Uint8List pk) {
    // Fixed-size inputs with a wrong length are misuse and throw. Unpadded
    // signatures are variable-length, so their length is checked by the
    // decoder below and folds into false.
    if (opts.padded && sig.length != opts.sigLen) {
      throw ArgumentError(
          'signature must be ${opts.sigLen} bytes, got ${sig.length}');
    }
    if (pk.length != _publicKeyCoder.bytesLen) {
      throw ArgumentError(
          'publicKey must be ${_publicKeyCoder.bytesLen} bytes, got ${pk.length}');
    }
    try {
      final d = _detachedDecode(sig);
      return _verifyRaw(pk, d.s2, d.nonce, msg);
    } on ArgumentError {
      // RangeError is an ArgumentError subtype in Dart: every decode/verify
      // failure path folds into false.
      return false;
    }
  }

  /// Verifies an attached signature ([_attachedDecode] wire format) and
  /// returns the embedded message. Wrong-length public keys throw (caller
  /// bug); every failure after that — decode failures, malformed keys,
  /// well-formed signatures that do not validate — collapses into one
  /// ArgumentError('invalid signature'), exactly as detached verify() folds
  /// the same cases into false.
  Uint8List open(Uint8List sig, Uint8List pk) {
    if (pk.length != _publicKeyCoder.bytesLen) {
      throw ArgumentError(
          'publicKey must be ${_publicKeyCoder.bytesLen} bytes, got ${pk.length}');
    }
    // Decode and verify owned snapshots: every verification step observes the
    // same bytes even if a caller mutates the input during verification, and
    // the authenticated result stays stable after open() returns.
    final ownedSig = Uint8List.fromList(sig);
    final ownedPk = Uint8List.fromList(pk);
    try {
      IPoly? verifiedMsg;
      Uint8List msgBytes = Uint8List(0);
      try {
        final d = _attachedDecode(ownedSig);
        if (_verifyRaw(ownedPk, d.s2, d.nonce, d.msg)) {
          verifiedMsg = intPoly.create();
          msgBytes = Uint8List.fromList(d.msg);
        }
      } catch (_) {
        throw ArgumentError('invalid signature');
      }
      if (verifiedMsg == null) throw ArgumentError('invalid signature');
      // Copy before the finally-wipe: msgBytes is already an owned copy.
      return msgBytes;
    } finally {
      wipe(ownedSig);
      wipe(ownedPk);
    }
  }

  // --- M5: sign -------------------------------------------------------------

  /// Reads the nonce first and the sampler seed second: KAT streams depend on
  /// that order. Keep the raw 40-byte check in sync with [nonceLen]: Falcon's
  /// r ← {0,1}³²⁰ nonce feeds HashToPoint(r || m) and the public signature
  /// framing, so callback bugs must fail fast.
  ({Uint8List nonce, Uint8List seed}) _coinsFromRandom(
      Uint8List Function(int n) rnd) {
    final nonce = rnd(nonceLen);
    if (nonce.length != nonceLen) {
      throw ArgumentError('nonce must be $nonceLen bytes, got ${nonce.length}');
    }
    final seed = rnd(48);
    // Falcon implementations here use a fixed 48-byte sampler seed; reject
    // callback bugs up front.
    if (seed.length != 48) {
      throw ArgumentError('seed must be 48 bytes, got ${seed.length}');
    }
    return (nonce: nonce, seed: seed);
  }

  /// Signing randomness. The sampler coins must be secret and must never
  /// repeat across different (key, message) pairs: ffSampling is only secure
  /// with fresh per-signature coins.
  ///
  /// - default: nonce and seed come from the system CSPRNG.
  /// - `random`: raw hook that supplies both, for test-vector reproduction.
  /// - `extraEntropy: false`, unpadded: Deterministic Falcon. The nonce is the
  ///   fixed salt above and the sampler stream is
  ///   SHAKE256(logn || secretKey || msg), so the output is the "salted" form
  ///   of an algorand/falcon deterministic signature and matches its KATs
  ///   byte-for-byte.
  /// - `extraEntropy: bytes` (hedged), and `false` in padded mode: nonce and
  ///   seed are
  ///   SHAKE256(label || logn || maxS2Len || secretKey || flag || extraEntropy || msg)
  ///   Padded mode cannot share the Deterministic Falcon salt: it rejects
  ///   attempts that the unpadded mode accepts, so one key used in both modes
  ///   would sign the same hashed point twice with different outputs.
  ///   `maxS2Len` is bound here for the same reason.
  _SignCoins _getCoins({
    Object? extraEntropy,
    Uint8List Function(int n)? random,
  }) {
    if (random != null) return (sk, msg) => _coinsFromRandom(random);
    if (extraEntropy == null) return (sk, msg) => _coinsFromRandom(randomBytes);
    Uint8List? entropy;
    if (extraEntropy is bool) {
      if (extraEntropy != false) {
        throw ArgumentError(
            'extraEntropy must be null, false, or a 48-byte Uint8List');
      }
    } else if (extraEntropy is Uint8List) {
      if (extraEntropy.length != 48) {
        throw ArgumentError(
            'extraEntropy must be 48 bytes, got ${extraEntropy.length}');
      }
      entropy = extraEntropy;
    } else {
      throw ArgumentError(
          'extraEntropy must be null, false, or a 48-byte Uint8List');
    }
    if (entropy == null && !opts.padded) {
      return (sk, msg) {
        // _FFsampler absorbs the seed into SHAKE256, which gives
        // SHAKE256(logn || secretKey || msg).
        final seed = Uint8List(1 + sk.length + msg.length);
        seed[0] = logn;
        seed.setRange(1, 1 + sk.length, sk);
        seed.setRange(1 + sk.length, seed.length, msg);
        return (nonce: Uint8List.fromList(_detSalt), seed: seed);
      };
    }
    return (sk, msg) {
      final h = ShakeXof.shake256()
        ..absorb(_signDeriveLabel)
        ..absorb(Uint8List.fromList(
            [logn, opts.maxS2Len >> 8, opts.maxS2Len & 0xff]))
        ..absorb(sk)
        ..absorb(Uint8List.fromList([entropy == null ? 0 : 1]));
      if (entropy != null) h.absorb(entropy);
      h.absorb(msg);
      h.absorbFinal();
      final stream = Uint8List(nonceLen + 48);
      h.squeezeInto(stream);
      // sublist copies; the derivation stream itself is wiped.
      final nonce = stream.sublist(0, nonceLen);
      final seed = stream.sublist(nonceLen);
      wipe(stream);
      return (nonce: nonce, seed: seed);
    };
  }

  /// Algorithm 10: Sign(m, sk, [β²]) (Page 39). Raw helper: malformed
  /// encodings or wrong lengths still throw here; the public [sign]/[seal]
  /// wrappers share it. The coins provider runs after the secretKey check and
  /// returns the public 40-byte nonce r and the sampler seed, in that order.
  ({Uint8List s2, Uint8List nonce}) _signRaw(
    Uint8List sk,
    Uint8List msg,
    int maxLen,
    _SignCoins coins,
  ) {
    if (sk.length != _secretKeyCoder.bytesLen) {
      throw ArgumentError(
          'secretKey must be ${_secretKeyCoder.bytesLen} bytes, got ${sk.length}');
    }
    final c = coins(sk, msg);
    final nonce = c.nonce;
    final seed = c.seed;
    final hm = _hashToPoint(nonce, msg); // c ← HashToPoint(r||m, q, n)
    try {
      final parts = _secretKeyCoder.decode(sk);
      final f = parts[0];
      final g = parts[1];
      final secretF = parts[2];
      try {
        final secretG = _completePrivate(f, g, secretF);
        final b00 = _floatPoly.fft(_floatPoly.convSmall(g));
        final b01 = _floatPoly.fft(_floatPoly.neg(_floatPoly.convSmall(f)));
        final b10 = _floatPoly.fft(_floatPoly.convSmall(secretG));
        final b11 =
            _floatPoly.fft(_floatPoly.neg(_floatPoly.convSmall(secretF)));
        final sampler = _FFsampler(_floatPoly, logn, seed, b00, b01, b10, b11);
        final s2 = Int16List(n);
        try {
          for (var attempt = 0; attempt < maxSignAttempts; attempt++) {
            final (:t0, :t1) = sampler.sample(hm);
            // t2 = b00*t0 + b10*t1
            final t2 = _floatPoly.add(
                _floatPoly.mul(t0, b00), _floatPoly.mul(t1, b10));
            final t3 = _floatPoly.mul(t0, b01); // t3 = b01*t0
            final t4 = _floatPoly.ifft(t2); // t4 = iFFT(tx)
            // t5 = iFFT(b11*t1 + ty)
            final t5 =
                _floatPoly.ifft(_floatPoly.add(_floatPoly.mul(t1, b11), t3));
            // Traverse imaginary in exact same order to avoid numerical
            // instability. sqn is integer-valued but its sum exceeds 2^32
            // (bound ≈ 3.1e11), so it accumulates as a double exactly like
            // the JS twin's Number.
            final hn = n >> 1;
            double sqn = 0;
            for (var i = 0; i < hn; i++) {
              final zRe = _jsRound(t4[i].re);
              sqn += (hm[i] - zRe) * (hm[i] - zRe);
              sqn += (hm[hn + i] - _jsRound(t4[i].im)) *
                  (hm[hn + i] - _jsRound(t4[i].im));
              final z = -_jsRound(t5[i].re);
              sqn += z * z;
              s2[i] = z & 0xffff; // Int16List wraps back to the signed value
              final z2 = -_jsRound(t5[i].im);
              sqn += z2 * z2;
              s2[i + hn] = z2 & 0xffff;
            }
            _cleanCPoly([t0, t1, t2, t3, t4, t5]);
            if (!(sqn <= l2Bound[logn])) continue;
            // s ← Compress(s₂, 8 · sbytelen - 328): remove 1 byte for the
            // header, and 40 bytes for r.
            final s2comp = _compCoder.encode(s2);
            if (s2comp.length > maxLen) {
              wipe(s2comp);
              continue;
            }
            return (s2: s2comp, nonce: nonce);
          }
          throw StateError('Falcon signing retry limit exceeded');
        } finally {
          s2.fillRange(0, n, 0);
          sampler.destroy();
          _cleanCPoly([b00, b01, b10, b11]);
          secretG.fillRange(0, n, 0);
        }
      } finally {
        f.fillRange(0, n, 0);
        g.fillRange(0, n, 0);
        secretF.fillRange(0, n, 0);
      }
    } finally {
      // Wipes whatever buffer the coins provider handed back, ours or the
      // caller's `random` hook — matches the reference behavior of zeroing
      // the seed once consumed.
      wipe(seed);
    }
  }

  /// Signs a message, returning one detached signature
  /// ([1B tag][40B nonce][compressed s₂]).
  Uint8List sign(
    Uint8List msg,
    Uint8List sk, {
    Object? extraEntropy,
    Uint8List Function(int n)? random,
  }) {
    final c = _signRaw(
      sk,
      msg,
      opts.maxS2Len,
      _getCoins(extraEntropy: extraEntropy, random: random),
    );
    return _detachedEncode(c.nonce, c.s2);
  }

  /// Signs a message and returns one attached signature
  /// ([nonce][message][s₂] framing, see [_attachedDecode]).
  Uint8List seal(
    Uint8List msg,
    Uint8List sk, {
    Object? extraEntropy,
    Uint8List Function(int n)? random,
  }) {
    final c = _signRaw(
      sk,
      msg,
      opts.maxS2Len,
      _getCoins(extraEntropy: extraEntropy, random: random),
    );
    return _attachedEncode(msg: msg, nonce: c.nonce, s2: c.s2);
  }

  /// Test/internals surface (mirrors the TS per-instance `__test` object).
  /// Not part of the public API; shape may change between minor versions.
  /// The key/sig coders are internal-only: encoding roundtrips are exercised
  /// through the public API and the byte-exact KATs.
  ({
    _CompCoder compCoder,
    SPoly Function(SPoly f, SPoly g, SPoly secretF) completePrivate,
    ({Uint8List publicKey, Uint8List secretKey}) Function(
        Uint8List seed) keygenRaw,
  }) get tests => (
        compCoder: _compCoder,
        completePrivate: _completePrivate,
        keygenRaw: keygenRaw,
      );
}

// Table 3.3 fixed padded detached bytes include the detached header byte and
// 40-byte nonce; paddedLen/maxS2Len count compressed-s payload bytes only.
const falcon512Opts = FalconOpts(
  n: 512,
  padded: false,
  sigLen: 666,
  fgBits: 6,
  fgLargeBits: 8,
  paddedLen: 625,
  maxS2Len: 711,
);
const falcon1024Opts = FalconOpts(
  n: 1024,
  padded: false,
  sigLen: 1280,
  fgBits: 5,
  fgLargeBits: 8,
  paddedLen: 1239,
  maxS2Len: 1421,
);

/// Falcon-512: keygen + detached/attached signing + verification.
final Falcon falcon512 = Falcon(falcon512Opts);

/// Falcon-512 padded: identical keys to [falcon512], fixed-size signatures.
final Falcon falcon512Padded = Falcon(FalconOpts(
  n: 512,
  padded: true,
  sigLen: 666,
  fgBits: 6,
  fgLargeBits: 8,
  paddedLen: 625,
  maxS2Len: 625,
));

/// Falcon-1024: keygen + detached/attached signing + verification.
final Falcon falcon1024 = Falcon(falcon1024Opts);

/// Falcon-1024 padded: identical keys to [falcon1024], fixed-size signatures.
final Falcon falcon1024Padded = Falcon(FalconOpts(
  n: 1024,
  padded: true,
  sigLen: 1280,
  fgBits: 5,
  fgLargeBits: 8,
  paddedLen: 1239,
  maxS2Len: 1239,
));

/// Test/internals surface (mirrors the TS `__tests` export). Not part of the
/// public API; shape may change between minor versions.
final falconTests = (
  intMul: falconIntMul,
  intInv: falconIntInv,
  getIntPoly: getIntPoly,
  invert: falconInvert,
  q: qFalcon,
  qhalf: qhalfFalcon,
  r2: r2Falcon,
  q0i: q0iFalcon,
  falcon512: falcon512.tests,
  falcon512Padded: falcon512Padded.tests,
  falcon1024: falcon1024.tests,
  falcon1024Padded: falcon1024Padded.tests,
);
