// SHA-2 (FIPS 180-4): SHA-256 and SHA-512 — owned pure-Dart implementation,
// a line-for-line twin of the TypeScript package's src/sha2.ts. SHA-512 runs
// on Dart's native 64-bit ints (addition wraps mod 2^64 exactly as the spec
// needs, `>>>` is the logical shift); SHA-256 masks every 32-bit step. Both
// are differential-tested against the @noble/hashes oracle via the
// cross-language suite and pinned by the golden fixtures.
//
// The public surface mirrors the TS twin, including the streaming hooks
// SLH-DSA's SHA2 contexts need: `create()` (via the [Sha2HashFn] singletons),
// `update()`, `digest()`, `digestInto()`, `clone()`, `destroy()`.
// Not constant-time.

// Explicit Endian.big on ByteData reads/writes is deliberate documentation in
// a crypto file even where big-endian is Dart's default.
// ignore_for_file: avoid_redundant_argument_values

import 'dart:math' as math;
import 'dart:typed_data';

const int _mask32 = 0xffffffff;
final BigInt _two32 = BigInt.from(1) << 32;

/// floor(p^(1/3) * 2^bits) via integer Newton iteration (exact).
BigInt _icbrt(int p, int bits) {
  final n =
      BigInt.from(p) << (3 * bits); // p * 2^(3*bits): cbrt = cbrt(p) * 2^bits
  BigInt y = BigInt.from((math.pow(p, 1 / 3) * 1024).ceil()) << (bits - 10);
  BigInt x;
  do {
    x = y;
    y = ((BigInt.two * x) + (n ~/ (x * x))) ~/ BigInt.from(3);
  } while (y < x);
  return x; // floor root
}

/// floor(p^(1/2) * 2^bits) via integer Newton iteration (exact).
BigInt _isqrt(int p, int bits) {
  final n = BigInt.from(p) << (2 * bits);
  BigInt y = BigInt.from((math.sqrt(p) * 1024).ceil()) << (bits - 10);
  BigInt x;
  do {
    x = y;
    y = (x + (n ~/ x)) ~/ BigInt.two;
  } while (y < x);
  return x;
}

int _isPrime(int p) {
  if (p < 4) return 1;
  int d = 2;
  while (p % d != 0) {
    d++;
  }
  return d >= p ? 1 : 0;
}

/// SHA-512 K: first 64 fractional bits of the cube roots of the first 80
/// primes, as hi/lo u32 pairs — 160 words total.
final Uint32List _sha512K = () {
  final k = Uint32List(160);
  for (int p = 2, i = 0; i < 160; p++) {
    if (_isPrime(p) == 0) continue;
    final root = _icbrt(p, 64);
    k[i++] = (root >> 32).toInt();
    k[i++] = (root & (_two32 - BigInt.one)).toInt();
  }
  return k;
}();

/// SHA-256 K: first 32 fractional bits of the cube roots of the first 64
/// primes.
final Uint32List _sha256K = () {
  final k = Uint32List(64);
  for (int p = 2, i = 0; i < 64; p++) {
    if (_isPrime(p) == 0) continue;
    k[i++] = (_icbrt(p, 32) & (_two32 - BigInt.one)).toInt();
  }
  return k;
}();

/// IVs: first 32/64 fractional bits of the square roots of consecutive
/// primes starting from the `skip`-th prime (0-based). SHA-256/SHA-512 use
/// the first eight primes; SHA-384 (FIPS 180-4 §5.3.3) uses the NINTH
/// through sixteenth primes. `words` is the count of 32-bit output words.
Uint32List _sqrtIv(int bits, int words, {int skip = 0}) {
  final iv = Uint32List(words);
  for (int p = 2, i = 0, seen = 0; i < words; p++) {
    if (_isPrime(p) == 0) continue;
    if (seen++ < skip) continue;
    final root = _isqrt(p, bits);
    if (bits == 32) {
      iv[i++] = (root & (_two32 - BigInt.one)).toInt();
    } else {
      iv[i++] = (root >> 32).toInt();
      iv[i++] = (root & (_two32 - BigInt.one)).toInt();
    }
  }
  return iv;
}

// ---------------------------------------------------------------- SHA-256 --

/// SHA-256 compression (RFC 6234 §6.2) over a 16-word rolling schedule.
void _sha256Compress(Uint32List s, Uint32List w) {
  int a = s[0], b = s[1], c = s[2], d = s[3];
  int e = s[4], f = s[5], g = s[6], h = s[7];
  for (int i = 0; i < 64; i++) {
    final j = i & 15;
    if (i >= 16) {
      final wv = w[j];
      final w15 = w[(j + 1) & 15];
      final w2 = w[(j + 14) & 15];
      final s0 = (((w15 >>> 7) | (w15 << 25)) ^
              ((w15 >>> 18) | (w15 << 14)) ^
              (w15 >>> 3)) &
          _mask32;
      final s1 = (((w2 >>> 17) | (w2 << 15)) ^
              ((w2 >>> 19) | (w2 << 13)) ^
              (w2 >>> 10)) &
          _mask32;
      w[j] = (wv + s0 + w[(j + 9) & 15] + s1) & _mask32;
    }
    final wv = w[j];
    int t1 = (h + _sha256K[i] + wv + (g ^ (e & (f ^ g)))) & _mask32;
    t1 = (t1 +
            (((e >>> 6) | (e << 26)) ^
                ((e >>> 11) | (e << 21)) ^
                ((e >>> 25) | (e << 7)))) &
        _mask32;
    int t2 = (((a >>> 2) | (a << 30)) ^
            ((a >>> 13) | (a << 19)) ^
            ((a >>> 22) | (a << 10))) &
        _mask32;
    t2 = (t2 + ((a & b) ^ (c & (a ^ b)))) & _mask32;
    h = g;
    g = f;
    f = e;
    e = (d + t1) & _mask32;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) & _mask32;
  }
  s[0] = (a + s[0]) & _mask32;
  s[1] = (b + s[1]) & _mask32;
  s[2] = (c + s[2]) & _mask32;
  s[3] = (d + s[3]) & _mask32;
  s[4] = (e + s[4]) & _mask32;
  s[5] = (f + s[5]) & _mask32;
  s[6] = (g + s[6]) & _mask32;
  s[7] = (h + s[7]) & _mask32;
}

/// Common streaming surface of [Sha256]/[Sha512] (the Dart twin of the TS
/// structural `Sha2Lane`): instances are single-use after [digest].
abstract class Sha2Base {
  Sha2Base update(Uint8List data);
  void digestInto(Uint8List out);
  Uint8List digest();
  Sha2Base clone();
  void destroy();
  int get blockLen;
  int get outputLen;
}

/// Streaming SHA-256. One-shot via [sha256].
class Sha256 implements Sha2Base {
  @override
  final int blockLen = 64;
  @override
  final int outputLen = 32;
  final Uint32List _s = Uint32List(8);
  final Uint8List _buffer = Uint8List(64);
  int _bufferPos = 0;
  int _totalLen = 0;
  bool _finished = false;

  Sha256() {
    _s.setAll(0, _iv);
  }

  static final Uint32List _iv = _sqrtIv(32, 8);

  @override
  Sha256 update(Uint8List data) {
    if (_finished) throw StateError('sha256: digest was already called');
    final dataView = ByteData.sublistView(data);
    int offset = 0;
    if (_bufferPos > 0 && _bufferPos + data.length >= blockLen) {
      final take = blockLen - _bufferPos;
      _buffer.setRange(_bufferPos, _bufferPos + take, data);
      _compress(_bufferView, 0);
      _totalLen += blockLen;
      _bufferPos = 0;
      offset = take;
    }
    while (offset + blockLen <= data.length) {
      _compress(dataView, offset);
      _totalLen += blockLen;
      offset += blockLen;
    }
    if (offset < data.length) {
      _buffer.setRange(
          _bufferPos, _bufferPos + (data.length - offset), data, offset);
      _bufferPos += data.length - offset;
    }
    return this;
  }

  static final Uint32List _wScratch = Uint32List(16);

  // One view over [_buffer] for the life of the instance — block compresses
  // read through it instead of rebuilding views per block.
  late final ByteData _bufferView = ByteData.sublistView(_buffer);

  /// Loads 64 bytes from `view[start..]` big-endian into the 16-word scratch
  /// and compresses. The view is created once per [update] call — no
  /// per-block copies or view objects.
  void _compress(ByteData view, int start) {
    final w = _wScratch;
    for (int i = 0; i < 16; i++) {
      w[i] = view.getUint32(start + i * 4, Endian.big);
    }
    _sha256Compress(_s, w);
  }

  @override
  void digestInto(Uint8List out) {
    if (_finished) throw StateError('sha256: digest was already called');
    if (out.length < outputLen) {
      throw ArgumentError('sha256: output buffer too small');
    }
    _finished = true;
    // Padding: 0x80, zeros, 64-bit big-endian bit length. FIPS 180-4 §5.1.1
    // requires the FULL 64-bit length — the high word is nonzero from 2^29
    // bytes (512 MiB) up.
    _buffer[_bufferPos] = 0x80;
    final bits = (_totalLen + _bufferPos) * 8;
    final lastWord = bits & _mask32;
    final highWord = (bits >> 32) & _mask32;
    final view = ByteData.sublistView(_buffer);
    if (_bufferPos + 9 > blockLen) {
      // Terminator does not fit: pad this block, compress, pad another.
      for (int i = _bufferPos + 1; i < blockLen; i++) {
        _buffer[i] = 0;
      }
      _compress(_bufferView, 0);
      _buffer.fillRange(0, blockLen, 0);
      view.setUint32(blockLen - 8, highWord, Endian.big);
      view.setUint32(blockLen - 4, lastWord, Endian.big);
    } else {
      for (int i = _bufferPos + 1; i < blockLen - 4; i++) {
        _buffer[i] = 0;
      }
      view.setUint32(blockLen - 8, highWord, Endian.big);
      view.setUint32(blockLen - 4, lastWord, Endian.big);
    }
    _compress(_bufferView, 0);
    final outView = ByteData.sublistView(out);
    for (int i = 0; i < 8; i++) {
      outView.setUint32(i * 4, _s[i], Endian.big);
    }
  }

  @override
  Uint8List digest() {
    final out = Uint8List(outputLen);
    digestInto(out);
    return out;
  }

  @override
  Sha256 clone() {
    final t = Sha256();
    t._s.setAll(0, _s);
    t._buffer.setAll(0, _buffer);
    t._bufferPos = _bufferPos;
    t._totalLen = _totalLen;
    t._finished = _finished;
    return t;
  }

  /// Best-effort zeroization (Dart cannot pin GC-managed arrays — see
  /// SECURITY.md).
  @override
  void destroy() {
    _s.fillRange(0, 8, 0);
    _buffer.fillRange(0, blockLen, 0);
    _bufferPos = 0;
  }
}

// ---------------------------------------------------------------- SHA-512 --

/// SHA-512 compression (RFC 6234 §6.4) on native 64-bit words. Dart `int`
/// addition wraps mod 2^64 (exactly the spec's arithmetic) and `>>>` is the
/// unsigned shift, so no split hi/lo halves are needed on the VM.
void _sha512Compress(Uint64List s, Uint64List w) {
  int a = s[0], b = s[1], c = s[2], d = s[3];
  int e = s[4], f = s[5], g = s[6], h = s[7];
  for (int i = 0; i < 80; i++) {
    final j = i & 15;
    if (i >= 16) {
      final x = w[(j + 1) & 15];
      final y = w[(j + 14) & 15];
      // sigma0 = rotr 1 ^ rotr 8 ^ shr 7; sigma1 = rotr 19 ^ rotr 61 ^ shr 6
      final s0 = ((x >>> 1) | (x << 63)) ^ ((x >>> 8) | (x << 56)) ^ (x >>> 7);
      final s1 = ((y >>> 19) | (y << 45)) ^ ((y >>> 61) | (y << 3)) ^ (y >>> 6);
      w[j] = w[(j + 9) & 15] + w[j] + s0 + s1;
    }
    final wv = w[j];
    // Sigma1 = rotr 14 ^ rotr 18 ^ rotr 41
    final s1 = ((e >>> 14) | (e << 50)) ^
        ((e >>> 18) | (e << 46)) ^
        ((e >>> 41) | (e << 23));
    final t1 = h + _k512(i) + wv + (g ^ (e & (f ^ g))) + s1;
    // Sigma0 = rotr 28 ^ rotr 34 ^ rotr 39
    final s0 = ((a >>> 28) | (a << 36)) ^
        ((a >>> 34) | (a << 30)) ^
        ((a >>> 39) | (a << 25));
    final maj = (a & b) ^ (c & (a ^ b));
    final t2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  s[0] += a;
  s[1] += b;
  s[2] += c;
  s[3] += d;
  s[4] += e;
  s[5] += f;
  s[6] += g;
  s[7] += h;
}

/// 64-bit big-endian K word for round `i` (hi/lo u32 pair re-joined).
int _k512(int i) => (_sha512K[2 * i] << 32) | _sha512K[2 * i + 1];

/// Streaming SHA-512. One-shot via [sha512]. SHA-384 shares this machinery
/// (FIPS 180-4 §6.4): different IV (ninth through sixteenth primes) and a
/// 48-byte truncation.
class Sha512 implements Sha2Base {
  @override
  final int blockLen = 128;
  @override
  final int outputLen;
  final Uint64List _s = Uint64List(8);
  final Uint8List _buffer = Uint8List(128);
  int _bufferPos = 0;
  int _totalLen = 0;
  bool _finished = false;
  final String _algName;

  static final Uint64List _iv = () {
    final iv = Uint64List(8);
    final words = _sqrtIv(64, 16);
    for (int i = 0; i < 8; i++) {
      iv[i] = (words[2 * i] << 32) | words[2 * i + 1];
    }
    return iv;
  }();

  /// SHA-384's IV: 64-bit words over the ninth-through-sixteenth primes.
  static final Uint64List _iv384 = () {
    final iv = Uint64List(8);
    final words = _sqrtIv(64, 16, skip: 8);
    for (int i = 0; i < 8; i++) {
      iv[i] = (words[2 * i] << 32) | words[2 * i + 1];
    }
    return iv;
  }();

  Sha512({Uint64List? iv, int outputLenBytes = 64, String algName = 'sha512'})
      : outputLen = outputLenBytes,
        _algName = algName {
    _s.setAll(0, iv ?? _iv);
  }

  @override
  Sha512 update(Uint8List data) {
    if (_finished) throw StateError('$_algName: digest was already called');
    final dataView = ByteData.sublistView(data);
    int offset = 0;
    if (_bufferPos > 0 && _bufferPos + data.length >= blockLen) {
      final take = blockLen - _bufferPos;
      _buffer.setRange(_bufferPos, _bufferPos + take, data);
      _compressBuffer(_bufferView, 0);
      _totalLen += blockLen;
      _bufferPos = 0;
      offset = take;
    }
    while (offset + blockLen <= data.length) {
      _compressBuffer(dataView, offset);
      _totalLen += blockLen;
      offset += blockLen;
    }
    if (offset < data.length) {
      _buffer.setRange(
          _bufferPos, _bufferPos + (data.length - offset), data, offset);
      _bufferPos += data.length - offset;
    }
    return this;
  }

  static final Uint64List _wScratch512 = Uint64List(16);

  // One view over [_buffer] for the life of the instance — block compresses
  // read through it instead of rebuilding views per block.
  late final ByteData _bufferView = ByteData.sublistView(_buffer);

  /// Loads 128 bytes from `view[start..]` big-endian into the 16-word scratch
  /// and compresses. The view is created once per [update] call — no
  /// per-block copies or view objects.
  void _compressBuffer(ByteData view, int start) {
    final w = _wScratch512;
    for (int i = 0; i < 16; i++) {
      w[i] = view.getUint64(start + i * 8, Endian.big);
    }
    _sha512Compress(_s, w);
  }

  @override
  void digestInto(Uint8List out) {
    if (_finished) throw StateError('$_algName: digest was already called');
    if (out.length < outputLen) {
      throw ArgumentError('$_algName: output buffer too small');
    }
    _finished = true;
    final bits = (_totalLen + _bufferPos) * 8;
    _buffer[_bufferPos] = 0x80;
    if (_bufferPos + 17 > blockLen) {
      for (int i = _bufferPos + 1; i < blockLen; i++) {
        _buffer[i] = 0;
      }
      _compressBuffer(_bufferView, 0);
      _buffer.fillRange(0, blockLen, 0);
    } else {
      for (int i = _bufferPos + 1; i < blockLen - 16; i++) {
        _buffer[i] = 0;
      }
    }
    final view = ByteData.sublistView(_buffer);
    view.setUint64(blockLen - 16, 0, Endian.big);
    view.setUint64(blockLen - 8, bits, Endian.big);
    _compressBuffer(_bufferView, 0);
    final outView = ByteData.sublistView(out);
    for (int i = 0; i < outputLen ~/ 8; i++) {
      outView.setUint64(i * 8, _s[i], Endian.big);
    }
  }

  @override
  Uint8List digest() {
    final out = Uint8List(outputLen);
    digestInto(out);
    return out;
  }

  @override
  Sha512 clone() {
    final t = Sha512(
        iv: _stateSnapshot(), outputLenBytes: outputLen, algName: _algName);
    t._s.setAll(0, _s);
    t._buffer.setAll(0, _buffer);
    t._bufferPos = _bufferPos;
    t._totalLen = _totalLen;
    t._finished = _finished;
    return t;
  }

  /// Snapshot of the live state words: `clone()` seeds a fresh instance with
  /// the current state directly (the constructor would otherwise reset to the
  /// initial IV), keeping IV/outputLen/name via the named parameters.
  Uint64List _stateSnapshot() {
    final out = Uint64List(8);
    out.setAll(0, _s);
    return out;
  }

  @override
  void destroy() {
    _s.fillRange(0, 8, 0);
    _buffer.fillRange(0, blockLen, 0);
    _bufferPos = 0;
  }
}

/// Streaming SHA-384 (FIPS 180-4 §6.4): SHA-512 machinery over the
/// ninth-through-sixteenth-prime IV, output truncated to 48 bytes.
class Sha384 extends Sha512 {
  Sha384() : super(iv: Sha512._iv384, outputLenBytes: 48, algName: 'sha384');

  @override
  Sha384 clone() {
    final t = Sha384();
    t._s.setAll(0, _s);
    t._buffer.setAll(0, _buffer);
    t._bufferPos = _bufferPos;
    t._totalLen = _totalLen;
    t._finished = _finished;
    return t;
  }
}

// ------------------------------------------------------------------- HMAC --

/// Minimal hash-function interface accepted by [hmac] and the SLH-DSA SHA2
/// contexts (mirrors the TS `Sha2HashFn`). Use the [sha256Hash]/[sha512Hash]
/// singletons.
abstract class Sha2HashFn {
  Sha2Base create();
  int get blockLen;
  int get outputLen;
}

/// SHA-256 function object (`sha256Hash.create()`, `blockLen: 64`).
class Sha256Fn implements Sha2HashFn {
  const Sha256Fn();

  @override
  Sha256 create() => Sha256();
  @override
  int get blockLen => 64;
  @override
  int get outputLen => 32;
}

/// SHA-512 function object (`sha512Hash.create()`, `blockLen: 128`).
class Sha512Fn implements Sha2HashFn {
  const Sha512Fn();

  @override
  Sha512 create() => Sha512();
  @override
  int get blockLen => 128;
  @override
  int get outputLen => 64;
}

/// SHA-384 function object (`sha384Hash.create()`, `blockLen: 128`).
class Sha384Fn implements Sha2HashFn {
  const Sha384Fn();

  @override
  Sha384 create() => Sha384();
  @override
  int get blockLen => 128;
  @override
  int get outputLen => 48;
}

/// SHA-256 function singleton.
const Sha2HashFn sha256Hash = Sha256Fn();

/// SHA-512 function singleton.
const Sha2HashFn sha512Hash = Sha512Fn();

/// SHA-384 function singleton.
const Sha2HashFn sha384Hash = Sha384Fn();

/// HMAC (RFC 2104) over SHA-256 or SHA-512. Instances single-use.
class Hmac {
  final Sha2Base _iHash;
  final Sha2Base _oHash;
  bool _finished = false;

  Hmac(Sha2HashFn hashFn, Uint8List key)
      : _iHash = hashFn.create(),
        _oHash = hashFn.create() {
    final blockLen = hashFn.blockLen;
    Uint8List k = key;
    if (k.length > blockLen) k = hashFn.create().update(k).digest();
    final padded = Uint8List(blockLen);
    padded.setRange(0, k.length, k);
    final inner = Uint8List(blockLen);
    final outer = Uint8List(blockLen);
    for (int i = 0; i < blockLen; i++) {
      final b = padded[i];
      inner[i] = b ^ 0x36;
      outer[i] = b ^ 0x5c;
    }
    _iHash.update(inner);
    _oHash.update(outer);
  }

  Hmac update(Uint8List data) {
    if (_finished) throw StateError('hmac: digest was already called');
    _iHash.update(data);
    return this;
  }

  Uint8List digest() {
    if (_finished) throw StateError('hmac: digest was already called');
    _finished = true;
    final inner = _iHash.digest();
    return _oHash.update(inner).digest();
  }

  void destroy() {
    _iHash.destroy();
    _oHash.destroy();
  }
}

/// HMAC over a SHA-2 hash: `hmac(sha512Hash, key, [random, msg])`.
Uint8List hmac(Sha2HashFn hashFn, Uint8List key, List<Uint8List> parts) {
  final h = Hmac(hashFn, key);
  for (final part in parts) {
    h.update(part);
  }
  final out = h.digest();
  h.destroy();
  return out;
}

// ------------------------------------------------------------ one-shot API --

/// SHA-256 over the concatenation of `parts`.
Uint8List sha256(List<Uint8List> parts) {
  final h = Sha256();
  for (final part in parts) {
    h.update(part);
  }
  final out = h.digest();
  h.destroy();
  return out;
}

/// SHA-512 over the concatenation of `parts`.
Uint8List sha512(List<Uint8List> parts) {
  final h = Sha512();
  for (final part in parts) {
    h.update(part);
  }
  final out = h.digest();
  h.destroy();
  return out;
}

/// SHA-384 over the concatenation of `parts`.
Uint8List sha384(List<Uint8List> parts) {
  final h = Sha384();
  for (final part in parts) {
    h.update(part);
  }
  final out = h.digest();
  h.destroy();
  return out;
}
