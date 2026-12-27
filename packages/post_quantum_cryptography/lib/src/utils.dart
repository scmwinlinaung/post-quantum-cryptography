// Byte-level helpers shared by every algorithm. `randomBytes` is the single
// source of cryptographic randomness (Random.secure()).

import 'dart:math';
import 'dart:typed_data';

/// One cached CSPRNG — constructing Random.secure() per call costs a
/// syscall-backed object per keygen/encapsulate/sign.
final Random _secureRandom = Random.secure();

/// Cryptographically secure random bytes. Used by randomized keygen,
/// hedged signing, and randomized encapsulation.
Uint8List randomBytes(int n) {
  final out = Uint8List(n);
  for (int i = 0; i < n; i++) {
    out[i] = _secureRandom.nextInt(256);
  }
  return out;
}

/// Concatenates byte arrays into one array.
Uint8List concatBytes(List<Uint8List> parts) {
  final total = parts.fold<int>(0, (sum, p) => sum + p.length);
  final out = Uint8List(total);
  var offset = 0;
  for (final part in parts) {
    out.setRange(offset, offset + part.length, part);
    offset += part.length;
  }
  return out;
}

/// XORs two equally sized byte arrays into a new array.
Uint8List xorBytes(Uint8List a, Uint8List b) {
  if (a.length != b.length) {
    throw ArgumentError(
        'xorBytes: lengths differ (${a.length} != ${b.length})');
  }
  final out = Uint8List(a.length);
  for (int i = 0; i < a.length; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

/// Best-effort secret wiping. Overwrites the array contents with zeros.
/// Dart cannot pin GC-managed arrays, so copies made by the runtime may
/// survive — see SECURITY.md for the honest limitations.
void wipe(Uint8List data) {
  data.fillRange(0, data.length, 0);
}

/// Constant-time equality (no early exit on first differing byte).
bool bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  int diff = 0;
  for (int i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Asserts `bytes` has exactly [expected] elements.
///
/// Shared length gate for public API entry points (was inlined ~6×: ML-KEM
/// key/secret lengths, ML-DSA/SLH-DSA/Falcon key and signature decoders).
void assertLen(List<int> bytes, int expected, String name) {
  if (bytes.length != expected) {
    throw ArgumentError('$name must be $expected bytes, got ${bytes.length}');
  }
}

/// I2OSP (RFC 8017 §4.1): big-endian encoding of a non-negative integer into
/// exactly [length] bytes. HPKE uses it for suite ids, labels and counters;
/// range-checked so a too-large value can never silently truncate.
Uint8List i2osp(int value, int length) {
  if (value < 0) {
    throw ArgumentError('i2osp: negative value $value');
  }
  var max = 1;
  for (int i = 0; i < length; i++) {
    max *= 256;
  }
  if (value >= max) {
    throw ArgumentError('i2osp: value $value does not fit in $length byte(s)');
  }
  final out = Uint8List(length);
  var v = value;
  for (int i = length - 1; i >= 0; i--, v >>= 8) {
    out[i] = v & 0xff;
  }
  return out;
}

/// ASCII encoding of a string (HPKE labels and suite ids). Throws on any
/// code point above 0x7f — mirrors the TS twin's asciiToBytes.
Uint8List asciiBytes(String ascii) {
  final out = Uint8List(ascii.length);
  for (int i = 0; i < ascii.length; i++) {
    final c = ascii.codeUnitAt(i);
    if (c > 127) {
      throw ArgumentError('asciiBytes: non-ASCII character');
    }
    out[i] = c;
  }
  return out;
}

/// FIPS 204 §5.3 / FIPS 205 §9.2 message formatting:
/// `0x00 || len(ctx) || ctx || msg`, with the 255-byte context cap. Shared by
/// ML-DSA and SLH-DSA (was one identical private copy in each).
Uint8List formatContextMessage(Uint8List msg, Uint8List? ctx) {
  final c = ctx ?? Uint8List(0);
  if (c.length > 255) {
    throw RangeError('context should be 255 bytes or less');
  }
  final out = Uint8List(2 + c.length + msg.length);
  out[0] = 0;
  out[1] = c.length;
  out.setRange(2, 2 + c.length, c);
  out.setRange(2 + c.length, out.length, msg);
  return out;
}

/// Hex encoding for tests, cross-check output, and debugging.
String bytesToHex(Uint8List bytes) {
  const digits = '0123456789abcdef';
  final out = StringBuffer();
  for (final b in bytes) {
    out.write(digits[b >> 4]);
    out.write(digits[b & 15]);
  }
  return out.toString();
}

/// Hex decoding for tests and vector fixtures.
Uint8List hexToBytes(String hex) {
  final clean = hex.replaceAll(RegExp(r'[\s_]'), '');
  if (clean.length.isOdd) {
    throw ArgumentError('hex string has odd length');
  }
  final out = Uint8List(clean.length ~/ 2);
  for (int i = 0; i < out.length; i++) {
    out[i] = int.parse(clean.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}
