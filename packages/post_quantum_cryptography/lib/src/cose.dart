// COSE_Key (CBOR Object Signing and Encryption, RFC 9052) encoding for
// ML-DSA keys per RFC 9964 — the AKP (Algorithm Key Pair) key type. Owned
// pure-Dart implementation, the exact twin of the npm package's
// src/cose.ts.
//
// COSE_Key structure (RFC 9964 §7):
//   { 1: 7 (kty = AKP), 3: alg (-48/-49/-50 per set),
//     -1: publicKey (REQUIRED, bstr), [-2: seed (OPTIONAL, 32-byte bstr)] }
//
// Scope cut (documented): only CANONICAL CBOR is produced and accepted —
// definite lengths, shortest-form length encoding, integer labels. The RFC's
// own examples are canonical, so interop with conformant implementations is
// unaffected. ML-DSA seeds are returned but never expanded at decode time
// (RFC 9964 §7.3/7.4: expansion happens at first use).
//
// NOT constant-time (Dart VM integer ops may leak timing — see SECURITY.md).
// Only public material and structural bytes flow through this module; seeds
// pass through without inspection.

import 'dart:typed_data';

import 'ml_dsa.dart';
import 'utils.dart';

/// COSE kty value for AKP (Algorithm Key Pair) — RFC 9964 §8.1.2.
const int coseKeyTypeAkp = 7;

/// COSE alg values per parameter set — RFC 9964 §8.1.1 / IANA registry.
const int coseAlgMlDsa44 = -48;
const int coseAlgMlDsa65 = -49;
const int coseAlgMlDsa87 = -50;

const int _coseLabelKty = 1;
const int _coseLabelAlg = 3;
const int _coseLabelPub = -1;
const int _coseLabelPriv = -2;
const int _mlDsaSeedLen = 32;

// --------------------------------------------------- minimal canonical CBOR --

/// CBOR major type 0 (unsigned integer), shortest-form encoding.
Uint8List _cborUint(int value) {
  if (value < 0) throw ArgumentError('cbor: unsigned expected');
  if (value < 24) return Uint8List.fromList([value]);
  if (value <= 0xff) return Uint8List.fromList([0x18, value]);
  if (value <= 0xffff) {
    return Uint8List.fromList([0x19, value >> 8, value & 0xff]);
  }
  if (value <= 0xffffffff) {
    return Uint8List.fromList([
      0x1a,
      value >>> 24,
      (value >>> 16) & 0xff,
      (value >>> 8) & 0xff,
      value & 0xff
    ]);
  }
  throw ArgumentError('cbor: uint $value exceeds 32 bits');
}

/// CBOR major type 2 (byte string), shortest-form definite length.
Uint8List _cborBytes(Uint8List content) {
  final head = _cborUint(content.length);
  head[0] |= 0x40; // major type 2
  return concatBytes([head, content]);
}

/// CBOR major type 5 (map) head with the exact pair count.
Uint8List _cborMapHead(int pairs) {
  final head = _cborUint(pairs);
  head[0] |= 0xa0; // major type 5
  return head;
}

/// Negative CBOR integer (major type 1): value = -1 - mag.
Uint8List _cborNegative(int n) {
  if (n >= 0) throw ArgumentError('cbor: negative expected');
  final head = _cborUint(-1 - n); // magnitude
  head[0] |= 0x20; // major type 1
  return head;
}

// ------------------------------------------------------------------- API --

int _mlDsaAlgFor(MlDsa dsa) {
  final pkLen = dsa.publicKeyLength;
  if (pkLen == 1312) return coseAlgMlDsa44;
  if (pkLen == 1952) return coseAlgMlDsa65;
  if (pkLen == 2592) return coseAlgMlDsa87;
  throw ArgumentError('ml-dsa: unknown publicKey length $pkLen');
}

/// RFC 9964 §7 COSE_Key for an ML-DSA key. [seed] is optional: AKP keys
/// carry `-1` (public key) always and `-2` (32-byte seed) only when supplied.
Uint8List mlDsaToCoseKey(MlDsa dsa, Uint8List publicKey, [Uint8List? seed]) {
  final alg = _mlDsaAlgFor(dsa);
  final pkLen = dsa.publicKeyLength;
  assertLen(publicKey, pkLen, 'publicKey');
  if (seed != null) assertLen(seed, _mlDsaSeedLen, 'seed');
  final parts = <Uint8List>[_cborMapHead(seed != null ? 4 : 3)];
  parts.add(_cborUint(_coseLabelKty));
  parts.add(_cborUint(coseKeyTypeAkp));
  parts.add(_cborUint(_coseLabelAlg));
  parts.add(_cborNegative(alg));
  parts.add(_cborNegative(_coseLabelPub));
  parts.add(_cborBytes(publicKey));
  if (seed != null) {
    parts.add(_cborNegative(_coseLabelPriv));
    parts.add(_cborBytes(seed));
  }
  return concatBytes(parts);
}

/// Decoded RFC 9964 §7 COSE_Key: the public key plus the optional seed.
class DecodedCoseKey {
  const DecodedCoseKey({required this.publicKey, this.seed});

  final Uint8List publicKey;

  /// Present only when the map carried label -2; never expanded here.
  final Uint8List? seed;
}

/// RFC 9964 §7 COSE_Key decode. Rejects non-canonical CBOR (indefinite
/// lengths, non-shortest forms), unknown labels, wrong kty/alg, and wrong
/// key lengths. The seed is returned but never expanded here.
DecodedCoseKey mlDsaFromCoseKey(MlDsa dsa, Uint8List coseKey) {
  final alg = _mlDsaAlgFor(dsa);
  final pkLen = dsa.publicKeyLength;
  if ((coseKey[0] & 0xe0) != 0xa0) {
    throw ArgumentError(
        'cose: expected a map (major type 5), got initial byte 0x${coseKey[0].toRadixString(16)}');
  }
  return _parseCoseMap(coseKey, alg, pkLen);
}

(int, int) _readInt(Uint8List b, int p) {
  final major = b[p] >> 5;
  final minor = b[p] & 0x1f;
  if (major != 0 && major != 1) {
    throw ArgumentError('cose: label must be an integer');
  }
  if (minor == 31) {
    throw ArgumentError('cose: indefinite length is not allowed');
  }
  int n;
  int next;
  if (minor < 24) {
    n = minor;
    next = p + 1;
  } else if (minor == 24) {
    n = b[p + 1];
    next = p + 2;
  } else if (minor == 25) {
    n = (b[p + 1] << 8) | b[p + 2];
    next = p + 3;
  } else if (minor == 26) {
    n = (b[p + 1] << 24) | (b[p + 2] << 16) | (b[p + 3] << 8) | b[p + 4];
    next = p + 5;
  } else {
    throw ArgumentError('cose: integer length form too large');
  }
  return (major == 0 ? n : -1 - n, next);
}

(Uint8List, int) _readBstr(Uint8List b, int p) {
  final major = b[p] >> 5;
  final minor = b[p] & 0x1f;
  if (major != 2) throw ArgumentError('cose: expected a byte string');
  if (minor == 31) {
    throw ArgumentError('cose: indefinite length is not allowed');
  }
  int len;
  int next;
  if (minor < 24) {
    len = minor;
    next = p + 1;
  } else if (minor == 24) {
    len = b[p + 1];
    next = p + 2;
  } else if (minor == 25) {
    len = (b[p + 1] << 8) | b[p + 2];
    next = p + 3;
  } else if (minor == 26) {
    len = (b[p + 1] << 24) | (b[p + 2] << 16) | (b[p + 3] << 8) | b[p + 4];
    next = p + 5;
  } else {
    throw ArgumentError('cose: byte string length form too large');
  }
  // Shortest-form canonicality: each range has exactly one valid minor.
  if (len < 24 && minor != len) {
    throw ArgumentError('cose: non-canonical length encoding');
  }
  if (len >= 24 && len < 0x100 && minor != 24) {
    throw ArgumentError('cose: non-canonical length encoding');
  }
  if (len >= 0x100 && len < 0x10000 && minor != 25) {
    throw ArgumentError('cose: non-canonical length encoding');
  }
  if (next + len > b.length) throw ArgumentError('cose: truncated byte string');
  return (Uint8List.sublistView(b, next, next + len), next + len);
}

DecodedCoseKey _parseCoseMap(Uint8List buf, int alg, int pkLen) {
  // Map head.
  final headMinor = buf[0] & 0x1f;
  if (headMinor == 31) {
    throw ArgumentError('cose: indefinite map length is not allowed');
  }
  var pos = 1;
  int pairCount;
  if (headMinor < 24) {
    pairCount = headMinor;
  } else if (headMinor == 24) {
    pairCount = buf[1];
    pos = 2;
  } else if (headMinor == 25) {
    pairCount = (buf[1] << 8) | buf[2];
    pos = 3;
  } else {
    throw ArgumentError('cose: map head length form too large');
  }
  if (pairCount < 2) {
    throw ArgumentError('cose: COSE_Key map needs at least kty and alg');
  }

  int? kty;
  int? algSeen;
  Uint8List? publicKey;
  Uint8List? seed;
  final seen = <int>{};

  for (var i = 0; i < pairCount; i++) {
    final (labelValue, labelNext) = _readInt(buf, pos);
    pos = labelNext;
    if (seen.contains(labelValue)) {
      throw ArgumentError('cose: duplicate label $labelValue');
    }
    seen.add(labelValue);
    switch (labelValue) {
      case _coseLabelKty:
        final (v, next) = _readInt(buf, pos);
        pos = next;
        if (v != coseKeyTypeAkp) {
          throw ArgumentError('cose: kty $v is not AKP ($coseKeyTypeAkp)');
        }
        kty = v;
      case _coseLabelAlg:
        final (v, next) = _readInt(buf, pos);
        pos = next;
        if (v != alg) {
          throw ArgumentError(
              'cose: alg $v does not match the parameter set ($alg)');
        }
        algSeen = v;
      case _coseLabelPub:
        final (content, next) = _readBstr(buf, pos);
        pos = next;
        if (content.length != pkLen) {
          throw ArgumentError(
              'cose: publicKey must be $pkLen bytes, got ${content.length}');
        }
        publicKey = content;
      case _coseLabelPriv:
        final (content, next) = _readBstr(buf, pos);
        pos = next;
        if (content.length != _mlDsaSeedLen) {
          throw ArgumentError(
              'cose: seed must be $_mlDsaSeedLen bytes, got ${content.length}');
        }
        seed = content;
      default:
        throw ArgumentError('cose: unknown COSE_Key label $labelValue');
    }
  }
  if (kty == null) throw ArgumentError('cose: kty (1) is required');
  if (algSeen == null) throw ArgumentError('cose: alg (3) is required');
  if (publicKey == null) {
    throw ArgumentError('cose: publicKey (-1) is required');
  }

  return DecodedCoseKey(publicKey: publicKey, seed: seed);
}
