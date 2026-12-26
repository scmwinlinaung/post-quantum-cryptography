// X.509 SubjectPublicKeyInfo and PKCS#8 OneAsymmetricKey encodings for
// ML-KEM (RFC 9935) and ML-DSA (RFC 9881), plus PEM armor (RFC 7468) and
// base64 (RFC 4648). Owned pure-Dart implementation — the exact twin of the
// npm package's src/x509.ts. Validated byte-exact against the RFC Appendix C
// example vectors (vectors/x509/), including the deliberately inconsistent
// "bad private key" negatives.
//
// Conventions (RFC 9935 §4 / RFC 9881 §6):
//  - AlgorithmIdentifier parameters MUST be absent — a present NULL or any
//    other parameters field rejects;
//  - the SPKI subjectPublicKey BIT STRING carries the raw key with an
//    unused-bits octet of 0x00 and no ASN.1 wrapping;
//  - the PKCS#8 privateKey OCTET STRING wraps a DER CHOICE dispatched by TAG
//    (never by length): context [0] 0x80 = 32/64-byte seed (RECOMMENDED),
//    OCTET STRING 0x04 = expandedKey, SEQUENCE 0x30 = both (seed then
//    expandedKey);
//  - OneAsymmetricKey version 0 or 1 both accepted (the RFCs' own examples
//    use version 0 with the optional [1] publicKey present);
//  - a 'both'-format key whose expandedKey does not match its seed is
//    malformed and MUST be rejected (RFC 9881 §8.2 / RFC 9935 §8.2) — the
//    check is always performed, there is no opt-out.
//
// DER details: lengths are definite and minimal (non-minimal long-form and
// the indefinite form 0x80 both reject); every level must consume its input
// exactly (no trailing bytes anywhere).
//
// NOT constant-time (Dart VM integer ops may leak timing — see SECURITY.md).
// Encoding operates on public material and structure; imported private keys
// are wiped on consistency-check failure.

import 'dart:typed_data';

import 'ml_dsa.dart';
import 'ml_kem.dart';
import 'utils.dart';

// ---------------------------------------------------------------- DER core --

/// DER length: minimal definite form. Returns encoded length bytes.
Uint8List _derLengthEncode(int len) {
  if (len < 0x80) return Uint8List.fromList([len]);
  if (len < 0x100) return Uint8List.fromList([0x81, len]);
  if (len < 0x10000) return Uint8List.fromList([0x82, len >> 8, len & 0xff]);
  throw ArgumentError('der: length $len exceeds 65535');
}

/// DER length reader: rejects the indefinite form and non-minimal encodings.
(int, int) _derLengthDecode(Uint8List buf, int pos) {
  final first = buf[pos];
  if (first < 0x80) return (first, pos + 1);
  final n = first & 0x7f;
  if (n == 0) throw ArgumentError('der: indefinite length is not allowed');
  if (n > 4) throw ArgumentError('der: length byte count $n exceeds 4');
  if (buf[pos + 1] == 0) {
    throw ArgumentError('der: non-minimal length encoding');
  }
  var len = 0;
  for (var i = 0; i < n; i++) {
    len = len * 256 + buf[pos + 1 + i];
  }
  // Minimal form: the first content byte must have its high bit set.
  if (len < 1 << (8 * (n - 1))) {
    throw ArgumentError('der: non-minimal length encoding');
  }
  return (len, pos + 1 + n);
}

/// DER TLV reader: expects exactly [tag], returns the content slice.
(Uint8List, int) _derExpectTag(Uint8List buf, int pos, int tag, String what) {
  if (buf[pos] != tag) {
    throw ArgumentError(
        '$what: expected DER tag 0x${tag.toRadixString(16)}, got 0x${buf[pos].toRadixString(16)}');
  }
  final (len, next) = _derLengthDecode(buf, pos + 1);
  if (next + len > buf.length) throw ArgumentError('$what: truncated DER');
  return (Uint8List.sublistView(buf, next, next + len), next + len);
}

const int _derTagOctet = 0x04;
const int _derTagBit = 0x03;

Uint8List _derEncode(int tag, Uint8List content) {
  return concatBytes([
    Uint8List.fromList([tag]),
    _derLengthEncode(content.length),
    content
  ]);
}

Uint8List _derSeq(Uint8List content) => _derEncode(0x30, content);
Uint8List _derOctet(Uint8List content) => _derEncode(0x04, content);

/// BIT STRING with a single unused-bits octet (0x00 — keys are byte-aligned).
Uint8List _derBitString(Uint8List content) => _derEncode(
    0x03,
    concatBytes([
      Uint8List.fromList([0]),
      content
    ]));

/// INTEGER (used only for the PKCS#8 version field, values 0/1).
Uint8List _derInteger(int value) =>
    _derEncode(0x02, Uint8List.fromList([value]));

/// OID from dotted arcs. First arc = 40 * a + b; multi-byte base-128 arcs.
Uint8List _derOid(String dotted) {
  final arcs = dotted.split('.').map((a) {
    final n = int.tryParse(a);
    if (n == null || n < 0) throw ArgumentError('der: invalid OID arc "$a"');
    return n;
  }).toList();
  if (arcs.length < 2) throw ArgumentError('der: OID needs at least two arcs');
  final body = <int>[40 * arcs[0] + arcs[1]];
  for (final arc in arcs.sublist(2)) {
    if (arc == 0) {
      body.add(0);
      continue;
    }
    final chunk = <int>[];
    var v = arc;
    while (v > 0) {
      chunk.insert(0, v & 0x7f);
      v >>= 7;
    }
    for (var i = 0; i < chunk.length - 1; i++) {
      chunk[i] |= 0x80;
    }
    body.addAll(chunk);
  }
  return _derEncode(0x06, Uint8List.fromList(body));
}

/// OID reader — returns the dotted form; used to compare against the map.
String _derOidDotted(Uint8List content) {
  final arcs = <int>[content[0] ~/ 40, content[0] % 40];
  var v = 0;
  for (var i = 1; i < content.length; i++) {
    v = (v << 7) | (content[i] & 0x7f);
    if ((content[i] & 0x80) == 0) {
      arcs.add(v);
      v = 0;
    }
  }
  return arcs.join('.');
}

// -------------------------------------------------------------- base64/PEM --

const String _b64Alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/// RFC 4648 base64 encode (with canonical padding).
String base64EncodePq(Uint8List bytes) {
  final out = StringBuffer();
  var v = 0;
  var bits = 0;
  for (final b in bytes) {
    v = (v << 8) | b;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out.write(_b64Alphabet[(v >> bits) & 63]);
    }
  }
  if (bits > 0) {
    out.write(_b64Alphabet[(v << (6 - bits)) & 63]);
  }
  while (out.length % 4 != 0) {
    out.write('=');
  }
  return out.toString();
}

/// RFC 4648 base64 decode (strict: rejects non-alphabet, misplaced padding).
Uint8List base64DecodePq(String text) {
  final clean = text.replaceAll(RegExp(r'\s'), '');
  if (clean.length % 4 != 0) {
    throw ArgumentError('base64: length must be a multiple of 4');
  }
  var body = clean;
  var padCount = 0;
  while (body.endsWith('=')) {
    body = body.substring(0, body.length - 1);
    padCount++;
    if (padCount > 2) throw ArgumentError('base64: too much padding');
  }
  if (body.contains('=')) throw ArgumentError('base64: misplaced padding');
  // Padding may only strip bits from the last character (max 2 six-bit
  // groups' worth): a body that decodes to a multiple of 3 bytes with
  // padding is over-padded.
  if (padCount > 0 && (body.length * 6) % 8 == 0) {
    throw ArgumentError('base64: over-padded input');
  }
  final out = <int>[];
  var v = 0;
  var bits = 0;
  for (final ch in body.split('')) {
    final val = _b64Alphabet.indexOf(ch);
    if (val == -1) throw ArgumentError('base64: invalid character "$ch"');
    v = (v << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.add((v >> bits) & 0xff);
    }
  }
  // Leftover bits must be zero (canonical encoding).
  if (bits > 0 && (v & ((1 << bits) - 1)) != 0) {
    throw ArgumentError('base64: non-canonical trailing bits');
  }
  return Uint8List.fromList(out);
}

/// PEM armor per RFC 7468: `-----BEGIN label-----` + base64 + `-----END label-----`.
String pemEncode(String label, Uint8List der) {
  final b64 = base64EncodePq(der);
  final lines = RegExp('.{1,64}').allMatches(b64).map((m) => m.group(0)!);
  return '-----BEGIN $label-----\n${lines.join('\n')}\n-----END $label-----';
}

/// PEM dearmor: CRLF/LF and surrounding whitespace tolerant; label strict.
Uint8List pemDecode(String pem, [String label = 'PUBLIC KEY']) {
  final begin = '-----BEGIN $label-----';
  final end = '-----END $label-----';
  final startIdx = pem.indexOf(begin);
  final endIdx = pem.indexOf(end);
  if (startIdx == -1 || endIdx == -1) {
    throw ArgumentError('pem: missing $begin / $end armor');
  }
  final body = pem.substring(startIdx + begin.length, endIdx);
  if (pem.substring(0, startIdx).trim() != '' ||
      pem.substring(endIdx + end.length).trim() != '') {
    throw ArgumentError('pem: extra content outside armor');
  }
  return base64DecodePq(body);
}

// ------------------------------------------------------------------- OIDs --

const Map<int, String> _mlKemOids = {
  512: '2.16.840.1.101.3.4.4.1',
  768: '2.16.840.1.101.3.4.4.2',
  1024: '2.16.840.1.101.3.4.4.3',
};
const Map<int, String> _mlDsaOids = {
  44: '2.16.840.1.101.3.4.3.17',
  65: '2.16.840.1.101.3.4.3.18',
  87: '2.16.840.1.101.3.4.3.19',
};

// ------------------------------------------------------------------ ML-KEM --

int _mlKemLevelOf(MlKem kem) {
  final pkLen = kem.publicKeyLength;
  if (pkLen == 800) return 512;
  if (pkLen == 1184) return 768;
  if (pkLen == 1568) return 1024;
  throw ArgumentError('ml-kem: unknown publicKey length $pkLen');
}

int _mlDsaLevelOf(MlDsa dsa) {
  final pkLen = dsa.publicKeyLength;
  if (pkLen == 1312) return 44;
  if (pkLen == 1952) return 65;
  if (pkLen == 2592) return 87;
  throw ArgumentError('ml-dsa: unknown publicKey length $pkLen');
}

const Map<int, int> _mlKemPkLen = {512: 800, 768: 1184, 1024: 1568};

Uint8List _mlKemAlgorithmIdentifier(int level) =>
    _derSeq(_derOid(_mlKemOids[level]!));

/// RFC 9935 §4 SubjectPublicKeyInfo for an ML-KEM encapsulation key.
Uint8List mlKemToSpki(MlKem kem, Uint8List publicKey) {
  final level = _mlKemLevelOf(kem);
  assertLen(publicKey, _mlKemPkLen[level]!, 'publicKey');
  return _derSeq(concatBytes(
      [_mlKemAlgorithmIdentifier(level), _derBitString(publicKey)]));
}

/// RFC 9935 §4 SPKI decode: returns the raw encapsulation key.
Uint8List mlKemFromSpki(MlKem kem, Uint8List spki) {
  final level = _mlKemLevelOf(kem);
  final (topContent, topNext) = _derExpectTag(spki, 0, 0x30, 'spki');
  if (topNext != spki.length) throw ArgumentError('spki: trailing bytes');
  final (algContent, algNext) =
      _derExpectTag(topContent, 0, 0x30, 'spki AlgorithmIdentifier');
  final (oidContent, oidNext) = _derExpectTag(algContent, 0, 0x06, 'spki OID');
  if (oidNext != algContent.length) {
    throw ArgumentError('spki: AlgorithmIdentifier parameters must be absent');
  }
  if (_derOidDotted(oidContent) != _mlKemOids[level]) {
    throw ArgumentError(
        'spki: OID ${_derOidDotted(oidContent)} does not match ML-KEM-$level');
  }
  final (bsContent, bsNext) =
      _derExpectTag(topContent, algNext, _derTagBit, 'spki subjectPublicKey');
  if (bsNext != topContent.length) throw ArgumentError('spki: trailing bytes');
  if (bsContent[0] != 0) {
    throw ArgumentError('spki: BIT STRING unused bits must be 0');
  }
  final key = Uint8List.sublistView(bsContent, 1);
  assertLen(key, _mlKemPkLen[level]!, 'publicKey');
  return key;
}

/// Private-key representation choice for PKCS#8 encode; 'seed' is the RFC
/// RECOMMENDED form.
enum Pkcs8Form { seed, expanded, both }

class Pkcs8Opts {
  const Pkcs8Opts({this.form, this.includePublicKey});

  /// Private-key representation; defaults to [Pkcs8Form.seed].
  final Pkcs8Form? form;

  /// Include the optional [1] publicKey for consistency checking.
  final bool? includePublicKey;
}

/// Decoded PKCS#8 OneAsymmetricKey.
class DecodedPrivateKey {
  const DecodedPrivateKey(
      {required this.form, this.seed, this.expandedKey, this.publicKey});

  final Pkcs8Form form;
  final Uint8List? seed;
  final Uint8List? expandedKey;
  final Uint8List? publicKey;
}

/// RFC 9935 §6/7 PKCS#8 OneAsymmetricKey for an ML-KEM private key.
Uint8List mlKemToPkcs8(MlKem kem,
    {Uint8List? seed, Uint8List? secretKey, Pkcs8Opts? opts}) {
  final level = _mlKemLevelOf(kem);
  final form = opts?.form ?? Pkcs8Form.seed;
  const seedLen = 64;
  final expandedLen = kem.secretKeyLength;
  Uint8List inner;
  if (form == Pkcs8Form.seed) {
    if (seed == null) {
      throw ArgumentError('pkcs8: form "seed" requires { seed }');
    }
    assertLen(seed, seedLen, 'seed');
    inner = _derEncode(0x80, seed);
  } else if (form == Pkcs8Form.expanded) {
    if (secretKey == null) {
      throw ArgumentError('pkcs8: form "expanded" requires { secretKey }');
    }
    assertLen(secretKey, expandedLen, 'secretKey');
    inner = _derOctet(secretKey);
  } else {
    if (seed == null || secretKey == null) {
      throw ArgumentError(
          'pkcs8: form "both" requires both { seed, secretKey }');
    }
    assertLen(seed, seedLen, 'seed');
    assertLen(secretKey, expandedLen, 'secretKey');
    // Consistency is the RFC's MUST (RFC 9935 §8.2): the expandedKey must be
    // exactly what the seed derives.
    final derived = kem.keygen(seed);
    final matches = bytesEqual(derived.secretKey, secretKey);
    wipe(derived.publicKey);
    wipe(derived.secretKey);
    if (!matches) {
      throw ArgumentError(
          'pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    inner = _derSeq(concatBytes([_derOctet(seed), _derOctet(secretKey)]));
  }
  final optionalPub = opts?.includePublicKey == true
      ? _derEncode(
          0xa1,
          _derBitString(secretKey != null
              ? kem.getPublicKey(secretKey)
              : kem.keygen(seed!).publicKey))
      : Uint8List(0);
  final version = _derInteger(0);
  final algId = _mlKemAlgorithmIdentifier(level);
  return _derSeq(concatBytes([version, algId, _derOctet(inner), optionalPub]));
}

/// RFC 9935 §6/7 PKCS#8 decode. Throws on any malformed structure, unknown
/// tag, wrong OID, or a 'both' key whose expandedKey contradicts its seed.
DecodedPrivateKey mlKemFromPkcs8(MlKem kem, Uint8List pkcs8) {
  final level = _mlKemLevelOf(kem);
  final expandedLen = kem.secretKeyLength;
  final pkLen = kem.publicKeyLength;
  final (topContent, topNext) = _derExpectTag(pkcs8, 0, 0x30, 'pkcs8');
  if (topNext != pkcs8.length) throw ArgumentError('pkcs8: trailing bytes');
  var pos = 0;
  final (versionContent, versionNext) =
      _derExpectTag(topContent, pos, 0x02, 'pkcs8 version');
  final ver = versionContent[0];
  if (versionContent.length != 1 || ver > 1) {
    throw ArgumentError('pkcs8: unsupported version $ver');
  }
  pos = versionNext;
  final (algContent, algNext) =
      _derExpectTag(topContent, pos, 0x30, 'pkcs8 AlgorithmIdentifier');
  final (oidContent, oidNext) = _derExpectTag(algContent, 0, 0x06, 'pkcs8 OID');
  if (oidNext != algContent.length) {
    throw ArgumentError('pkcs8: AlgorithmIdentifier parameters must be absent');
  }
  final dotted = _derOidDotted(oidContent);
  if (dotted != _mlKemOids[level]) {
    throw ArgumentError('pkcs8: OID $dotted does not match ML-KEM-$level');
  }
  pos = algNext;
  final (privContent, privNext) =
      _derExpectTag(topContent, pos, _derTagOctet, 'pkcs8 privateKey');
  pos = privNext;
  Uint8List? publicKey;
  if (pos < topContent.length) {
    final (a1Content, a1Next) =
        _derExpectTag(topContent, pos, 0xa1, 'pkcs8 [1] publicKey');
    final (bsContent, _) =
        _derExpectTag(a1Content, 0, _derTagBit, 'pkcs8 [1] BIT STRING');
    if (bsContent[0] != 0) {
      throw ArgumentError('pkcs8: BIT STRING unused bits must be 0');
    }
    publicKey = Uint8List.sublistView(bsContent, 1);
    assertLen(publicKey, pkLen, 'publicKey');
    pos = a1Next;
  }
  if (pos != topContent.length) throw ArgumentError('pkcs8: trailing bytes');

  final choice = privContent;
  Pkcs8Form form;
  Uint8List? seed;
  Uint8List? expandedKey;
  if (choice[0] == 0x80) {
    form = Pkcs8Form.seed;
    final (r, rNext) = _derExpectTag(choice, 0, 0x80, 'pkcs8 seed');
    if (rNext != choice.length) {
      throw ArgumentError('pkcs8: seed trailing bytes');
    }
    assertLen(r, 64, 'seed');
    seed = r;
  } else if (choice[0] == 0x04) {
    form = Pkcs8Form.expanded;
    final (r, rNext) = _derExpectTag(choice, 0, 0x04, 'pkcs8 expandedKey');
    if (rNext != choice.length) {
      throw ArgumentError('pkcs8: expandedKey trailing bytes');
    }
    assertLen(r, expandedLen, 'expandedKey');
    expandedKey = r;
  } else if (choice[0] == 0x30) {
    form = Pkcs8Form.both;
    final (seqContent, seqNext) = _derExpectTag(choice, 0, 0x30, 'pkcs8 both');
    if (seqNext != choice.length) {
      throw ArgumentError('pkcs8: both trailing bytes');
    }
    final (seedPart, seedNext) =
        _derExpectTag(seqContent, 0, 0x04, 'pkcs8 both seed');
    assertLen(seedPart, 64, 'seed');
    final (expPart, expNext) =
        _derExpectTag(seqContent, seedNext, 0x04, 'pkcs8 both expandedKey');
    assertLen(expPart, expandedLen, 'expandedKey');
    if (expNext != seqContent.length) {
      throw ArgumentError('pkcs8: both trailing bytes');
    }
    seed = seedPart;
    expandedKey = expPart;
  } else {
    throw ArgumentError(
        'pkcs8: unknown privateKey CHOICE tag 0x${choice[0].toRadixString(16)}');
  }

  // RFC 9935 §8.2 / RFC 5958 [1] consistency — always on, no opt-out.
  if (form == Pkcs8Form.both) {
    final derived = kem.keygen(seed!);
    final matches = bytesEqual(derived.secretKey, expandedKey!);
    if (!matches) {
      wipe(derived.publicKey);
      wipe(derived.secretKey);
      wipe(seed);
      wipe(expandedKey);
      throw ArgumentError(
          'pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    if (publicKey != null && !bytesEqual(derived.publicKey, publicKey)) {
      wipe(derived.publicKey);
      wipe(derived.secretKey);
      wipe(seed);
      wipe(expandedKey);
      throw ArgumentError(
          'pkcs8: [1] publicKey does not match the private key');
    }
    wipe(derived.publicKey);
    wipe(derived.secretKey);
  } else if (publicKey != null && seed != null) {
    final derived = kem.keygen(seed);
    final pkMatch = bytesEqual(derived.publicKey, publicKey);
    wipe(derived.publicKey);
    wipe(derived.secretKey);
    if (!pkMatch) {
      wipe(seed);
      wipe(publicKey);
      throw ArgumentError('pkcs8: [1] publicKey does not match the seed');
    }
  }
  return DecodedPrivateKey(
      form: form, seed: seed, expandedKey: expandedKey, publicKey: publicKey);
}

// ------------------------------------------------------------------ ML-DSA --

const Map<int, int> _mlDsaPkLen = {44: 1312, 65: 1952, 87: 2592};
const int _mlDsaSeedLen = 32;

Uint8List _mlDsaAlgorithmIdentifier(int level) =>
    _derSeq(_derOid(_mlDsaOids[level]!));

/// RFC 9881 §4 SubjectPublicKeyInfo for an ML-DSA public key.
Uint8List mlDsaToSpki(MlDsa dsa, Uint8List publicKey) {
  final level = _mlDsaLevelOf(dsa);
  assertLen(publicKey, _mlDsaPkLen[level]!, 'publicKey');
  return _derSeq(concatBytes(
      [_mlDsaAlgorithmIdentifier(level), _derBitString(publicKey)]));
}

/// RFC 9881 §4 SPKI decode: returns the raw verification key.
Uint8List mlDsaFromSpki(MlDsa dsa, Uint8List spki) {
  final level = _mlDsaLevelOf(dsa);
  final (topContent, topNext) = _derExpectTag(spki, 0, 0x30, 'spki');
  if (topNext != spki.length) throw ArgumentError('spki: trailing bytes');
  final (algContent, algNext) =
      _derExpectTag(topContent, 0, 0x30, 'spki AlgorithmIdentifier');
  final (oidContent, oidNext) = _derExpectTag(algContent, 0, 0x06, 'spki OID');
  if (oidNext != algContent.length) {
    throw ArgumentError('spki: AlgorithmIdentifier parameters must be absent');
  }
  if (_derOidDotted(oidContent) != _mlDsaOids[level]) {
    throw ArgumentError(
        'spki: OID ${_derOidDotted(oidContent)} does not match ML-DSA-$level');
  }
  final (bsContent, bsNext) =
      _derExpectTag(topContent, algNext, _derTagBit, 'spki subjectPublicKey');
  if (bsNext != topContent.length) throw ArgumentError('spki: trailing bytes');
  if (bsContent[0] != 0) {
    throw ArgumentError('spki: BIT STRING unused bits must be 0');
  }
  final key = Uint8List.sublistView(bsContent, 1);
  assertLen(key, _mlDsaPkLen[level]!, 'publicKey');
  return key;
}

/// RFC 9881 §5/6 PKCS#8 OneAsymmetricKey for an ML-DSA private key.
Uint8List mlDsaToPkcs8(MlDsa dsa,
    {Uint8List? seed, Uint8List? secretKey, Pkcs8Opts? opts}) {
  final level = _mlDsaLevelOf(dsa);
  final form = opts?.form ?? Pkcs8Form.seed;
  final expandedLen = dsa.secretKeyLength;
  Uint8List inner;
  if (form == Pkcs8Form.seed) {
    if (seed == null) {
      throw ArgumentError('pkcs8: form "seed" requires { seed }');
    }
    assertLen(seed, _mlDsaSeedLen, 'seed');
    inner = _derEncode(0x80, seed);
  } else if (form == Pkcs8Form.expanded) {
    if (secretKey == null) {
      throw ArgumentError('pkcs8: form "expanded" requires { secretKey }');
    }
    assertLen(secretKey, expandedLen, 'secretKey');
    inner = _derOctet(secretKey);
  } else {
    if (seed == null || secretKey == null) {
      throw ArgumentError(
          'pkcs8: form "both" requires both { seed, secretKey }');
    }
    assertLen(seed, _mlDsaSeedLen, 'seed');
    assertLen(secretKey, expandedLen, 'secretKey');
    // RFC 9881 §8.2 MUST: regenerate from the seed and compare bytewise.
    final derived = dsa.keygen(seed);
    final matches = bytesEqual(derived.secretKey, secretKey);
    wipe(derived.publicKey);
    wipe(derived.secretKey);
    if (!matches) {
      throw ArgumentError(
          'pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    inner = _derSeq(concatBytes([_derOctet(seed), _derOctet(secretKey)]));
  }
  final optionalPub = opts?.includePublicKey == true
      ? _derEncode(
          0xa1,
          _derBitString(secretKey != null
              ? dsa.getPublicKey(secretKey)
              : dsa.keygen(seed!).publicKey))
      : Uint8List(0);
  final version = _derInteger(0);
  final algId = _mlDsaAlgorithmIdentifier(level);
  return _derSeq(concatBytes([version, algId, _derOctet(inner), optionalPub]));
}

/// RFC 9881 §5/6 PKCS#8 decode. Enforces the §8.2 consistency check for
/// 'both' keys (regenerate from seed, compare bytewise; mismatch = malformed).
DecodedPrivateKey mlDsaFromPkcs8(MlDsa dsa, Uint8List pkcs8) {
  final level = _mlDsaLevelOf(dsa);
  final expandedLen = dsa.secretKeyLength;
  final pkLen = dsa.publicKeyLength;
  final (topContent, topNext) = _derExpectTag(pkcs8, 0, 0x30, 'pkcs8');
  if (topNext != pkcs8.length) throw ArgumentError('pkcs8: trailing bytes');
  var pos = 0;
  final (versionContent, versionNext) =
      _derExpectTag(topContent, pos, 0x02, 'pkcs8 version');
  final ver = versionContent[0];
  if (versionContent.length != 1 || ver > 1) {
    throw ArgumentError('pkcs8: unsupported version $ver');
  }
  pos = versionNext;
  final (algContent, algNext) =
      _derExpectTag(topContent, pos, 0x30, 'pkcs8 AlgorithmIdentifier');
  final (oidContent, oidNext) = _derExpectTag(algContent, 0, 0x06, 'pkcs8 OID');
  if (oidNext != algContent.length) {
    throw ArgumentError('pkcs8: AlgorithmIdentifier parameters must be absent');
  }
  final dotted = _derOidDotted(oidContent);
  if (dotted != _mlDsaOids[level]) {
    throw ArgumentError('pkcs8: OID $dotted does not match ML-DSA-$level');
  }
  pos = algNext;
  final (privContent, privNext) =
      _derExpectTag(topContent, pos, _derTagOctet, 'pkcs8 privateKey');
  pos = privNext;
  Uint8List? publicKey;
  if (pos < topContent.length) {
    final (a1Content, a1Next) =
        _derExpectTag(topContent, pos, 0xa1, 'pkcs8 [1] publicKey');
    final (bsContent, _) =
        _derExpectTag(a1Content, 0, _derTagBit, 'pkcs8 [1] BIT STRING');
    if (bsContent[0] != 0) {
      throw ArgumentError('pkcs8: BIT STRING unused bits must be 0');
    }
    publicKey = Uint8List.sublistView(bsContent, 1);
    assertLen(publicKey, pkLen, 'publicKey');
    pos = a1Next;
  }
  if (pos != topContent.length) throw ArgumentError('pkcs8: trailing bytes');

  final choice = privContent;
  Pkcs8Form form;
  Uint8List? seed;
  Uint8List? expandedKey;
  if (choice[0] == 0x80) {
    form = Pkcs8Form.seed;
    final (r, rNext) = _derExpectTag(choice, 0, 0x80, 'pkcs8 seed');
    if (rNext != choice.length) {
      throw ArgumentError('pkcs8: seed trailing bytes');
    }
    assertLen(r, _mlDsaSeedLen, 'seed');
    seed = r;
  } else if (choice[0] == 0x04) {
    form = Pkcs8Form.expanded;
    final (r, rNext) = _derExpectTag(choice, 0, 0x04, 'pkcs8 expandedKey');
    if (rNext != choice.length) {
      throw ArgumentError('pkcs8: expandedKey trailing bytes');
    }
    assertLen(r, expandedLen, 'expandedKey');
    expandedKey = r;
  } else if (choice[0] == 0x30) {
    form = Pkcs8Form.both;
    final (seqContent, seqNext) = _derExpectTag(choice, 0, 0x30, 'pkcs8 both');
    if (seqNext != choice.length) {
      throw ArgumentError('pkcs8: both trailing bytes');
    }
    final (seedPart, seedNext) =
        _derExpectTag(seqContent, 0, 0x04, 'pkcs8 both seed');
    assertLen(seedPart, _mlDsaSeedLen, 'seed');
    final (expPart, expNext) =
        _derExpectTag(seqContent, seedNext, 0x04, 'pkcs8 both expandedKey');
    assertLen(expPart, expandedLen, 'expandedKey');
    if (expNext != seqContent.length) {
      throw ArgumentError('pkcs8: both trailing bytes');
    }
    seed = seedPart;
    expandedKey = expPart;
  } else {
    throw ArgumentError(
        'pkcs8: unknown privateKey CHOICE tag 0x${choice[0].toRadixString(16)}');
  }

  // RFC 9881 §8.2 MUST — regenerate via KeyGen_internal and compare bytewise.
  if (form == Pkcs8Form.both) {
    final derived = dsa.keygen(seed!);
    final matches = bytesEqual(derived.secretKey, expandedKey!);
    if (!matches) {
      wipe(derived.publicKey);
      wipe(derived.secretKey);
      wipe(seed);
      wipe(expandedKey);
      throw ArgumentError(
          'pkcs8: seed and expandedKey are inconsistent (malformed key)');
    }
    if (publicKey != null && !bytesEqual(derived.publicKey, publicKey)) {
      wipe(derived.publicKey);
      wipe(derived.secretKey);
      wipe(seed);
      wipe(expandedKey);
      throw ArgumentError(
          'pkcs8: [1] publicKey does not match the private key');
    }
    wipe(derived.publicKey);
    wipe(derived.secretKey);
  } else if (publicKey != null && seed != null) {
    final derived = dsa.keygen(seed);
    final pkMatch = bytesEqual(derived.publicKey, publicKey);
    wipe(derived.publicKey);
    wipe(derived.secretKey);
    if (!pkMatch) {
      wipe(seed);
      wipe(publicKey);
      throw ArgumentError('pkcs8: [1] publicKey does not match the seed');
    }
  }
  return DecodedPrivateKey(
      form: form, seed: seed, expandedKey: expandedKey, publicKey: publicKey);
}
