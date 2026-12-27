// Cross-language check: Dart side of scripts/cross-check.mjs.
//
//   dart run tool/cross_check.dart compute <input.json> <output.json>
//     Reads cases and writes the Dart results as JSON.
//
//   dart run tool/cross_check.dart verify <input.json> <js_results.json>
//     Recomputes independently and asserts the JS results match, exiting
//     non-zero on any mismatch — the inverse direction of the check.
//
// Case shape: { name, algo, ...inputs } where every input is a hex string.
// Results: { name, out: { field: hex-or-'true'/'false' } }.
//
// Algos:
//   sha3-256 | sha3-384 | sha3-512 | shake128 | shake256   (+ chunks, outLen)
//   sha256 | sha512                  (+ chunks)             -> digest
//   hmac-sha256 | hmac-sha512        (+ key, chunks)        -> digest
//   ml-kem{512,768,1024}-keygen  (+ seed 64B)          -> ek, dk
//   ml-kem{...}-encap            (+ ek, m)             -> c, K
//   ml-kem{...}-decap            (+ dk, c)             -> K
//   ml-kem{...}-reject           (+ seed 64B, ct)      -> Krej (fuzz oracle:
//      garbage ciphertext of the correct length decapsulates without throwing
//      and must implicitly-reject identically on both platforms)
//   x25519-pk                    (+ sk)                -> pk
//   x25519-dh                    (+ sk, pk)            -> ss
//   ml-dsa{44,65,87}-keygen      (+ seed 32B)          -> pk, sk
//   ml-dsa{...}-sign             (+ sk, msg, ctx?, rnd?) -> sig
//   ml-dsa{...}-verify           (+ sig, msg, pk, ctx?) -> ok
//   ml-dsa{...}-cose             (+ seed 32B)          -> cose, coseBare, pubBack,
//      seedBack, pubBackBare (RFC 9964 COSE_Key encodings + decode-back)
//   ml-dsa{...}-x509             (+ seed 32B)          -> spki, spkiPub, pemPub,
//      pemPubBack, pkcs8Seed, pkcs8SeedPem, seedBack, pkcs8Both, pkcs8BothPk,
//      bothForm, bothSeed, bothSk, bothPk (RFC 9881 SPKI/PKCS#8 + RFC 7468 PEM)
//   ml-kem{512,768,1024}-x509    (+ seed 64B d||z)     -> spki, spkiPub,
//      pkcs8Seed, seedBack, pkcs8Expanded, expandedSk, pkcs8BothPk, bothForm,
//      bothSeed, bothSk, bothPk (RFC 9935 SPKI/PKCS#8)
//   xwing-keygen                 (+ seed 32B)          -> pk, sk
//   xwing-encap                  (+ pk, randomness)    -> ct, ss
//   xwing-decap                  (+ ct, sk)            -> ss
//   ml-kem768-p256-keygen | ml-kem1024-p384-keygen (+ seed 32B, randomness)
//                                 -> pk, sk, ct, ss, ssDecap, ssRej (tampered
//      ML-KEM half: deterministic implicit rejection cross-language; the
//      curve half stays valid — invalid curve points throw, not reject)
//   slh-dsa-{sha2-128f,sha2-192f,shake-128f}-keygen (+ seed 3n B, msg, ctx, rnd)
//                                 -> pk, sk, sig (det), sigHedged, ok, okBad
//   falcon-{512,1024}-keygen     (+ seed 48B, msg, rnd 48B)
//                                 -> pk, sk, sig (det), sigRnd, ok, okBad, okGarbage
//   falcon-{512,1024,padded-512,padded-1024}-sign (+ sk, msg, rnd 48B) -> same
//      (sk-driven: signs the given secret key — the padded cases reuse the
//      compact round-3 KAT key; rnd feeds the hedged-derive path, so both
//      signatures are deterministic cross-language; okGarbage pins that a
//      same-length garbage signature folds to false on both platforms)
//   hkdf-extract  (+ hash, salt, ikm)              -> prk
//   hkdf-expand   (+ hash, prk, info, len)         -> okm
//   chacha20-block (+ key, counter, nonce)         -> block
//   chacha20      (+ key, counter, nonce, data)    -> ct
//   poly1305      (+ key, msg)                     -> tag
//   chacha-seal   (+ key, nonce, pt, aad)          -> ct, tag
//   chacha-open   (+ key, nonce, ct, tag, aad)     -> pt
//   gcm-seal      (+ key, nonce, pt, aad)          -> ct, tag
//   gcm-open      (+ key, nonce, ct, tag, aad)     -> pt
//   aes-ecb       (+ key, block)                   -> out
//   derive-keypair (+ ikm)                         -> sk, pk (RFC 9180 §7.1.3)
//   hpke-session  (+ mode, aead, skRm, skEm, skSm?, psk?, pskId?, info,
//                    msgs: [{pt, aad}], exports: [{ctx, L}], flip?)
//                 -> enc, msg{i} (ct||tag), open{i} ('ok'/'throws'),
//                    exp{i} (sender), rexp{i} (receiver).
//                    `flip` names the message index whose TAG byte 0 is
//                    corrupted before opening — both platforms must throw
//                    identically (and advance the sequence identically).
//   draft-session (+ kemId, kdfId, aead, mode, ikmR, randomness, pkRm?, psk?,
//                    pskId?, info, msgs, exports, flip)
//                 -> pk, sk, enc, msg{i}, open{i}, exp{i}, rexp{i}
//                    (deterministic: vector ikmR -> receiver key, vector
//                    ikmE -> encapsulation randomness)
//   box-keypair   (+ seed 32B)                     -> sk, pk
//   box-seal      (+ seed, randomness 64B, pt, aad) -> enc, ct, tag, open
//                    (deterministic artifact: draftHpkeSeal with the box
//                    suite must equal the box's composition and open)
//   box-pack      (+ seed, randomness 64B, pt, aad) -> blob, unpack
//   box-fresh-open (+ seed, pt, aad)               -> open (fresh randomness:
//                    only the plaintext is comparable across platforms)
//
// Hash chunks are absorbed one by one to exercise streaming.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

void main(List<String> args) {
  if (args.length != 3 || !['compute', 'verify'].contains(args[0])) {
    stderr.writeln(
        'usage: dart run tool/cross_check.dart <compute|verify> <input.json> <out.json>');
    exitCode = 2;
    return;
  }
  final mode = args[0];
  final input =
      jsonDecode(File(args[1]).readAsStringSync()) as Map<String, dynamic>;
  final cases = (input['cases'] as List).cast<Map<String, dynamic>>();

  final results = <Map<String, dynamic>>[];
  for (final case_ in cases) {
    results.add({'name': case_['name'] as String, 'out': _compute(case_)});
  }

  if (mode == 'compute') {
    File(args[2]).writeAsStringSync(
        const JsonEncoder.withIndent('  ').convert({'results': results}));
    stdout.writeln('dart: computed ${results.length} cases');
    return;
  }
  // verify
  final jsResults =
      jsonDecode(File(args[2]).readAsStringSync()) as Map<String, dynamic>;
  final jsByName = {
    for (final r in (jsResults['results'] as List).cast<Map<String, dynamic>>())
      r['name'] as String: r['out'] as Map<String, dynamic>,
  };
  var mismatches = 0;
  for (final r in results) {
    final js = jsByName[r['name']];
    if (js == null) {
      stderr.writeln('MISSING ${r['name']} in JS results');
      mismatches++;
      continue;
    }
    final out = r['out'] as Map<String, dynamic>;
    for (final field in out.keys) {
      if (js[field] != out[field]) {
        stderr.writeln(
            'MISMATCH ${r['name']}.$field:\n  dart: ${out[field]}\n  js:   ${js[field]}');
        mismatches++;
      }
    }
  }
  if (mismatches > 0) {
    stderr.writeln('cross-check FAILED: $mismatches mismatch(es)');
    exitCode = 1;
  } else {
    stdout.writeln('cross-check: all ${results.length} cases agree (dart==js)');
  }
}

Uint8List _hex(Map<String, dynamic> c, String field) =>
    hexToBytes(c[field] as String);

Map<String, String> _compute(Map<String, dynamic> c) {
  final algo = c['algo'] as String;
  switch (algo) {
    case 'sha3-256':
      return {'digest': bytesToHex(sha3_256(_chunks(c)))};
    case 'sha3-384':
      return {'digest': bytesToHex(sha3_384(_chunks(c)))};
    case 'sha3-512':
      return {'digest': bytesToHex(sha3_512(_chunks(c)))};
    case 'shake128':
      return {'digest': bytesToHex(shake128(_chunks(c), c['outLen'] as int))};
    case 'shake256':
      return {'digest': bytesToHex(shake256(_chunks(c), c['outLen'] as int))};
    case 'sha256':
      return {'digest': bytesToHex(_sha2Stream(Sha256(), _chunks(c)))};
    case 'sha512':
      return {'digest': bytesToHex(_sha2Stream(Sha512(), _chunks(c)))};
    case 'hmac-sha256':
      return {
        'digest': bytesToHex(hmac(sha256Hash, _hex(c, 'key'), _chunks(c)))
      };
    case 'hmac-sha512':
      return {
        'digest': bytesToHex(hmac(sha512Hash, _hex(c, 'key'), _chunks(c)))
      };
    case 'ml-kem512-keygen':
      return _kemOp(mlKem512, c);
    case 'ml-kem768-keygen':
      return _kemOp(mlKem768, c);
    case 'ml-kem1024-keygen':
      return _kemOp(mlKem1024, c);
    case 'ml-kem512-reject':
      return _kemRejectOp(mlKem512, c);
    case 'ml-kem768-reject':
      return _kemRejectOp(mlKem768, c);
    case 'ml-kem1024-reject':
      return _kemRejectOp(mlKem1024, c);
    case 'x25519-pk':
      return {'pk': bytesToHex(X25519.getPublicKey(_hex(c, 'sk')))};
    case 'x25519-dh':
      return {
        'ss': bytesToHex(X25519.getSharedSecret(_hex(c, 'sk'), _hex(c, 'pk'))),
      };
    case 'ml-dsa44-keygen':
      return _dsaOp(mlDsa44, c);
    case 'ml-dsa65-keygen':
      return _dsaOp(mlDsa65, c);
    case 'ml-dsa87-keygen':
      return _dsaOp(mlDsa87, c);
    case 'ml-dsa44-cose':
      return _mlDsaCoseOp(mlDsa44, c);
    case 'ml-dsa65-cose':
      return _mlDsaCoseOp(mlDsa65, c);
    case 'ml-dsa87-cose':
      return _mlDsaCoseOp(mlDsa87, c);
    case 'ml-dsa44-x509':
      return _mlDsaX509Op(mlDsa44, c);
    case 'ml-dsa65-x509':
      return _mlDsaX509Op(mlDsa65, c);
    case 'ml-dsa87-x509':
      return _mlDsaX509Op(mlDsa87, c);
    case 'ml-kem512-x509':
      return _mlKemX509Op(mlKem512, c);
    case 'ml-kem768-x509':
      return _mlKemX509Op(mlKem768, c);
    case 'ml-kem1024-x509':
      return _mlKemX509Op(mlKem1024, c);
    case 'xwing-keygen':
      return _xwingOp(c);
    case 'ml-kem768-p256-keygen':
      return _cgHybridOp(mlKem768P256, c);
    case 'ml-kem1024-p384-keygen':
      return _cgHybridOp(mlKem1024P384, c);
    case 'ml-kem768-p256-reject':
      return _cgHybridRejectOp(mlKem768P256, c);
    case 'ml-kem1024-p384-reject':
      return _cgHybridRejectOp(mlKem1024P384, c);
    case 'slh-dsa-sha2-128f-keygen':
      return _slhOp(slhDsaSha2_128f, c);
    case 'slh-dsa-sha2-192f-keygen':
      return _slhOp(slhDsaSha2_192f, c);
    case 'slh-dsa-shake-128f-keygen':
      return _slhOp(slhDsaShake_128f, c);
    case 'falcon-512-keygen':
      return _falconOp(falcon512, c);
    case 'falcon-1024-keygen':
      return _falconOp(falcon1024, c);
    case 'falcon-512-sign':
      return _falconOp(falcon512, c);
    case 'falcon-1024-sign':
      return _falconOp(falcon1024, c);
    case 'falcon-padded-512-sign':
      return _falconOp(falcon512Padded, c);
    case 'falcon-padded-1024-sign':
      return _falconOp(falcon1024Padded, c);
    case 'hkdf-extract':
      return {
        'prk': bytesToHex(
            hkdfExtract(_sha2Hash(c), _hex(c, 'salt'), _hex(c, 'ikm'))),
      };
    case 'hkdf-expand':
      return {
        'okm': bytesToHex(hkdfExpand(
            _sha2Hash(c), _hex(c, 'prk'), _hex(c, 'info'), c['len'] as int)),
      };
    case 'chacha20-block':
      return {
        'block': bytesToHex(chacha20Block(
            _hex(c, 'key'), c['counter'] as int, _hex(c, 'nonce'))),
      };
    case 'chacha20':
      return {
        'ct': bytesToHex(chacha20(_hex(c, 'key'), c['counter'] as int,
            _hex(c, 'nonce'), _hex(c, 'data'))),
      };
    case 'poly1305':
      return {
        'tag': bytesToHex(poly1305(_hex(c, 'key'), _hex(c, 'msg'))),
      };
    case 'chacha-seal':
      {
        final r = chacha20poly1305Seal(
            _hex(c, 'key'), _hex(c, 'nonce'), _hex(c, 'pt'), _hex(c, 'aad'));
        return {'ct': bytesToHex(r.ciphertext), 'tag': bytesToHex(r.tag)};
      }
    case 'chacha-open':
      return {
        'pt': bytesToHex(chacha20poly1305Open(_hex(c, 'key'), _hex(c, 'nonce'),
            _hex(c, 'ct'), _hex(c, 'tag'), _hex(c, 'aad'))),
      };
    case 'gcm-seal':
      {
        final r = aesGcmSeal(
            _hex(c, 'key'), _hex(c, 'nonce'), _hex(c, 'pt'), _hex(c, 'aad'));
        return {'ct': bytesToHex(r.ciphertext), 'tag': bytesToHex(r.tag)};
      }
    case 'gcm-open':
      return {
        'pt': bytesToHex(aesGcmOpen(_hex(c, 'key'), _hex(c, 'nonce'),
            _hex(c, 'ct'), _hex(c, 'tag'), _hex(c, 'aad'))),
      };
    case 'aes-ecb':
      return {
        'out': bytesToHex(aesEncryptBlock(_hex(c, 'key'), _hex(c, 'block'))),
      };
    case 'derive-keypair':
      {
        final kp = deriveKeyPair(_hex(c, 'ikm'));
        return {'sk': bytesToHex(kp.secretKey), 'pk': bytesToHex(kp.publicKey)};
      }
    case 'hpke-session':
      return _hpkeSessionOp(c);
    case 'draft-session':
      return _draftSessionOp(c);
    case 'box-keypair':
      {
        final kp = hpkeBoxKeyPair(_hex(c, 'seed'));
        return {'sk': bytesToHex(kp.secretKey), 'pk': bytesToHex(kp.publicKey)};
      }
    case 'box-seal':
      return _boxDeterministicOp(c, packed: false);
    case 'box-pack':
      return _boxDeterministicOp(c, packed: true);
    case 'box-fresh-open':
      {
        final kp = hpkeBoxKeyPair(_hex(c, 'seed'));
        final sealed = hpkeBoxSeal(kp.publicKey, _hex(c, 'pt'), _hex(c, 'aad'));
        final opened = hpkeBoxOpen(sealed.enc, kp.secretKey, sealed.ciphertext,
            sealed.tag, _hex(c, 'aad'));
        return {'open': bytesToHex(opened)};
      }
    default:
      throw ArgumentError('unknown algo $algo');
  }
}

Sha2HashFn _sha2Hash(Map<String, dynamic> c) {
  final name = c['hash'] as String;
  if (name == 'sha256') return sha256Hash;
  if (name == 'sha512') return sha512Hash;
  throw ArgumentError('unknown hash $name');
}

/// RFC 9180 session: fixed X25519 DHKEM + HKDF-SHA256 suite, every mode and
/// AEAD, sequential messages, exporter secrets, and a corrupted-tag open.
Map<String, String> _hpkeSessionOp(Map<String, dynamic> c) {
  final mode = c['mode'] as int;
  final aeadId = c['aead'] as int;
  final skRm = _hex(c, 'skRm');
  final skEm = _hex(c, 'skEm');
  final skSm = c['skSm'] == null ? null : _hex(c, 'skSm');
  final psk = c['psk'] == null ? null : _hex(c, 'psk');
  final pskId = c['pskId'] == null ? null : _hex(c, 'pskId');
  final info = c['info'] == null ? Uint8List(0) : _hex(c, 'info');
  final flip = c['flip'] as int?;

  final senderParams = HpkeParams(
    kemId: kemDhX25519,
    kdfId: kdfHkdfSha256,
    aeadId: aeadId,
    mode: mode,
    info: info,
    psk: psk,
    pskId: pskId,
    skSm: skSm,
  );
  final session =
      newSenderContext(senderParams, X25519.getPublicKey(skRm), skEm, skSm);
  final out = <String, String>{'enc': bytesToHex(session.enc)};

  final msgs = (c['msgs'] as List).cast<Map<String, dynamic>>();
  final sealedTags = <Uint8List>[];
  final sealedCts = <Uint8List>[];
  for (var i = 0; i < msgs.length; i++) {
    final sealed = session.context.seal(_hex(msgs[i], 'pt'),
        msgs[i]['aad'] == null ? Uint8List(0) : _hex(msgs[i], 'aad'));
    out['msg$i'] =
        bytesToHex(Uint8List.fromList([...sealed.ciphertext, ...sealed.tag]));
    sealedCts.add(sealed.ciphertext);
    sealedTags.add(sealed.tag);
  }

  final receiverParams = HpkeParams(
    kemId: kemDhX25519,
    kdfId: kdfHkdfSha256,
    aeadId: aeadId,
    mode: mode,
    info: info,
    psk: psk,
    pskId: pskId,
    pkSm: skSm == null ? null : X25519.getPublicKey(skSm),
  );
  final receiver = newReceiverContext(receiverParams, session.enc, skRm);
  for (var i = 0; i < msgs.length; i++) {
    final ct = sealedCts[i];
    var tag = sealedTags[i];
    var corrupted = false;
    if (flip != null && flip == i) {
      tag = Uint8List.fromList(tag);
      tag[0] ^= 0x01;
      corrupted = true;
    }
    try {
      receiver.open(ct, tag,
          msgs[i]['aad'] == null ? Uint8List(0) : _hex(msgs[i], 'aad'));
      if (corrupted) {
        throw StateError('corrupted message opened on the Dart side');
      }
      out['open$i'] = 'ok';
    } on ArgumentError {
      if (!corrupted) rethrow;
      out['open$i'] = 'throws';
    }
  }

  final exports = (c['exports'] as List).cast<Map<String, dynamic>>();
  for (var i = 0; i < exports.length; i++) {
    final ctx = _hex(exports[i], 'ctx');
    final l = exports[i]['L'] as int;
    out['exp$i'] = bytesToHex(session.context.exportSecret(ctx, l));
    out['rexp$i'] = bytesToHex(receiver.exportSecret(ctx, l));
  }
  return out;
}

/// Draft PQ session (draft-ietf-hpke-pq on the revised single-stage
/// interface). Deterministic path: the vector's ikmR derives the receiver
/// key and ikmE is the encapsulation randomness; the AEAD messages and
/// exports must match the TS byte-for-byte, with a corrupted tag throwing.
Map<String, String> _draftSessionOp(Map<String, dynamic> c) {
  final params = DraftHpkeParams(
    kemId: c['kemId'] as int,
    kdfId: c['kdfId'] as int,
    aeadId: c['aead'] as int,
    mode: c['mode'] as int,
    info: c['info'] == null ? Uint8List(0) : _hex(c, 'info'),
    psk: c['psk'] == null ? null : _hex(c, 'psk'),
    pskId: c['pskId'] == null ? null : _hex(c, 'pskId'),
  );
  final kp = draftDeriveKeyPair(c['kemId'] as int, _hex(c, 'ikmR'));
  final pkRm = kp.publicKey;
  final skRm = kp.secretKey;
  final out = <String, String>{'pk': bytesToHex(pkRm), 'sk': bytesToHex(skRm)};

  final msgs = (c['msgs'] as List).cast<Map<String, dynamic>>();
  final exports = (c['exports'] as List).cast<Map<String, dynamic>>();
  // Deterministic path: randomness is always provided for the draft
  // sessions, so both twins seal identical encapsulations. Vector cases
  // seal to the vector pkRm; PSK cases seal to the ikmR-derived key.
  final sealPk = c['pkRm'] == null ? pkRm : _hex(c, 'pkRm');
  final senderSession =
      draftNewSenderContext(params, sealPk, _hex(c, 'randomness'));
  final receiver = draftNewReceiverContext(params, senderSession.enc, skRm);
  out['enc'] = bytesToHex(senderSession.enc);

  for (var i = 0; i < msgs.length; i++) {
    final m = msgs[i];
    final sealed = senderSession.context.seal(_hex(m, 'pt'), _hex(m, 'aad'));
    final ctLen = sealed.ciphertext.length + sealed.tag.length;
    final ctTag = Uint8List(ctLen)
      ..setRange(0, sealed.ciphertext.length, sealed.ciphertext)
      ..setRange(sealed.ciphertext.length, ctLen, sealed.tag);
    out['msg$i'] = bytesToHex(ctTag);
    var tag = sealed.tag;
    final corrupted = c['flip'] != null && c['flip'] == i;
    if (corrupted) {
      tag = Uint8List.fromList(tag);
      tag[0] = tag[0] ^ 0x01;
    }
    try {
      final opened = receiver.open(sealed.ciphertext, tag, _hex(m, 'aad'));
      if (corrupted) {
        throw StateError('corrupted message opened on the Dart side');
      }
      out['open$i'] = bytesToHex(opened);
    } catch (_) {
      if (!corrupted) rethrow;
      out['open$i'] = 'throws';
    }
  }

  for (var i = 0; i < exports.length; i++) {
    final x = exports[i];
    out['exp$i'] = bytesToHex(
        senderSession.context.exportSecret(_hex(x, 'ctx'), x['L'] as int));
    out['rexp$i'] =
        bytesToHex(receiver.exportSecret(_hex(x, 'ctx'), x['L'] as int));
  }
  return out;
}

/// KEM-DEM box deterministic artifact: draftHpkeSeal with the frozen box
/// suite + the case's fixed randomness must open through the box API, and
/// [packed] mode additionally round-trips the packed blob.
Map<String, String> _boxDeterministicOp(Map<String, dynamic> c,
    {required bool packed}) {
  final kp = hpkeBoxKeyPair(_hex(c, 'seed'));
  final pt = _hex(c, 'pt');
  final aad = _hex(c, 'aad');
  final det = draftHpkeSeal(
    DraftHpkeParams(
        kemId: hpkeBoxKemId,
        kdfId: hpkeBoxKdfId,
        aeadId: hpkeBoxAeadId,
        info: Uint8List(0)),
    kp.publicKey,
    pt,
    aad,
    _hex(c, 'randomness'),
  );
  if (!packed) {
    final opened =
        hpkeBoxOpen(det.enc, kp.secretKey, det.ciphertext, det.tag, aad);
    return {
      'enc': bytesToHex(det.enc),
      'ct': bytesToHex(det.ciphertext),
      'tag': bytesToHex(det.tag),
      'open': bytesToHex(opened),
    };
  }
  final blob = hpkeBoxPack(det);
  final unpacked = hpkeBoxUnpack(blob, kp.secretKey, aad);
  return {'blob': bytesToHex(blob), 'unpack': bytesToHex(unpacked)};
}

List<Uint8List> _chunks(Map<String, dynamic> c) =>
    (c['chunks'] as List).cast<String>().map(hexToBytes).toList();

Uint8List _sha2Stream(Sha2Base h, List<Uint8List> chunks) {
  for (final c in chunks) {
    h.update(c);
  }
  return h.digest();
}

Map<String, String> _kemOp(MlKem kem, Map<String, dynamic> c) {
  final kp = kem.keygen(_hex(c, 'seed'));
  final r = kem.encapsulate(kp.publicKey, _hex(c, 'm'));
  final decap = kem.decapsulate(r.cipherText, kp.secretKey);
  // Modified-ciphertext case: implicit rejection must agree cross-language.
  String krej = '';
  if (c['flip'] != null) {
    final bad = Uint8List.fromList(r.cipherText);
    final pos = c['flip'] as int;
    bad[pos] = bad[pos] ^ 0x01;
    krej = bytesToHex(kem.decapsulate(bad, kp.secretKey));
  }
  final out = {
    'ek': bytesToHex(kp.publicKey),
    'dk': bytesToHex(kp.secretKey),
    'c': bytesToHex(r.cipherText),
    'K': bytesToHex(r.sharedSecret),
    if (krej.isEmpty) 'Kdecap': bytesToHex(decap) else 'Krej': krej,
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

Map<String, String> _kemRejectOp(MlKem kem, Map<String, dynamic> c) {
  final kp = kem.keygen(_hex(c, 'seed'));
  final krej = bytesToHex(kem.decapsulate(_hex(c, 'ct'), kp.secretKey));
  wipe(kp.secretKey);
  return {'Krej': krej};
}

Map<String, String> _dsaOp(MlDsa dsa, Map<String, dynamic> c) {
  final kp = dsa.keygen(_hex(c, 'seed'));
  final ctx = c['ctx'] == null ? null : _hex(c, 'ctx');
  final rnd = c['rnd'] == null ? false : _hex(c, 'rnd');
  final msg = _hex(c, 'msg');
  final sig = dsa.sign(msg, kp.secretKey, context: ctx, extraEntropy: rnd);
  final ok = dsa.verify(sig, msg, kp.publicKey, context: ctx);
  // A flipped signature bit must verify false on both platforms.
  final badSig = Uint8List.fromList(sig);
  badSig[badSig.length ~/ 2] = badSig[badSig.length ~/ 2] ^ 0x01;
  final badOk = dsa.verify(badSig, msg, kp.publicKey, context: ctx);
  final out = {
    'pk': bytesToHex(kp.publicKey),
    'sk': bytesToHex(kp.secretKey),
    'sig': bytesToHex(sig),
    'ok': '$ok',
    'okBad': '$badOk',
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

Map<String, String> _slhOp(SlhDsa slh, Map<String, dynamic> c) {
  final kp = slh.keygen(_hex(c, 'seed'));
  final ctx = _hex(c, 'ctx');
  final msg = _hex(c, 'msg');
  final rnd = _hex(c, 'rnd');
  final sigHedged =
      slh.sign(msg, kp.secretKey, context: ctx, extraEntropy: rnd);
  final sig = slh.sign(msg, kp.secretKey, context: ctx, extraEntropy: false);
  final ok = slh.verify(sig, msg, kp.publicKey, context: ctx);
  // A flipped signature bit must verify false on both platforms.
  final badSig = Uint8List.fromList(sig);
  badSig[badSig.length ~/ 2] = badSig[badSig.length ~/ 2] ^ 0x01;
  final badOk = slh.verify(badSig, msg, kp.publicKey, context: ctx);
  final out = {
    'pk': bytesToHex(kp.publicKey),
    'sk': bytesToHex(kp.secretKey),
    'sig': bytesToHex(sig),
    'sigHedged': bytesToHex(sigHedged),
    'ok': '$ok',
    'okBad': '$badOk',
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

/// ML-DSA COSE_Key (RFC 9964 §7): whole encodings compared byte-for-byte,
/// decode-back fields pin the parser (seed carried verbatim, never expanded).
Map<String, String> _mlDsaCoseOp(MlDsa dsa, Map<String, dynamic> c) {
  final seed = _hex(c, 'seed');
  final kp = dsa.keygen(seed);
  final coseBuf = mlDsaToCoseKey(dsa, kp.publicKey, seed);
  final bare = mlDsaToCoseKey(dsa, kp.publicKey);
  final d1 = mlDsaFromCoseKey(dsa, coseBuf);
  final d2 = mlDsaFromCoseKey(dsa, bare);
  final out = {
    'cose': bytesToHex(coseBuf),
    'coseBare': bytesToHex(bare),
    'pubBack': bytesToHex(d1.publicKey),
    'seedBack': bytesToHex(d1.seed!),
    'pubBackBare': bytesToHex(d2.publicKey),
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

/// ML-DSA SPKI + PKCS#8 + PEM (RFC 9881 / RFC 7468): all three PKCS#8 forms
/// plus the optional [1] publicKey, decoded fields pinned cross-language.
Map<String, String> _mlDsaX509Op(MlDsa dsa, Map<String, dynamic> c) {
  final seed = _hex(c, 'seed');
  final kp = dsa.keygen(seed);
  final spki = mlDsaToSpki(dsa, kp.publicKey);
  final pkcs8Seed = mlDsaToPkcs8(dsa, seed: seed);
  final pkcs8Both = mlDsaToPkcs8(dsa,
      seed: seed,
      secretKey: kp.secretKey,
      opts: const Pkcs8Opts(form: Pkcs8Form.both));
  final pkcs8BothPk = mlDsaToPkcs8(dsa,
      seed: seed,
      secretKey: kp.secretKey,
      opts: const Pkcs8Opts(form: Pkcs8Form.both, includePublicKey: true));
  final dSeed = mlDsaFromPkcs8(dsa, pkcs8Seed);
  final dBoth = mlDsaFromPkcs8(dsa, pkcs8BothPk);
  final pem = pemEncode('PUBLIC KEY', spki);
  final out = {
    'spki': bytesToHex(spki),
    'spkiPub': bytesToHex(mlDsaFromSpki(dsa, spki)),
    'pemPub': pem,
    'pemPubBack': bytesToHex(mlDsaFromSpki(dsa, pemDecode(pem))),
    'pkcs8Seed': bytesToHex(pkcs8Seed),
    'pkcs8SeedPem': pemEncode('PRIVATE KEY', pkcs8Seed),
    'seedBack': bytesToHex(dSeed.seed!),
    'pkcs8Both': bytesToHex(pkcs8Both),
    'pkcs8BothPk': bytesToHex(pkcs8BothPk),
    'bothForm': dBoth.form.name,
    'bothSeed': bytesToHex(dBoth.seed!),
    'bothSk': bytesToHex(dBoth.expandedKey!),
    'bothPk': bytesToHex(dBoth.publicKey!),
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

/// ML-KEM SPKI + PKCS#8 (RFC 9935 / RFC 7468): seed / expanded / both forms
/// plus the optional [1] publicKey, decoded fields pinned cross-language.
Map<String, String> _mlKemX509Op(MlKem kem, Map<String, dynamic> c) {
  final seed = _hex(c, 'seed');
  final kp = kem.keygen(seed);
  final spki = mlKemToSpki(kem, kp.publicKey);
  final pkcs8Seed = mlKemToPkcs8(kem, seed: seed);
  final pkcs8Expanded = mlKemToPkcs8(kem,
      secretKey: kp.secretKey, opts: const Pkcs8Opts(form: Pkcs8Form.expanded));
  final pkcs8BothPk = mlKemToPkcs8(kem,
      seed: seed,
      secretKey: kp.secretKey,
      opts: const Pkcs8Opts(form: Pkcs8Form.both, includePublicKey: true));
  final dSeed = mlKemFromPkcs8(kem, pkcs8Seed);
  final dExp = mlKemFromPkcs8(kem, pkcs8Expanded);
  final dBoth = mlKemFromPkcs8(kem, pkcs8BothPk);
  final out = {
    'spki': bytesToHex(spki),
    'spkiPub': bytesToHex(mlKemFromSpki(kem, spki)),
    'pkcs8Seed': bytesToHex(pkcs8Seed),
    'seedBack': bytesToHex(dSeed.seed!),
    'pkcs8Expanded': bytesToHex(pkcs8Expanded),
    'expandedSk': bytesToHex(dExp.expandedKey!),
    'pkcs8BothPk': bytesToHex(pkcs8BothPk),
    'bothForm': dBoth.form.name,
    'bothSeed': bytesToHex(dBoth.seed!),
    'bothSk': bytesToHex(dBoth.expandedKey!),
    'bothPk': bytesToHex(dBoth.publicKey!),
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

Map<String, String> _xwingOp(Map<String, dynamic> c) {
  final kp = mlKem768X25519.keygen(_hex(c, 'seed'));
  final xw = mlKem768X25519;
  final r = xw.encapsulate(kp.publicKey, _hex(c, 'randomness'));
  final decap = xw.decapsulate(r.cipherText, kp.secretKey);
  // Tampered ML-KEM half: deterministic implicit rejection, cross-language.
  final bad = Uint8List.fromList(r.cipherText);
  bad[5] = bad[5] ^ 0x08;
  final rej = xw.decapsulate(bad, kp.secretKey);
  final out = {
    'pk': bytesToHex(kp.publicKey),
    'sk': bytesToHex(kp.secretKey),
    'ct': bytesToHex(r.cipherText),
    'ss': bytesToHex(r.sharedSecret),
    'ssDecap': bytesToHex(decap),
    'ssRej': bytesToHex(rej),
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

/// CG hybrid chain (MLKEM768-P256 / MLKEM1024-P384) — same shape as
/// [_xwingOp]; the tampered byte sits inside the ML-KEM half.
Map<String, String> _cgHybridOp(CgHybridKem kem, Map<String, dynamic> c) {
  final kp = kem.keygen(_hex(c, 'seed'));
  final r = kem.encapsulate(kp.publicKey, _hex(c, 'randomness'));
  final decap = kem.decapsulate(r.cipherText, kp.secretKey);
  final bad = Uint8List.fromList(r.cipherText);
  bad[5] = bad[5] ^ 0x08;
  final rej = kem.decapsulate(bad, kp.secretKey);
  final out = {
    'pk': bytesToHex(kp.publicKey),
    'sk': bytesToHex(kp.secretKey),
    'ct': bytesToHex(r.cipherText),
    'ss': bytesToHex(r.sharedSecret),
    'ssDecap': bytesToHex(decap),
    'ssRej': bytesToHex(rej),
  };
  wipe(kp.publicKey);
  wipe(kp.secretKey);
  return out;
}

/// CG hybrid implicit-rejection differential (fuzz oracle): the ciphertext
/// comes in with only its ML-KEM half tampered, so decapsulate must not
/// throw and must reject deterministically — identical to the TS value.
Map<String, String> _cgHybridRejectOp(CgHybridKem kem, Map<String, dynamic> c) {
  final kp = kem.keygen(_hex(c, 'seed'));
  final rej = bytesToHex(kem.decapsulate(_hex(c, 'ct'), kp.secretKey));
  wipe(kp.secretKey);
  return {'Krej': rej};
}

Map<String, String> _falconOp(Falcon falcon, Map<String, dynamic> c) {
  final Uint8List sk;
  final Uint8List pk;
  if (c['seed'] != null) {
    final kp = falcon.keygen(_hex(c, 'seed'));
    pk = kp.publicKey;
    sk = kp.secretKey;
  } else {
    sk = _hex(c, 'sk');
    pk = falcon.getPublicKey(sk);
  }
  final msg = _hex(c, 'msg');
  final rnd = _hex(c, 'rnd');
  final sigRnd = falcon.sign(msg, sk, extraEntropy: rnd);
  final sig = falcon.sign(msg, sk, extraEntropy: false);
  final ok = falcon.verify(sig, msg, pk);
  // A flipped signature bit must verify false on both platforms.
  final badSig = Uint8List.fromList(sig);
  badSig[badSig.length ~/ 2] = badSig[badSig.length ~/ 2] ^ 0x01;
  final badOk = falcon.verify(badSig, msg, pk);
  // Same-length garbage must fold to false (never throw) on both platforms.
  final garbage = Uint8List(sig.length)..fillRange(0, sig.length, 0xa5);
  final okGarbage = falcon.verify(garbage, msg, pk);
  final out = {
    'pk': bytesToHex(pk),
    'sk': bytesToHex(sk),
    'sig': bytesToHex(sig),
    'sigRnd': bytesToHex(sigRnd),
    'ok': '$ok',
    'okBad': '$badOk',
    'okGarbage': '$okGarbage',
  };
  wipe(pk);
  wipe(sk);
  return out;
}
