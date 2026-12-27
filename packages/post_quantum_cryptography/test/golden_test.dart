// Cross-language golden pins (mirrors packages/post-quantum/test/
// golden.test.ts): both twins assert byte equality against the SAME committed
// fixture (vectors/cross-language/golden-v0.6.0.json), so they stay pinned
// together even if a toolchain breaks. The canary proves the comparison
// detects a corrupted value (the harness can fail).

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

import 'drbg.dart';

final goldenFile = File('../../vectors/cross-language/golden-v0.6.0.json');
final goldenExists = goldenFile.existsSync();

final kems = {
  'ML-KEM-512': mlKem512,
  'ML-KEM-768': mlKem768,
  'ML-KEM-1024': mlKem1024,
};
final dsas = {
  'ML-DSA-44': mlDsa44,
  'ML-DSA-65': mlDsa65,
  'ML-DSA-87': mlDsa87,
};
final slhs = {
  'SLH-DSA-SHA2-128f': slhDsaSha2_128f,
  'SLH-DSA-SHAKE-128f': slhDsaShake_128f,
};
final falcons = {
  'falcon-512': falcon512,
  'falcon-1024': falcon1024,
  'falcon-padded-512': falcon512Padded,
  'falcon-padded-1024': falcon1024Padded,
};
final cgHybrids = {
  'mlkem768-p256': mlKem768P256,
  'mlkem1024-p384': mlKem1024P384,
};

List<Map<String, dynamic>> loadCases() {
  final doc = jsonDecode(goldenFile.readAsStringSync()) as Map<String, dynamic>;
  return (doc['cases'] as List).cast<Map<String, dynamic>>();
}

/// Recomputes a golden case's outputs with the Dart twin; the returned field
/// names must match the fixture exactly.
Map<String, String> computeCase(Map<String, dynamic> c) {
  final input = c['in'] as Map<String, dynamic>;
  switch (c['algo'] as String) {
    case 'ml-kem-chain':
      final kem = kems[input['set'] as String]!;
      final kp = kem.keygen(hexToBytes(input['seed'] as String));
      final r = kem.encapsulate(kp.publicKey, hexToBytes(input['m'] as String));
      final bad = Uint8List.fromList(r.cipherText);
      bad[100] = bad[100] ^ 0x40;
      return {
        'ek': bytesToHex(kp.publicKey),
        'dk': bytesToHex(kp.secretKey),
        'c': bytesToHex(r.cipherText),
        'K': bytesToHex(r.sharedSecret),
        'Kdecap': bytesToHex(kem.decapsulate(r.cipherText, kp.secretKey)),
        'Krej': bytesToHex(kem.decapsulate(bad, kp.secretKey)),
      };
    case 'ml-dsa-chain':
      final dsa = dsas[input['set'] as String]!;
      final msg = hexToBytes(input['msg'] as String);
      final ctx = hexToBytes(input['ctx'] as String);
      final rnd = hexToBytes(input['rnd'] as String);
      final kp = dsa.keygen(hexToBytes(input['seed'] as String));
      final sigDet =
          dsa.sign(msg, kp.secretKey, context: ctx, extraEntropy: false);
      final sigRnd =
          dsa.sign(msg, kp.secretKey, context: ctx, extraEntropy: rnd);
      return {
        'pk': bytesToHex(kp.publicKey),
        'sk': bytesToHex(kp.secretKey),
        'sigDet': bytesToHex(sigDet),
        'sigRnd': bytesToHex(sigRnd),
        'okDet': '${dsa.verify(sigDet, msg, kp.publicKey, context: ctx)}',
        'okRnd': '${dsa.verify(sigRnd, msg, kp.publicKey, context: ctx)}',
      };
    case 'x25519-agreement':
      final skA = hexToBytes(input['skA'] as String);
      final skB = hexToBytes(input['skB'] as String);
      final pkA = X25519.getPublicKey(skA);
      final pkB = X25519.getPublicKey(skB);
      return {
        'pkA': bytesToHex(pkA),
        'pkB': bytesToHex(pkB),
        'ssAB': bytesToHex(X25519.getSharedSecret(skA, pkB)),
        'ssBA': bytesToHex(X25519.getSharedSecret(skB, pkA)),
      };
    case 'xwing-chain':
      final kem = mlKem768X25519;
      final kp = kem.keygen(hexToBytes(input['seed'] as String));
      final r = kem.encapsulate(
          kp.publicKey, hexToBytes(input['randomness'] as String));
      final bad = Uint8List.fromList(r.cipherText);
      bad[5] = bad[5] ^ 0x08;
      return {
        'pk': bytesToHex(kp.publicKey),
        'sk': bytesToHex(kp.secretKey),
        'ct': bytesToHex(r.cipherText),
        'ss': bytesToHex(r.sharedSecret),
        'ssDecap': bytesToHex(kem.decapsulate(r.cipherText, kp.secretKey)),
        'ssRej': bytesToHex(kem.decapsulate(bad, kp.secretKey)),
      };
    case 'cg-hybrid-chain':
      final kem = cgHybrids[input['set'] as String]!;
      final kp = kem.keygen(hexToBytes(input['seed'] as String));
      final r = kem.encapsulate(
          kp.publicKey, hexToBytes(input['randomness'] as String));
      final bad = Uint8List.fromList(r.cipherText);
      bad[5] = bad[5] ^ 0x08;
      return {
        'pk': bytesToHex(kp.publicKey),
        'sk': bytesToHex(kp.secretKey),
        'ct': bytesToHex(r.cipherText),
        'ss': bytesToHex(r.sharedSecret),
        'ssDecap': bytesToHex(kem.decapsulate(r.cipherText, kp.secretKey)),
        'ssRej': bytesToHex(kem.decapsulate(bad, kp.secretKey)),
      };
    case 'slh-dsa-chain':
      final slh = slhs[input['set'] as String]!;
      final msg = hexToBytes(input['msg'] as String);
      final ctx = hexToBytes(input['ctx'] as String);
      final rnd = hexToBytes(input['rnd'] as String);
      final kp = slh.keygen(hexToBytes(input['seed'] as String));
      final sigDet =
          slh.sign(msg, kp.secretKey, context: ctx, extraEntropy: false);
      final sigRnd =
          slh.sign(msg, kp.secretKey, context: ctx, extraEntropy: rnd);
      return {
        'pk': bytesToHex(kp.publicKey),
        'sk': bytesToHex(kp.secretKey),
        'sigDet': bytesToHex(sigDet),
        'sigRnd': bytesToHex(sigRnd),
        'okDet': '${slh.verify(sigDet, msg, kp.publicKey, context: ctx)}',
        'okRnd': '${slh.verify(sigRnd, msg, kp.publicKey, context: ctx)}',
      };
    case 'falcon-chain':
      final falcon = falcons[input['set'] as String]!;
      // Keys: DRBG(seed) → keygen, mirroring the round-3 KAT protocol —
      // byte-identical to the fixture's KAT-sourced pk/sk.
      final realSeed = aes256CtrDrbg(hexToBytes(input['seed'] as String))(48);
      final kp = falcon.keygen(realSeed);
      final msg = hexToBytes(input['msg'] as String);
      // The gen script's random hook draws (i * 7 + 0xca) & 0xff per byte;
      // this must match on both sides — any divergence fails the pin loudly.
      Uint8List rndHook(int n) {
        final out = Uint8List(n);
        for (var i = 0; i < n; i++) {
          out[i] = (i * 7 + 0xca) & 0xff;
        }
        return out;
      }

      final sigDet = falcon.sign(msg, kp.secretKey, extraEntropy: false);
      final sigRnd = falcon.sign(msg, kp.secretKey, random: rndHook);
      return {
        'pk': bytesToHex(kp.publicKey),
        'sk': bytesToHex(kp.secretKey),
        'sigDet': bytesToHex(sigDet),
        'sigRnd': bytesToHex(sigRnd),
        'okDet': '${falcon.verify(sigDet, msg, kp.publicKey)}',
        'okRnd': '${falcon.verify(sigRnd, msg, kp.publicKey)}',
      };
    case 'ml-dsa-cose-key':
      final dsaCose = dsas[input['set'] as String]!;
      final cosePub = hexToBytes(input['pub'] as String);
      final coseSeed = hexToBytes(input['seed'] as String);
      final coseBuf = mlDsaToCoseKey(dsaCose, cosePub, coseSeed);
      final coseBare = mlDsaToCoseKey(dsaCose, cosePub);
      final d1 = mlDsaFromCoseKey(dsaCose, coseBuf);
      final d2 = mlDsaFromCoseKey(dsaCose, coseBare);
      return {
        'cose': bytesToHex(coseBuf),
        'coseBare': bytesToHex(coseBare),
        'pubBack': bytesToHex(d1.publicKey),
        'seedBack': bytesToHex(d1.seed!),
        'pubBackBare': bytesToHex(d2.publicKey),
      };
    case 'ml-dsa-x509':
      final dsaX = dsas[input['set'] as String]!;
      final xPub = hexToBytes(input['pub'] as String);
      final xSeed = hexToBytes(input['seed'] as String);
      final kp = dsaX.keygen(xSeed);
      final spki = mlDsaToSpki(dsaX, xPub);
      final pkcs8Seed = mlDsaToPkcs8(dsaX, seed: xSeed);
      final pkcs8Both = mlDsaToPkcs8(dsaX,
          seed: xSeed,
          secretKey: kp.secretKey,
          opts: const Pkcs8Opts(form: Pkcs8Form.both));
      final pkcs8BothPk = mlDsaToPkcs8(dsaX,
          seed: xSeed,
          secretKey: kp.secretKey,
          opts: const Pkcs8Opts(form: Pkcs8Form.both, includePublicKey: true));
      final dBoth = mlDsaFromPkcs8(dsaX, pkcs8Both);
      final dBothPk = mlDsaFromPkcs8(dsaX, pkcs8BothPk);
      final dRfc =
          mlDsaFromPkcs8(dsaX, hexToBytes(input['rfcPkcs8'] as String));
      return {
        'spki': bytesToHex(spki),
        'spkiPub': bytesToHex(
            mlDsaFromSpki(dsaX, hexToBytes(input['rfcSpki'] as String))),
        'pkcs8Seed': bytesToHex(pkcs8Seed),
        'rfcPkcs8SeedBack': bytesToHex(dRfc.seed!),
        'pkcs8SeedPem': pemEncode('PRIVATE KEY', pkcs8Seed),
        'pkcs8Both': bytesToHex(pkcs8Both),
        'pkcs8BothPk': bytesToHex(pkcs8BothPk),
        'bothForm': dBoth.form.name,
        'bothSeed': bytesToHex(dBoth.seed!),
        'bothSk': bytesToHex(dBoth.expandedKey!),
        'bothPk': bytesToHex(dBothPk.publicKey!),
      };
    case 'ml-kem-x509':
      final kemX = kems[input['set'] as String]!;
      final kPub = hexToBytes(input['pub'] as String);
      final kSeed = hexToBytes(input['seed'] as String);
      final kkp = kemX.keygen(kSeed);
      final kSpki = mlKemToSpki(kemX, kPub);
      final kPkcs8Seed = mlKemToPkcs8(kemX, seed: kSeed);
      final kPkcs8Expanded = mlKemToPkcs8(kemX,
          secretKey: kkp.secretKey,
          opts: const Pkcs8Opts(form: Pkcs8Form.expanded));
      final kdRfc =
          mlKemFromPkcs8(kemX, hexToBytes(input['rfcPkcs8'] as String));
      return {
        'spki': bytesToHex(kSpki),
        'spkiPub': bytesToHex(
            mlKemFromSpki(kemX, hexToBytes(input['rfcSpki'] as String))),
        'pkcs8Seed': bytesToHex(kPkcs8Seed),
        'rfcPkcs8SeedBack': bytesToHex(kdRfc.seed!),
        'pkcs8SeedPem': pemEncode('PRIVATE KEY', kPkcs8Seed),
        'pkcs8Expanded': bytesToHex(kPkcs8Expanded),
        'expandedSk':
            bytesToHex(mlKemFromPkcs8(kemX, kPkcs8Expanded).expandedKey!),
      };
    case 'hash-stream':
      final chunks =
          (input['chunks'] as List).cast<String>().map(hexToBytes).toList();
      return {
        'sha3_256': bytesToHex(sha3_256(chunks)),
        'shake256_64': bytesToHex(shake256(chunks, 64)),
        'sha256': bytesToHex(sha256(chunks)),
        'sha512': bytesToHex(sha512(chunks)),
      };
    case 'hmac-longkey':
      final key = hexToBytes(input['key'] as String);
      final msg = hexToBytes(input['msg'] as String);
      return {
        'hmacSha256': bytesToHex(hmac(sha256Hash, key, [msg])),
        'hmacSha512': bytesToHex(hmac(sha512Hash, key, [msg])),
      };
    case 'hkdf-sha256':
      final salt = hexToBytes(input['salt'] as String);
      final ikm = hexToBytes(input['ikm'] as String);
      final prk = hkdfExtract(sha256Hash, salt, ikm);
      final okm = hkdfExpand(sha256Hash, prk,
          hexToBytes(input['info'] as String), input['len'] as int);
      return {'prk': bytesToHex(prk), 'okm': bytesToHex(okm)};
    case 'aead-seal':
      final sealKey = hexToBytes(input['key'] as String);
      final sealNonce = hexToBytes(input['nonce'] as String);
      final sealPt = hexToBytes(input['pt'] as String);
      final sealAad = hexToBytes(input['aad'] as String);
      final r = input['kind'] == 'aes-256-gcm'
          ? aesGcmSeal(sealKey, sealNonce, sealPt, sealAad)
          : chacha20poly1305Seal(sealKey, sealNonce, sealPt, sealAad);
      return {'ct': bytesToHex(r.ciphertext), 'tag': bytesToHex(r.tag)};
    case 'poly1305':
      return {
        'tag': bytesToHex(poly1305(hexToBytes(input['key'] as String),
            hexToBytes(input['msg'] as String))),
      };
    case 'derive-keypair':
      final kp = deriveKeyPair(hexToBytes(input['ikm'] as String));
      return {'sk': bytesToHex(kp.secretKey), 'pk': bytesToHex(kp.publicKey)};
    case 'draft-derive-keypair':
      final dkp = draftDeriveKeyPair(
          input['kemId'] as int, hexToBytes(input['ikm'] as String));
      return {'sk': bytesToHex(dkp.secretKey), 'pk': bytesToHex(dkp.publicKey)};
    case 'hpke-session':
      return _computeHpkeSession(input);
    case 'draft-session':
      return _computeDraftSession(input);
    case 'box-seal':
    case 'box-pack':
      return _computeBoxCase(c['algo'] as String, input);
    default:
      throw StateError('unknown algo ${c['algo']}');
  }
}

/// RFC 9180 session recompute: enc, ct||tag per message, per-message opens
/// ('ok'/'throws' when the case's flip index fires), exports from both sides.
Map<String, String> _computeHpkeSession(Map<String, dynamic> input) {
  final senderParams = HpkeParams(
    kemId: kemDhX25519,
    kdfId: kdfHkdfSha256,
    aeadId: input['aead'] as int,
    mode: input['mode'] as int,
    info: hexToBytes(input['info'] as String),
    psk: input['psk'] == null ? null : hexToBytes(input['psk'] as String),
    pskId: input['pskId'] == null ? null : hexToBytes(input['pskId'] as String),
    skSm: input['skSm'] == null ? null : hexToBytes(input['skSm'] as String),
  );
  final session = newSenderContext(
      senderParams,
      X25519.getPublicKey(hexToBytes(input['skRm'] as String)),
      hexToBytes(input['skEm'] as String));
  final out = <String, String>{'enc': bytesToHex(session.enc)};
  final msgs = (input['msgs'] as List).cast<Map<String, dynamic>>();
  final sealedMsgs = msgs
      .map((m) => session.context
          .seal(hexToBytes(m['pt'] as String), hexToBytes(m['aad'] as String)))
      .toList();
  for (var i = 0; i < sealedMsgs.length; i++) {
    final sealed = sealedMsgs[i];
    final ctLen = sealed.ciphertext.length;
    final combined = Uint8List(ctLen + sealed.tag.length)
      ..setRange(0, ctLen, sealed.ciphertext)
      ..setRange(ctLen, ctLen + sealed.tag.length, sealed.tag);
    out['msg$i'] = bytesToHex(combined);
  }
  final receiver = newReceiverContext(
      senderParams,
      session.enc,
      hexToBytes(input['skRm'] as String),
      input['skSm'] == null
          ? null
          : X25519.getPublicKey(hexToBytes(input['skSm'] as String)));
  for (var i = 0; i < sealedMsgs.length; i++) {
    final sealed = sealedMsgs[i];
    var tag = sealed.tag;
    var corrupted = false;
    final flip = input['flip'] as int?;
    if (flip != null && flip == i) {
      tag = Uint8List.fromList(tag);
      tag[0] = tag[0] ^ 0x01;
      corrupted = true;
    }
    try {
      receiver.open(
          sealed.ciphertext, tag, hexToBytes(msgs[i]['aad'] as String));
      if (corrupted) {
        throw StateError('corrupted message opened on the Dart side');
      }
      out['open$i'] = 'ok';
    } on ArgumentError {
      if (!corrupted) rethrow;
      out['open$i'] = 'throws';
    }
  }
  final exports = (input['exports'] as List).cast<Map<String, dynamic>>();
  for (var i = 0; i < exports.length; i++) {
    final ctx = hexToBytes(exports[i]['ctx'] as String);
    final l = exports[i]['L'] as int;
    out['exp$i'] = bytesToHex(session.context.exportSecret(ctx, l));
    out['rexp$i'] = bytesToHex(receiver.exportSecret(ctx, l));
  }
  return out;
}

/// Draft PQ session recompute (deterministic: randomness travels in the case).
Map<String, String> _computeDraftSession(Map<String, dynamic> input) {
  final params = DraftHpkeParams(
    kemId: input['kemId'] as int,
    kdfId: input['kdfId'] as int,
    aeadId: input['aead'] as int,
    mode: input['mode'] as int,
    info: hexToBytes(input['info'] as String),
  );
  final dkp = draftDeriveKeyPair(
      input['kemId'] as int, hexToBytes(input['ikmR'] as String));
  final sender = draftNewSenderContext(
      params, dkp.publicKey, hexToBytes(input['randomness'] as String));
  final receiver = draftNewReceiverContext(params, sender.enc, dkp.secretKey);
  final out = <String, String>{
    'pk': bytesToHex(dkp.publicKey),
    'sk': bytesToHex(dkp.secretKey),
    'enc': bytesToHex(sender.enc),
  };
  final msgs = (input['msgs'] as List).cast<Map<String, dynamic>>();
  final sealedMsgs = msgs
      .map((m) => sender.context
          .seal(hexToBytes(m['pt'] as String), hexToBytes(m['aad'] as String)))
      .toList();
  for (var i = 0; i < sealedMsgs.length; i++) {
    final sealed = sealedMsgs[i];
    final ctLen = sealed.ciphertext.length;
    final combined = Uint8List(ctLen + sealed.tag.length)
      ..setRange(0, ctLen, sealed.ciphertext)
      ..setRange(ctLen, ctLen + sealed.tag.length, sealed.tag);
    out['msg$i'] = bytesToHex(combined);
  }
  for (var i = 0; i < sealedMsgs.length; i++) {
    final sealed = sealedMsgs[i];
    var tag = sealed.tag;
    final corrupted = input['flip'] == i;
    if (corrupted) {
      tag = Uint8List.fromList(tag);
      tag[0] = tag[0] ^ 0x01;
    }
    try {
      final opened = receiver.open(
          sealed.ciphertext, tag, hexToBytes(msgs[i]['aad'] as String));
      if (corrupted) {
        throw StateError('corrupted message opened on the Dart side');
      }
      out['open$i'] = bytesToHex(opened);
    } catch (_) {
      if (!corrupted) rethrow;
      out['open$i'] = 'throws';
    }
  }
  final exports = (input['exports'] as List).cast<Map<String, dynamic>>();
  for (var i = 0; i < exports.length; i++) {
    final ctx = hexToBytes(exports[i]['ctx'] as String);
    final l = exports[i]['L'] as int;
    out['exp$i'] = bytesToHex(sender.context.exportSecret(ctx, l));
    out['rexp$i'] = bytesToHex(receiver.exportSecret(ctx, l));
  }
  return out;
}

/// KEM-DEM box recompute: the deterministic draft artifact and its opens.
Map<String, String> _computeBoxCase(String algo, Map<String, dynamic> input) {
  final kp = hpkeBoxKeyPair(hexToBytes(input['seed'] as String));
  final sender = draftNewSenderContext(
    DraftHpkeParams(
        kemId: hpkeBoxKemId,
        kdfId: hpkeBoxKdfId,
        aeadId: hpkeBoxAeadId,
        info: Uint8List(0)),
    kp.publicKey,
    hexToBytes(input['randomness'] as String),
  );
  final sealed = sender.context.seal(
      hexToBytes(input['pt'] as String), hexToBytes(input['aad'] as String));
  if (algo == 'box-seal') {
    final opened = hpkeBoxOpen(sender.enc, kp.secretKey, sealed.ciphertext,
        sealed.tag, hexToBytes(input['aad'] as String));
    return {
      'sk': bytesToHex(kp.secretKey),
      'pk': bytesToHex(kp.publicKey),
      'enc': bytesToHex(sender.enc),
      'ct': bytesToHex(sealed.ciphertext),
      'tag': bytesToHex(sealed.tag),
      'open': bytesToHex(opened),
    };
  }
  final blob = hpkeBoxPack(
      (enc: sender.enc, ciphertext: sealed.ciphertext, tag: sealed.tag));
  return {
    'blob': bytesToHex(blob),
    'unpack': bytesToHex(
        hpkeBoxUnpack(blob, kp.secretKey, hexToBytes(input['aad'] as String))),
  };
}

void main() {
  group(
    'cross-language golden pins (Dart side)',
    () {
      test('golden fixture exists', () {
        expect(
          goldenExists,
          isTrue,
          reason: 'commit vectors/cross-language/golden-v0.6.0.json '
              '(scripts/gen-golden.mjs)',
        );
      });

      test('every case recomputes byte-exact', () {
        for (final c in loadCases()) {
          final got = computeCase(c);
          (c['out'] as Map<String, dynamic>).forEach((field, want) {
            expect(
              got[field],
              want,
              reason: '${c['name']}.$field',
            );
          });
        }
      });

      test('canary: a corrupted golden value must be detected', () {
        final c = loadCases().firstWhere((x) => x['name'] == 'xwing-chain');
        final got = computeCase(c);
        // Flip one bit of the expected value: the comparison must diverge.
        final corruptedBytes =
            hexToBytes((c['out'] as Map<String, dynamic>)['ss'] as String);
        corruptedBytes[0] = corruptedBytes[0] ^ 0x01;
        expect(got['ss'], isNot(bytesToHex(corruptedBytes)),
            reason: 'canary: comparison detects corruption');
      });
    },
    skip: goldenExists ? null : 'golden fixture missing',
  );
}
