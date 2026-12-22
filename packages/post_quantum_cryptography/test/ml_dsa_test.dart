// ML-DSA (FIPS 204) test gates (mirrors packages/post-quantum/test/ml-dsa.test.ts):
//   1. NIST ACVP vectors: keyGen (75), sigGen (135: deterministic byte-exact,
//      hedged byte-exact via the vector's `rnd`), sigVer (90, incl. the
//      adversarial failures); internal-interface cases exercise the raw
//      (unformatted) message path;
//   2. roundtrips with fresh entropy + getPublicKey re-derivation;
//   3. adversarial: flipped sig/msg/context/pk -> verify false; malformed
//      signature lengths -> false (never throw); wrong lengths throw;
//   4. determinism: extraEntropy:false -> byte-identical signatures; hedged
//      default -> differs per call yet verifies; fixed extraEntropy ->
//      identical signatures.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/acvp');
final vectorsExist =
    File('${vectorsDir.path}/ml-dsa-keygen.json').existsSync() &&
        File('${vectorsDir.path}/ml-dsa-siggen.json').existsSync() &&
        File('${vectorsDir.path}/ml-dsa-sigver.json').existsSync();
// Set by scripts/fetch-vectors.mjs --full (weekly sweep): exact-trim count
// pins below hold as floors instead.
final fullSweep = File('${vectorsDir.path}/.full-sweep').existsSync();

final dsaSet = <String, MlDsa>{
  'ML-DSA-44': mlDsa44,
  'ML-DSA-65': mlDsa65,
  'ML-DSA-87': mlDsa87,
};
final registryNames = <String, String>{
  'ML-DSA-44': 'ml-dsa44',
  'ML-DSA-65': 'ml-dsa65',
  'ML-DSA-87': 'ml-dsa87',
};

List<Map<String, dynamic>> loadCases(String file) {
  final body = File('${vectorsDir.path}/$file').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

/// `extraEntropy` comes from the vector as a hex string, or null for
/// deterministic cases (which map to `false`).
Object? entropyOf(Map<String, dynamic> c) =>
    c['rnd'] == null ? false : hexToBytes(c['rnd'] as String);

void main() {
  group('ML-DSA ACVP vectors', () {
    test('vector files exist', () {
      expect(vectorsExist, true,
          reason: 'run scripts/fetch-vectors.mjs at the repo root');
    },
        skip: vectorsExist
            ? null
            : 'vectors missing: run scripts/fetch-vectors.mjs');

    test('keyGen: seed -> (pk, sk) matches ACVP for all 75 cases', () {
      final cases = loadCases('ml-dsa-keygen.json');
      for (final c in cases) {
        final dsa = dsaSet[c['set'] as String]!;
        final kp = dsa.keygen(hexToBytes(c['seed'] as String));
        expect(bytesToHex(kp.publicKey), equals(c['pk']),
            reason: '${c['set']} pk');
        expect(bytesToHex(kp.secretKey), equals(c['sk']),
            reason: '${c['set']} sk');
        expect(bytesToHex(dsa.getPublicKey(kp.secretKey)), equals(c['pk']),
            reason: '${c['set']} gpk');
      }
    },
        skip: vectorsExist ? null : 'vectors missing',
        timeout: const Timeout(Duration(minutes: 5)));

    test(
        'sigGen: 135 cases byte-exact (det + hedged via rnd; internal + external)',
        () {
      final cases = loadCases('ml-dsa-siggen.json');
      var internalCount = 0;
      var hedgedCount = 0;
      for (final c in cases) {
        final dsa = dsaSet[c['set'] as String]!;
        final sk = hexToBytes(c['sk'] as String);
        final rnd = entropyOf(c);
        final sig = (c['raw'] as bool)
            ? dsa.signInternal(hexToBytes(c['msg'] as String), sk,
                extraEntropy: rnd)
            : dsa.sign(hexToBytes(c['msg'] as String), sk,
                extraEntropy: rnd, context: hexToBytes(c['ctx'] as String));
        expect(bytesToHex(sig), equals(c['sig']),
            reason: '${c['set']} det=${c['det']} raw=${c['raw']}');
        if (c['raw'] as bool) internalCount++;
        if (!(c['det'] as bool)) hedgedCount++;
      }
      // Trim kept one hedged group per set: never silently skip the hedged
      // path. (A --full sweep keeps every hedged group — pins hold as floors.)
      if (fullSweep) {
        expect(hedgedCount, greaterThanOrEqualTo(45));
        expect(internalCount, greaterThanOrEqualTo(45));
      } else {
        expect(hedgedCount, 45,
            reason: 'one hedged group per set = 15 tests x 3');
        expect(internalCount, 45);
      }
    },
        skip: vectorsExist ? null : 'vectors missing',
        timeout: const Timeout(Duration(minutes: 5)));

    test('sigVer: 90 cases incl. adversarial failures pass=false', () {
      final cases = loadCases('ml-dsa-sigver.json');
      var passed = 0;
      var failed = 0;
      for (final c in cases) {
        final dsa = dsaSet[c['set'] as String]!;
        final valid = (c['raw'] as bool)
            ? dsa.verifyInternal(hexToBytes(c['sig'] as String),
                hexToBytes(c['msg'] as String), hexToBytes(c['pk'] as String))
            : dsa.verify(hexToBytes(c['sig'] as String),
                hexToBytes(c['msg'] as String), hexToBytes(c['pk'] as String),
                context: hexToBytes(c['ctx'] as String));
        expect(valid, equals(c['pass']), reason: '${c['set']} raw=${c['raw']}');
        valid ? passed++ : failed++;
      }
      expect(passed, 18, reason: '6 valid per set');
      expect(failed, 72, reason: '24 adversarial per set');
    },
        skip: vectorsExist ? null : 'vectors missing',
        timeout: const Timeout(Duration(minutes: 5)));
  });

  group('ML-DSA roundtrips and lengths', () {
    for (final entry in dsaSet.entries) {
      final setName = entry.key;
      final dsa = entry.value;
      final row =
          algorithms.firstWhere((a) => a.name == registryNames[setName]);
      test(
          '$setName: 25 roundtrips, lengths match registry (pk=${row.publicKeyLength})',
          () {
        expect(dsa.publicKeyLength, row.publicKeyLength, reason: 'registry pk');
        expect(dsa.secretKeyLength, row.secretKeyLength, reason: 'registry sk');
        expect(dsa.signatureLength, row.signatureLength,
            reason: 'registry sig');
        for (var i = 0; i < 25; i++) {
          final kp = dsa.keygen();
          expect(kp.publicKey.length, dsa.publicKeyLength, reason: 'pk');
          expect(kp.secretKey.length, dsa.secretKeyLength, reason: 'sk');
          final msg = randomBytes(1 + (i % 512));
          final sig = dsa.sign(msg, kp.secretKey);
          expect(sig.length, dsa.signatureLength, reason: 'sig');
          expect(dsa.verify(sig, msg, kp.publicKey), isTrue,
              reason: 'roundtrip #$i');
        }
      }, timeout: const Timeout(Duration(minutes: 5)));
    }
  });

  group('ML-DSA determinism', () {
    test(
        'extraEntropy:false -> identical sigs; hedged default -> differs but verifies',
        () {
      for (final dsa in dsaSet.values) {
        final kp = dsa.keygen(randomBytes(32));
        final msg = randomBytes(100);
        final a = dsa.sign(msg, kp.secretKey, extraEntropy: false);
        final b = dsa.sign(msg, kp.secretKey, extraEntropy: false);
        expect(bytesToHex(a), equals(bytesToHex(b)), reason: 'deterministic');
        final x = dsa.sign(msg, kp.secretKey); // hedged
        final y = dsa.sign(msg, kp.secretKey);
        expect(bytesToHex(x), isNot(equals(bytesToHex(y))),
            reason: 'hedged differs');
        expect(dsa.verify(x, msg, kp.publicKey), isTrue);
        expect(dsa.verify(y, msg, kp.publicKey), isTrue);
        // Fixed extra entropy: identical across calls.
        final rnd = randomBytes(32);
        final p = dsa.sign(msg, kp.secretKey, extraEntropy: rnd);
        final q = dsa.sign(msg, kp.secretKey, extraEntropy: rnd);
        expect(bytesToHex(p), equals(bytesToHex(q)));
      }
    }, timeout: const Timeout(Duration(minutes: 5)));
  });

  group('ML-DSA adversarial', () {
    final dsa = mlDsa65;

    test('flipped signature bytes -> verify false (never throws)', () {
      final kp = dsa.keygen();
      final msg = randomBytes(64);
      final sig = dsa.sign(msg, kp.secretKey);
      for (final pos in [0, 1, 100, dsa.signatureLength - 1]) {
        final bad = Uint8List.fromList(sig);
        bad[pos] = bad[pos] ^ 0x01;
        expect(dsa.verify(bad, msg, kp.publicKey), isFalse,
            reason: 'flip@$pos');
      }
    });

    test('flipped msg / context / pk -> verify false', () {
      final kp = dsa.keygen();
      final msg = randomBytes(64);
      final ctx = Uint8List.fromList([1, 2, 3]);
      final sig = dsa.sign(msg, kp.secretKey, context: ctx);
      expect(dsa.verify(sig, msg, kp.publicKey, context: ctx), isTrue);
      final badMsg = Uint8List.fromList(msg);
      badMsg[0] = badMsg[0] ^ 0x01;
      expect(dsa.verify(sig, badMsg, kp.publicKey, context: ctx), isFalse);
      final badCtx = Uint8List.fromList([1, 2, 4]);
      expect(dsa.verify(sig, msg, kp.publicKey, context: badCtx), isFalse);
      expect(dsa.verify(sig, msg, kp.publicKey), isFalse,
          reason: 'context omission');
      final badPk = Uint8List.fromList(kp.publicKey);
      badPk[100] = badPk[100] ^ 0x01;
      expect(dsa.verify(sig, msg, badPk, context: ctx), isFalse);
    });

    test('malformed signature lengths -> verify false (never throws)', () {
      final kp = dsa.keygen();
      final msg = randomBytes(32);
      final sig = dsa.sign(msg, kp.secretKey);
      expect(dsa.verify(sig.sublist(0, sig.length - 1), msg, kp.publicKey),
          isFalse);
      expect(dsa.verify(Uint8List(0), msg, kp.publicKey), isFalse);
      // malformed KEY lengths throw; malformed sigs return false
      expect(
          () => dsa.verify(
              sig, msg, kp.publicKey.sublist(0, dsa.publicKeyLength - 1)),
          throwsArgumentError);
      // Malformed hint structure (all-0xff) -> false, no throw.
      final bad = Uint8List.fromList(sig);
      for (var i = 0; i < bad.length; i++) {
        bad[i] = 0xff;
      }
      expect(dsa.verify(bad, msg, kp.publicKey), isFalse);
    });

    test('wrong keygen seed length throws; bad entropy / context throws', () {
      final kp = dsa.keygen();
      expect(() => dsa.keygen(Uint8List(31)), throwsArgumentError);
      expect(() => dsa.keygen(Uint8List(33)), throwsArgumentError);
      expect(
          () => dsa.sign(Uint8List(1), kp.secretKey, context: Uint8List(256)),
          throwsA(isA<RangeError>()
              .having((e) => e.message, 'message', contains('context'))));
      expect(
          () =>
              dsa.sign(Uint8List(1), kp.secretKey, extraEntropy: Uint8List(31)),
          throwsArgumentError);
      expect(() => dsa.sign(Uint8List(1), kp.secretKey, extraEntropy: true),
          throwsArgumentError);
      // Malformed secret key (corrupted s1 coefficient outside ETA range) throws.
      final badSk = Uint8List.fromList(kp.secretKey);
      final s1Start = 32 + 32 + 64;
      badSk[s1Start] = 0xff;
      badSk[s1Start + 1] = 0xff;
      badSk[s1Start + 2] = 0xff;
      expect(() => dsa.sign(randomBytes(10), badSk), throwsArgumentError);
    });
  });
}
