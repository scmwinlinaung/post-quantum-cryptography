// SLH-DSA (FIPS 205) test gates (mirrors packages/post-quantum/test/slh-dsa.test.ts):
//   1. NIST ACVP vectors across all 12 variants: keyGen (120, seed -> sk/pk),
//      sigGen (84: deterministic byte-exact, hedged byte-exact via the
//      vector's additionalRandomness; internal raw-message + external context
//      paths), sigVer (60, incl. the adversarial failures);
//   2. roundtrips with fresh entropy (scaled by variant class: s-variants
//      sign in seconds-minutes, f-variants are fast);
//   3. adversarial: flipped sig/msg/context/pk -> verify false; truncated,
//      empty and oversized signatures -> false (never throw); wrong lengths
//      throw; bad entropy type throws; context > 255 B rejected;
//   4. determinism: extraEntropy:false -> byte-identical signatures (opt_rand
//      = PK.seed per FIPS 205); fixed extraEntropy -> identical signatures;
//      hedged default -> differs per call yet verifies.
//
// The s-variants are inherently slow in pure Dart (FORS + hypertree over
// 2^(h/d) leaves), so the slow tests carry generous timeouts.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/acvp');
final vectorsExist =
    File('${vectorsDir.path}/slh-dsa-keygen.json').existsSync() &&
        File('${vectorsDir.path}/slh-dsa-siggen.json').existsSync() &&
        File('${vectorsDir.path}/slh-dsa-sigver.json').existsSync();
// Set by scripts/fetch-vectors.mjs --full (weekly sweep): exact-trim count
// pins below hold as floors instead.
final fullSweep = File('${vectorsDir.path}/.full-sweep').existsSync();

final slhSet = <String, SlhDsa>{
  'SLH-DSA-SHA2-128s': slhDsaSha2_128s,
  'SLH-DSA-SHA2-128f': slhDsaSha2_128f,
  'SLH-DSA-SHA2-192s': slhDsaSha2_192s,
  'SLH-DSA-SHA2-192f': slhDsaSha2_192f,
  'SLH-DSA-SHA2-256s': slhDsaSha2_256s,
  'SLH-DSA-SHA2-256f': slhDsaSha2_256f,
  'SLH-DSA-SHAKE-128s': slhDsaShake_128s,
  'SLH-DSA-SHAKE-128f': slhDsaShake_128f,
  'SLH-DSA-SHAKE-192s': slhDsaShake_192s,
  'SLH-DSA-SHAKE-192f': slhDsaShake_192f,
  'SLH-DSA-SHAKE-256s': slhDsaShake_256s,
  'SLH-DSA-SHAKE-256f': slhDsaShake_256f,
};
final registryNames = <String, String>{
  'SLH-DSA-SHA2-128s': 'slh-dsa-sha2-128s',
  'SLH-DSA-SHA2-128f': 'slh-dsa-sha2-128f',
  'SLH-DSA-SHA2-192s': 'slh-dsa-sha2-192s',
  'SLH-DSA-SHA2-192f': 'slh-dsa-sha2-192f',
  'SLH-DSA-SHA2-256s': 'slh-dsa-sha2-256s',
  'SLH-DSA-SHA2-256f': 'slh-dsa-sha2-256f',
  'SLH-DSA-SHAKE-128s': 'slh-dsa-shake-128s',
  'SLH-DSA-SHAKE-128f': 'slh-dsa-shake-128f',
  'SLH-DSA-SHAKE-192s': 'slh-dsa-shake-192s',
  'SLH-DSA-SHAKE-192f': 'slh-dsa-shake-192f',
  'SLH-DSA-SHAKE-256s': 'slh-dsa-shake-256s',
  'SLH-DSA-SHAKE-256f': 'slh-dsa-shake-256f',
};

List<Map<String, dynamic>> loadCases(String file) {
  final body = File('${vectorsDir.path}/$file').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

Uint8List seedOf(Map<String, dynamic> c) => Uint8List.fromList([
      ...hexToBytes(c['skSeed'] as String),
      ...hexToBytes(c['skPrf'] as String),
      ...hexToBytes(c['pkSeed'] as String),
    ]);

void main() {
  group('SLH-DSA ACVP vectors', () {
    test('vector files exist', () {
      expect(vectorsExist, true, reason: 'run scripts/fetch-vectors.mjs');
    });

    test('keyGen: seed -> (sk, pk) matches ACVP for all 120 cases', () {
      final cases = loadCases('slh-dsa-keygen.json');
      expect(cases.length, 120);
      final seen = cases.map((c) => c['set']).toSet();
      expect(seen.toSet().difference(slhSet.keys.toSet()), isEmpty);
      for (final c in cases) {
        final inst = slhSet[c['set']]!;
        final kp = inst.keygen(seedOf(c));
        expect(bytesToHex(kp.secretKey), c['sk'], reason: '${c['set']} sk');
        expect(bytesToHex(kp.publicKey), c['pk'], reason: '${c['set']} pk');
        // pk re-derivation from sk must reproduce the vector's pk.
        expect(bytesToHex(inst.getPublicKey(kp.secretKey)), c['pk'],
            reason: '${c['set']} gpk');
      }
    },
        skip: vectorsExist
            ? null
            : 'vectors missing: run scripts/fetch-vectors.mjs');

    for (final entry in slhSet.entries) {
      final set = entry.key;
      final inst = entry.value;
      test(
          'sigGen $set: byte-exact (det + hedged via rnd; internal + external)',
          () {
        final own = loadCases('slh-dsa-siggen.json')
            .where((c) => c['set'] == set)
            .toList();
        // Trim kept 7 cases per set; a --full sweep keeps every consumed
        // group.
        if (fullSweep) {
          expect(own.length, greaterThanOrEqualTo(7),
              reason: 'full sweep keeps at least the trim');
        } else {
          expect(own.length, 7, reason: 'trim kept 7 cases per set');
        }
        var hedged = 0;
        var internal = 0;
        for (final c in own) {
          final sk = hexToBytes(c['sk'] as String);
          final msg = hexToBytes(c['msg'] as String);
          final entropy =
              c['det'] as bool ? false : hexToBytes(c['rnd'] as String);
          final sig = c['raw'] as bool
              ? inst.signInternal(msg, sk, extraEntropy: entropy)
              : inst.sign(msg, sk,
                  context: hexToBytes(c['ctx'] as String),
                  extraEntropy: entropy);
          expect(bytesToHex(sig), c['sig'],
              reason: '${c['set']} det=${c['det']} raw=${c['raw']}');
          if (c['raw'] as bool) internal++;
          if (!(c['det'] as bool)) hedged++;
        }
        if (fullSweep) {
          expect(internal, greaterThanOrEqualTo(5),
              reason: 'internal-interface cases per set');
          expect(hedged, greaterThanOrEqualTo(2),
              reason: 'hedged cases per set');
        } else {
          expect(internal, 5, reason: 'internal-interface cases per set');
          expect(hedged, 2, reason: 'hedged cases per set');
        }
      },
          timeout: set.endsWith('s')
              ? const Timeout(Duration(hours: 1))
              : const Timeout(Duration(minutes: 10)),
          skip: vectorsExist ? null : 'vectors missing');
    }

    for (final entry in slhSet.entries) {
      final set = entry.key;
      final inst = entry.value;
      test('sigVer $set: adversarial failures agree with ACVP', () {
        final own = loadCases('slh-dsa-sigver.json')
            .where((c) => c['set'] == set)
            .toList();
        if (fullSweep) {
          expect(own.length, greaterThanOrEqualTo(5),
              reason: 'full sweep keeps at least the trim');
        } else {
          expect(own.length, 5, reason: 'trim kept 5 cases per set');
        }
        var valid = 0;
        for (final c in own) {
          final got = c['raw'] as bool
              ? inst.verifyInternal(hexToBytes(c['sig'] as String),
                  hexToBytes(c['msg'] as String), hexToBytes(c['pk'] as String))
              : inst.verify(hexToBytes(c['sig'] as String),
                  hexToBytes(c['msg'] as String), hexToBytes(c['pk'] as String),
                  context: hexToBytes(c['ctx'] as String));
          expect(got, c['pass'], reason: '${c['set']} ${c['reason'] ?? ''}');
          if (c['pass'] as bool) valid++;
        }
        if (fullSweep) {
          expect(valid, greaterThanOrEqualTo(2));
        } else {
          expect(valid, 2,
              reason: 'trim keeps 2 valid + 3 adversarial per set');
        }
      },
          timeout: set.endsWith('s')
              ? const Timeout(Duration(hours: 1))
              : const Timeout(Duration(minutes: 10)),
          skip: vectorsExist ? null : 'vectors missing');
    }
  });

  group('SLH-DSA roundtrips (fresh entropy)', () {
    for (final entry in slhSet.entries) {
      final set = entry.key;
      final inst = entry.value;
      final rounds = set.endsWith('s') ? 1 : 2;
      test('$set: sign -> verify x$rounds, wrong key/context rejected', () {
        final info = algorithms.firstWhere((a) => a.name == registryNames[set]);
        expect(info.implemented, true,
            reason: '$set must be flipped to implemented before shipping');
        for (var i = 0; i < rounds; i++) {
          final kp = inst.keygen();
          expect(kp.publicKey.length, info.publicKeyLength);
          expect(kp.secretKey.length, info.secretKeyLength);
          final msg = randomBytes(32 + i);
          final sig = inst.sign(msg, kp.secretKey);
          expect(sig.length, info.signatureLength);
          expect(inst.verify(sig, msg, kp.publicKey), true);
          expect(inst.verify(sig, randomBytes(40), kp.publicKey), false);
          expect(
              inst.verify(sig, msg, kp.publicKey,
                  context: Uint8List.fromList([1, 2, 3])),
              false);
          // tampered signature byte
          final bad = Uint8List.fromList(sig);
          bad[sig.length >> 1] ^= 1;
          expect(inst.verify(bad, msg, kp.publicKey), false);
          // wrong public key
          final other = inst.keygen();
          expect(inst.verify(sig, msg, other.publicKey), false);
        }
      },
          timeout: set.endsWith('s')
              ? const Timeout(Duration(hours: 1))
              : const Timeout(Duration(minutes: 10)));
    }
  });

  group('SLH-DSA adversarial (SLH-DSA-SHA2-128f)', () {
    final inst = slhDsaSha2_128f;
    final kp = inst.keygen();
    final msg = Uint8List(33)..fillRange(0, 33, 7);
    final sig = inst.sign(msg, kp.secretKey, extraEntropy: false);

    test('wrong-length signatures return false, never throw', () {
      expect(inst.verify(sig.sublist(1), msg, kp.publicKey), false);
      expect(inst.verify(sig.sublist(0, sig.length - 1), msg, kp.publicKey),
          false);
      expect(inst.verify(Uint8List(0), msg, kp.publicKey), false);
      expect(inst.verify(Uint8List(sig.length + 1), msg, kp.publicKey), false);
    });

    test('context > 255 bytes rejected', () {
      expect(() => inst.sign(msg, kp.secretKey, context: Uint8List(256)),
          throwsRangeError);
      expect(() => inst.verify(sig, msg, kp.publicKey, context: Uint8List(256)),
          throwsRangeError);
    });

    test('malformed inputs throw descriptive errors', () {
      expect(() => inst.keygen(Uint8List(47)), throwsArgumentError);
      expect(() => inst.sign(msg, Uint8List(63)), throwsArgumentError);
      expect(() => inst.verify(sig, msg, Uint8List(31)), throwsArgumentError);
      expect(() => inst.sign(msg, kp.secretKey, extraEntropy: Uint8List(3)),
          throwsArgumentError);
    });
  });

  group('SLH-DSA determinism', () {
    // One f-variant per hash family: deterministic (extraEntropy:false =>
    // opt_rand = PK.seed), fixed-entropy, and hedged-default behavior.
    for (final set in ['SLH-DSA-SHA2-128f', 'SLH-DSA-SHAKE-128f']) {
      test(
          '$set: false -> identical, fixed -> identical, hedged -> unique yet valid',
          () {
        final inst = slhSet[set]!;
        final kp = inst.keygen();
        final msg = Uint8List(64)..fillRange(0, 64, 0x5a);
        final n = kp.publicKey.length ~/ 2;
        final fixed = Uint8List(n)..fillRange(0, n, 0x42);
        final detA = inst.sign(msg, kp.secretKey, extraEntropy: false);
        final detB = inst.sign(msg, kp.secretKey, extraEntropy: false);
        expect(bytesToHex(detA), bytesToHex(detB));
        final fixA = inst.sign(msg, kp.secretKey, extraEntropy: fixed);
        final fixB = inst.sign(msg, kp.secretKey, extraEntropy: fixed);
        expect(bytesToHex(fixA), bytesToHex(fixB));
        final hedgedA = inst.sign(msg, kp.secretKey);
        final hedgedB = inst.sign(msg, kp.secretKey);
        expect(bytesToHex(hedgedA), isNot(bytesToHex(hedgedB)));
        for (final s in [detA, fixA, hedgedA, hedgedB]) {
          expect(inst.verify(s, msg, kp.publicKey), true);
        }
      }, timeout: const Timeout(Duration(minutes: 10)));
    }
  });
}
