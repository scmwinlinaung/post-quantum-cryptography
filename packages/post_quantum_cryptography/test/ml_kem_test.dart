// ML-KEM (FIPS 203) test gates (mirrors packages/post-quantum/test/ml-kem.test.ts):
//   1. NIST ACVP keyGen + encapDecap vectors (zero tolerance, incl. the
//      implicit-rejection "modified ciphertext" decapsulation cases);
//   2. roundtrips with fresh entropy;
//   3. adversarial inputs: bit-flips, truncation, wrong lengths, modulus
//      corruption — decapsulate never throws on tampered ct and BOTH
//      corrupted ciphertexts of equal bytes map to equal secrets;
//   4. determinism of seeded keygen / fixed-message encapsulation.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/acvp');
final vectorsExist =
    File('${vectorsDir.path}/ml-kem-keygen.json').existsSync() &&
        File('${vectorsDir.path}/ml-kem-encap-decap.json').existsSync();

final kemSet = <String, MlKem>{
  'ML-KEM-512': mlKem512,
  'ML-KEM-768': mlKem768,
  'ML-KEM-1024': mlKem1024,
};
final registryNames = <String, String>{
  'ML-KEM-512': 'ml-kem512',
  'ML-KEM-768': 'ml-kem768',
  'ML-KEM-1024': 'ml-kem1024',
};

List<Map<String, dynamic>> loadCases(String file) {
  final body = File('${vectorsDir.path}/$file').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

void main() {
  group('ML-KEM ACVP vectors', () {
    test('vector files exist', () {
      expect(vectorsExist, true,
          reason: 'run scripts/fetch-vectors.mjs at the repo root');
    },
        skip: vectorsExist
            ? null
            : 'vectors missing: run scripts/fetch-vectors.mjs');

    test('keyGen: seed -> (ek, dk) matches ACVP for all 75 cases', () {
      final cases = loadCases('ml-kem-keygen.json');
      for (final c in cases) {
        final kem = kemSet[c['set'] as String]!;
        final kp = kem.keygen(hexToBytes('${c['d']}${c['z']}'));
        expect(bytesToHex(kp.publicKey), equals(c['ek']),
            reason: '${c['set']} ek');
        expect(bytesToHex(kp.secretKey), equals(c['dk']),
            reason: '${c['set']} dk');
      }
    },
        skip: vectorsExist ? null : 'vectors missing',
        timeout: const Timeout(Duration(minutes: 5)));

    test('encapsulation: (ek, m) -> (c, K) matches ACVP for all cases', () {
      final cases = loadCases('ml-kem-encap-decap.json');
      for (final c in cases) {
        if (c['fn'] != 'encapsulation') continue;
        final r = kemSet[c['set'] as String]!.encapsulate(
            hexToBytes(c['ek'] as String), hexToBytes(c['m'] as String));
        expect(bytesToHex(r.cipherText), equals(c['c']),
            reason: '${c['set']} c');
        expect(bytesToHex(r.sharedSecret), equals(c['k']),
            reason: '${c['set']} K');
      }
    },
        skip: vectorsExist ? null : 'vectors missing',
        timeout: const Timeout(Duration(minutes: 5)));

    test('decapsulation: matches ACVP incl. implicit-rejection cases', () {
      final cases = loadCases('ml-kem-encap-decap.json');
      var implicitRejections = 0;
      for (final c in cases) {
        if (c['fn'] != 'decapsulation') continue;
        final ss = kemSet[c['set'] as String]!.decapsulate(
            hexToBytes(c['c'] as String), hexToBytes(c['dk'] as String));
        expect(bytesToHex(ss), equals(c['k']),
            reason: '${c['set']} ${c['reason']}');
        if (c['reason'] == 'modified ciphertext') implicitRejections++;
      }
      // 5 per set: never silently skip the implicit-rejection path.
      expect(implicitRejections, equals(15));
    },
        skip: vectorsExist ? null : 'vectors missing',
        timeout: const Timeout(Duration(minutes: 5)));
  });

  group('ML-KEM roundtrips and lengths', () {
    for (final entry in kemSet.entries) {
      final setName = entry.key;
      final kem = entry.value;
      test('$setName: 100 roundtrips, lengths match registry', () {
        final row =
            algorithms.firstWhere((a) => a.name == registryNames[setName]);
        expect(kem.publicKeyLength, equals(row.publicKeyLength),
            reason: 'registry pk');
        expect(kem.secretKeyLength, equals(row.secretKeyLength),
            reason: 'registry sk');
        expect(kem.cipherTextLength, equals(row.cipherTextLength),
            reason: 'registry ct');
        for (var i = 0; i < 100; i++) {
          final kp = kem.keygen();
          expect(kp.publicKey.length, equals(kem.publicKeyLength),
              reason: 'pk');
          expect(kp.secretKey.length, equals(kem.secretKeyLength),
              reason: 'sk');
          final r = kem.encapsulate(kp.publicKey);
          expect(r.cipherText.length, equals(kem.cipherTextLength),
              reason: 'ct');
          expect(r.sharedSecret.length, equals(32), reason: 'ss');
          final ss = kem.decapsulate(r.cipherText, kp.secretKey);
          expect(bytesToHex(ss), equals(bytesToHex(r.sharedSecret)),
              reason: 'roundtrip #$i');
        }
      });
    }
  });

  group('ML-KEM determinism', () {
    test('same seed -> identical keys; same m -> identical (ct, ss)', () {
      for (final kem in kemSet.values) {
        final seed = randomBytes(kem.seedLength);
        final a = kem.keygen(seed);
        final b = kem.keygen(seed);
        expect(bytesToHex(a.publicKey), equals(bytesToHex(b.publicKey)));
        expect(bytesToHex(a.secretKey), equals(bytesToHex(b.secretKey)));
        final m = randomBytes(32);
        final x = kem.encapsulate(a.publicKey, m);
        final y = kem.encapsulate(a.publicKey, m);
        expect(bytesToHex(x.cipherText), equals(bytesToHex(y.cipherText)));
        expect(bytesToHex(x.sharedSecret), equals(bytesToHex(y.sharedSecret)));
      }
    });
  });

  group('ML-KEM adversarial', () {
    final kem = mlKem768;

    test(
        'bit-flipped ciphertext never throws; equal corrupted cts give equal secrets',
        () {
      final kp = kem.keygen();
      final r = kem.encapsulate(kp.publicKey);
      final positions = [0, 1, 333, 700, kem.cipherTextLength - 1];
      for (final pos in positions) {
        final bad = Uint8List.fromList(r.cipherText);
        bad[pos] = bad[pos] ^ 0x01;
        Uint8List ss = Uint8List(0);
        expect(() => ss = kem.decapsulate(bad, kp.secretKey), returnsNormally,
            reason: 'flip@$pos');
        // Determinism of implicit rejection: same corrupted ct -> same secret.
        final ss2 = kem.decapsulate(bad, kp.secretKey);
        expect(bytesToHex(ss), equals(bytesToHex(ss2)));
        // And it differs from the true shared secret.
        expect(bytesToHex(ss), isNot(equals(bytesToHex(r.sharedSecret))));
      }
    });

    test('wrong lengths throw (±1, empty)', () {
      final kp = kem.keygen();
      final r = kem.encapsulate(kp.publicKey);
      expect(
          () => kem.decapsulate(
              Uint8List.sublistView(r.cipherText, 0, kem.cipherTextLength - 1),
              kp.secretKey),
          throwsArgumentError);
      expect(() => kem.decapsulate(Uint8List(0), kp.secretKey),
          throwsArgumentError);
      expect(
          () => kem.decapsulate(r.cipherText,
              Uint8List.sublistView(kp.secretKey, 0, kem.secretKeyLength - 1)),
          throwsArgumentError);
      expect(
          () => kem.encapsulate(
              Uint8List.sublistView(kp.publicKey, 0, kem.publicKeyLength - 1)),
          throwsArgumentError);
    });

    test('corrupted ek modulus and hash-less sk throw', () {
      final seed = randomBytes(64);
      final kp = kem.keygen(seed);
      final badEk = Uint8List.fromList(kp.publicKey);
      // Force the first 12-bit coefficient to 4095 >= Q=3329, so the
      // ByteEncode12(ByteDecode12) roundtrip no longer reproduces ek.
      badEk[0] = 0xff;
      badEk[1] = badEk[1] | 0x0f;
      expect(
          () => kem.encapsulate(badEk),
          throwsA(isA<ArgumentError>()
              .having((e) => e.message, 'message', contains('modulus'))));
      // Secret key with a hash that doesn't match the embedded ek.
      final badSk = Uint8List.fromList(kp.secretKey);
      badSk[kem.secretKeyLength - 64] =
          badSk[kem.secretKeyLength - 64] ^ 0xff; // inside H(ek) region
      expect(
          () => kem.decapsulate(Uint8List(kem.cipherTextLength), badSk),
          throwsA(isA<ArgumentError>()
              .having((e) => e.message, 'message', contains('hash check'))));
    });

    test('keygen seed requires 64 bytes', () {
      expect(() => kem.keygen(Uint8List(63)), throwsArgumentError);
      expect(() => kem.keygen(Uint8List(65)), throwsArgumentError);
    });
  });
}
