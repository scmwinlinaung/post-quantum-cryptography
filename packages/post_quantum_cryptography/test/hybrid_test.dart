// X-Wing (ML-KEM-768 + X25519 hybrid KEM) test gates (mirrors
// packages/post-quantum/test/hybrid.test.ts):
//   1. noble draft vectors (keygen from seed, encapsulate with fixed
//      randomness, decapsulate);
//   2. roundtrips with fresh entropy;
//   3. adversarial: low-order X25519 ciphertext points THROW (unlike
//      ML-KEM), tampered ML-KEM ciphertext half implicitly rejects
//      deterministically, wrong lengths throw;
//   4. determinism: same root seed -> identical keys; sk IS the seed.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/hybrids');
final vectorsExist =
    File('${vectorsDir.path}/mlkem768-x25519.json').existsSync();

final kem = mlKem768X25519;

List<Map<String, dynamic>> loadCases() {
  final body =
      File('${vectorsDir.path}/mlkem768-x25519.json').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

void main() {
  group('X-Wing vectors', () {
    test('vector file exists', () {
      expect(vectorsExist, true,
          reason: 'run scripts/fetch-vectors.mjs at the repo root');
    },
        skip: vectorsExist
            ? null
            : 'vectors missing: run scripts/fetch-vectors.mjs');

    test('noble MLKEM768X25519 vectors (10 cases) pass end-to-end', () {
      final cases = loadCases();
      for (final c in cases) {
        final kp = kem.keygen(hexToBytes(c['seed'] as String));
        expect(bytesToHex(kp.publicKey), equals(c['pk']), reason: 'pk');
        expect(bytesToHex(kp.secretKey), equals(c['sk']),
            reason: 'sk (root seed)');
        final enc = kem.encapsulate(
            kp.publicKey, hexToBytes(c['randomness'] as String));
        expect(bytesToHex(enc.cipherText), equals(c['ct']), reason: 'ct');
        expect(bytesToHex(enc.sharedSecret), equals(c['ss']), reason: 'ss');
        final dec = kem.decapsulate(enc.cipherText, kp.secretKey);
        expect(bytesToHex(dec), equals(c['ss']), reason: 'decapsulated ss');
      }
    }, skip: vectorsExist ? null : 'vectors missing');
  });

  group('X-Wing roundtrips and structure', () {
    test('50 roundtrips with fresh entropy; lengths match spec', () {
      for (var i = 0; i < 50; i++) {
        final kp = kem.keygen();
        expect(kp.publicKey.length, equals(HybridKem.publicKeyLength));
        expect(kp.secretKey.length, equals(HybridKem.secretKeyLength));
        final r = kem.encapsulate(kp.publicKey);
        expect(r.cipherText.length, equals(HybridKem.cipherTextLength));
        expect(r.sharedSecret.length, equals(HybridKem.sharedSecretLength));
        final ss = kem.decapsulate(r.cipherText, kp.secretKey);
        expect(bytesToHex(ss), equals(bytesToHex(r.sharedSecret)),
            reason: 'roundtrip #$i');
      }
    });

    test('getPublicKey(secretKey) re-derives the same public key', () {
      final kp = kem.keygen();
      expect(bytesToHex(kem.getPublicKey(kp.secretKey)),
          equals(bytesToHex(kp.publicKey)));
    });
  });

  group('X-Wing adversarial', () {
    test('low-order X25519 ciphertext point throws (KEM combiner requirement)',
        () {
      final kp = kem.keygen();
      final r = kem.encapsulate(kp.publicKey);
      // Little-endian encodings: u=0, u=1, u=P-1 (P=2^255-19 -> LE 'ec ff..7f').
      final points = [
        '00' * 32,
        '01${'00' * 31}',
        'ec${'ff' * 30}7f',
      ];
      for (final point in points) {
        final bad = Uint8List.fromList(r.cipherText);
        bad.setRange(1088, 1088 + 32, hexToBytes(point)); // ctX25519 half
        expect(() => kem.decapsulate(bad, kp.secretKey), throwsArgumentError,
            reason: 'point ${point.substring(0, 8)}...');
      }
    });

    test('tampered ML-KEM half implicitly rejects deterministically', () {
      final kp = kem.keygen();
      final r = kem.encapsulate(kp.publicKey);
      final bad = Uint8List.fromList(r.cipherText);
      bad[5] = bad[5] ^ 0x08; // inside ctMLKEM half
      Uint8List ss = Uint8List(0);
      expect(() => ss = kem.decapsulate(bad, kp.secretKey), returnsNormally,
          reason: 'ml-kem half never throws');
      final ss2 = kem.decapsulate(bad, kp.secretKey);
      expect(
          bytesToHex(ss), equals(bytesToHex(ss2))); // deterministic rejection
      expect(bytesToHex(ss), isNot(equals(bytesToHex(r.sharedSecret))));
    });

    test('wrong lengths throw', () {
      final kp = kem.keygen();
      final r = kem.encapsulate(kp.publicKey);
      expect(
          () => kem.decapsulate(
              Uint8List.sublistView(r.cipherText, 0, 1119), kp.secretKey),
          throwsArgumentError);
      expect(
          () => kem.decapsulate(
              r.cipherText, Uint8List.sublistView(kp.secretKey, 0, 31)),
          throwsArgumentError);
      expect(() => kem.keygen(Uint8List(31)), throwsArgumentError);
      expect(
          () => kem.encapsulate(Uint8List.sublistView(kp.publicKey, 0, 1215)),
          throwsArgumentError);
      expect(() => kem.encapsulate(kp.publicKey, Uint8List(63)),
          throwsArgumentError);
    });
  });

  group('X-Wing determinism', () {
    test('same root seed -> identical keys', () {
      final seed = randomBytes(32);
      final a = kem.keygen(seed);
      final b = kem.keygen(seed);
      expect(bytesToHex(a.publicKey), equals(bytesToHex(b.publicKey)));
      expect(bytesToHex(a.secretKey), equals(bytesToHex(b.secretKey)));
    });
  });
}
