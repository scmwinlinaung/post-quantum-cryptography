// CG hybrid KEM gates (MLKEM768-P256 / MLKEM1024-P384,
// draft-irtf-cfrg-concrete-hybrid-kems) — mirrors
// packages/post-quantum/test/hybrid-cg.test.ts:
//   1. official draft Appendix-A vectors (10 cases per instance);
//   2. roundtrips with fresh entropy;
//   3. adversarial: an invalid curve-side ciphertext point THROWS, a tampered
//      ML-KEM half implicitly rejects deterministically, wrong lengths throw;
//   4. determinism: same root seed -> identical keys; sk IS the seed.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/hybrids');

class _Set {
  final CgHybridKem kem;
  final String file;
  final String label;
  final int mlkemPkLen;
  final int mlkemCtLen;
  _Set(this.kem, this.file, this.label, this.mlkemPkLen, this.mlkemCtLen);
}

final sets = [
  _Set(mlKem768P256, 'mlkem768-p256.json', 'MLKEM768-P256', 1184, 1088),
  _Set(mlKem1024P384, 'mlkem1024-p384.json', 'MLKEM1024-P384', 1568, 1568),
];

List<Map<String, dynamic>> loadCases(String file) {
  final body = File('${vectorsDir.path}/$file').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

void main() {
  for (final s in sets) {
    final kem = s.kem;
    final vectorsExist = File('${vectorsDir.path}/${s.file}').existsSync();

    group('${s.label} vectors', () {
      test('vector file exists', () {
        expect(vectorsExist, true,
            reason: 'run scripts/fetch-vectors.mjs at the repo root');
      },
          skip: vectorsExist
              ? null
              : 'vectors missing: run scripts/fetch-vectors.mjs');

      test('draft Appendix-A vectors (${s.file}) pass end-to-end', () {
        final cases = loadCases(s.file);
        expect(cases.length, equals(10));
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

    group('${s.label} roundtrips and structure', () {
      test('25 roundtrips with fresh entropy; lengths match spec', () {
        for (var i = 0; i < 25; i++) {
          final kp = kem.keygen();
          expect(kp.publicKey.length, equals(kem.publicKeyLength));
          expect(kp.secretKey.length, equals(kem.secretKeyLength));
          final r = kem.encapsulate(kp.publicKey);
          expect(r.cipherText.length, equals(kem.cipherTextLength));
          expect(r.sharedSecret.length, equals(kem.sharedSecretLength));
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

    group('${s.label} adversarial', () {
      test('invalid curve-side ciphertext point throws', () {
        final kp = kem.keygen();
        final r = kem.encapsulate(kp.publicKey);
        // Off-curve point in the curve-ct half: XOR x-half against y-half so
        // the bytes stay in range but fail y^2 = x^3 - 3x + b.
        final bad = Uint8List.fromList(r.cipherText);
        final pointLen = (bad.length - s.mlkemCtLen - 1) ~/ 2;
        final offset = s.mlkemCtLen;
        for (var i = 0; i < pointLen; i++) {
          bad[offset + 1 + i] =
              bad[offset + 1 + i] ^ bad[offset + 1 + pointLen + i];
        }
        expect(() => kem.decapsulate(bad, kp.secretKey), throwsArgumentError);
        // Wrong SEC 1 prefix in the curve half also throws.
        final badPrefix = Uint8List.fromList(r.cipherText);
        badPrefix[s.mlkemCtLen] = 0x03;
        expect(() => kem.decapsulate(badPrefix, kp.secretKey),
            throwsArgumentError);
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
        expect(bytesToHex(ss), equals(bytesToHex(ss2)));
        expect(bytesToHex(ss), isNot(equals(bytesToHex(r.sharedSecret))));
      });

      test('tampered ML-KEM PUBLIC key (encapsulate side) still completes', () {
        final kp = kem.keygen();
        final bad = Uint8List.fromList(kp.publicKey);
        bad[3] = bad[3] ^ 0x01; // inside ekMLKEM half
        final r = kem.encapsulate(bad);
        expect(r.cipherText.length, equals(kem.cipherTextLength));
      });

      test('wrong lengths throw', () {
        final kp = kem.keygen();
        final r = kem.encapsulate(kp.publicKey);
        expect(
            () => kem.decapsulate(
                Uint8List.sublistView(
                    r.cipherText, 0, kem.cipherTextLength - 1),
                kp.secretKey),
            throwsArgumentError);
        expect(
            () => kem.decapsulate(
                r.cipherText, Uint8List.sublistView(kp.secretKey, 0, 31)),
            throwsArgumentError);
        expect(() => kem.keygen(Uint8List(31)), throwsArgumentError);
        expect(
            () => kem.encapsulate(Uint8List.sublistView(
                kp.publicKey, 0, kem.publicKeyLength - 1)),
            throwsArgumentError);
        expect(
            () => kem.encapsulate(
                kp.publicKey, Uint8List(kem.randomnessLength - 1)),
            throwsArgumentError);
        expect(kem.seedLength, equals(32));
        expect(kem.publicKeyLength,
            equals(s.mlkemPkLen + (kem.cipherTextLength - s.mlkemCtLen)));
      });
    });

    group('${s.label} determinism', () {
      test('same root seed -> identical keys', () {
        final seed = randomBytes(32);
        final a = kem.keygen(seed);
        final b = kem.keygen(seed);
        expect(bytesToHex(a.publicKey), equals(bytesToHex(b.publicKey)));
        expect(bytesToHex(a.secretKey), equals(bytesToHex(b.secretKey)));
      });
    });
  }
}
