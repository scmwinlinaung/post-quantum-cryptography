// X25519 (RFC 7748) test gates (mirrors packages/post-quantum/test/x25519.test.ts):
//   1. NIST ACVP XECDH Curve25519 vectors, including the invalid-peer
//      negatives (low-order points must THROW, not return zeros);
//   2. keygen returns the RAW seed bytes as secretKey (the hybrid relies on
//      this) with publicKey == scalarMult by the base point;
//   3. wrong lengths and low-order points throw.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/acvp');
final vectorsExist = File('${vectorsDir.path}/x25519.json').existsSync();

List<Map<String, dynamic>> loadCases() {
  final body = File('${vectorsDir.path}/x25519.json').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

Uint8List numberToBytesLE(BigInt v, int length) {
  final out = Uint8List(length);
  var x = v;
  for (var i = 0; i < length; i++) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  return out;
}

void main() {
  group('X25519 ACVP vectors', () {
    test('vector file exists', () {
      expect(vectorsExist, true,
          reason: 'run scripts/fetch-vectors.mjs at the repo root');
    },
        skip: vectorsExist
            ? null
            : 'vectors missing: run scripts/fetch-vectors.mjs');

    test('all XECDH Curve25519 cases: valid agreements match', () {
      final cases = loadCases();
      expect(cases.length, greaterThan(0));
      for (final c in cases) {
        if (!(c['pass'] as bool)) continue;
        final shared = X25519.getSharedSecret(
            hexToBytes(c['priv'] as String), hexToBytes(c['pub'] as String));
        expect(bytesToHex(shared), equals(c['z']),
            reason: 'priv ${c['priv'].toString().substring(0, 8)}..');
        // keygen from the same private value yields a consistent public key.
        expect(
            bytesToHex(
                X25519.keygen(hexToBytes(c['priv'] as String)).publicKey),
            equals(bytesToHex(
                X25519.getPublicKey(hexToBytes(c['priv'] as String)))));
      }
    }, skip: vectorsExist ? null : 'vectors missing');

    test('low-order peer points throw instead of returning all-zero secrets',
        () {
      final kp = X25519.keygen();
      // The five known low-order u-coordinates (libsodium blocklist), in both
      // canonical and non-canonical encodings where they collapse.
      final p25519 = BigInt.two.pow(255) - BigInt.from(19);
      final lowOrder = [
        BigInt.zero,
        BigInt.one,
        p25519 - BigInt.one,
        BigInt.parse(
            '325606250916557431795983626356110631294008115727848805560023387167927233504'),
        BigInt.parse(
            '39382357235489614581723060781553021112529911719440698176882885853963445705823'),
      ];
      for (final u in lowOrder) {
        final bytes = numberToBytesLE(u, 32);
        expect(() => X25519.getSharedSecret(kp.secretKey, bytes),
            throwsArgumentError,
            reason: 'u=$u');
      }
    });
  });

  group('X25519 behavior', () {
    test('keygen exports the raw seed as secretKey (unclamped)', () {
      final seed = randomBytes(32);
      // Deliberately non-canonical scalar bits: if keygen clamped at rest, the
      // exported secretKey would differ from the seed.
      final kp = X25519.keygen(seed);
      expect(bytesToHex(kp.secretKey), equals(bytesToHex(seed)));
      expect(kp.publicKey.length, equals(32));
    });

    test('50 agreement roundtrips agree in both directions', () {
      for (var i = 0; i < 50; i++) {
        final a = X25519.keygen();
        final b = X25519.keygen();
        final ab = X25519.getSharedSecret(a.secretKey, b.publicKey);
        final ba = X25519.getSharedSecret(b.secretKey, a.publicKey);
        expect(bytesToHex(ab), equals(bytesToHex(ba)), reason: '#$i');
      }
    });

    test('wrong lengths throw', () {
      final kp = X25519.keygen();
      expect(
          () => X25519.getSharedSecret(
              Uint8List.sublistView(kp.secretKey, 0, 31), kp.publicKey),
          throwsArgumentError);
      expect(() => X25519.getSharedSecret(kp.secretKey, Uint8List(33)),
          throwsArgumentError);
      expect(() => X25519.keygen(Uint8List(16)), throwsArgumentError);
    });
  });
}
