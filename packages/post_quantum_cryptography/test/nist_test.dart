// NIST P-256 / P-384 nominal-group gates (mirrors
// packages/post-quantum/test/nist.test.ts):
//   1. Wycheproof ECDH vectors: every `valid` case must reproduce the shared
//      X coordinate; every `invalid` case must throw. The single
//      `acceptable` case per curve is a COMPRESSED public key — our API is
//      uncompressed-SEC-1-only by construction (the CG drafts never produce
//      compressed points), so it must throw too;
//   2. structure: wrong lengths, wrong SEC 1 prefix, out-of-range
//      coordinates, off-curve points, out-of-range scalars all throw;
//   3. rejection-sampling determinism, exhausted-seed failure, and
//      roundtrip consistency.
// (The node:crypto differential lives in the TS suite; the Dart side is
// pinned to TS byte-for-byte by the live cross-check.)

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/src/ec/nist.dart';
import 'package:post_quantum_cryptography/src/utils.dart';
import 'package:test/test.dart';

final wycheproofDir = Directory('../../vectors/wycheproof');

class _Set {
  final NistCurve curve;
  final String file;
  final String node;
  final String orderHex;
  _Set(this.curve, this.file, this.node, this.orderHex);
}

final sets = [
  _Set(p256, 'ecdh-secp256r1-ecpoint.json', 'prime256v1',
      'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
  _Set(p384, 'ecdh-secp384r1-ecpoint.json', 'secp384r1',
      'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
];

List<Map<String, dynamic>> loadCases(String file) {
  final body = File('${wycheproofDir.path}/$file').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

void main() {
  group('Wycheproof ECDH', () {
    for (final s in sets) {
      final curve = s.curve;
      final vectorsExist = File('${wycheproofDir.path}/${s.file}').existsSync();

      test('${curve.name}: file exists', () {
        expect(vectorsExist, true,
            reason: 'run scripts/fetch-vectors.mjs at the repo root');
      },
          skip: vectorsExist
              ? null
              : 'vectors missing: run scripts/fetch-vectors.mjs');

      test('${curve.name}: valid cases reproduce the shared X coordinate', () {
        final cases = loadCases(s.file);
        // Some Wycheproof private scalars carry a leading zero byte; our API
        // takes the fixed-length big-endian encoding, so normalize first.
        String norm(String hex) {
          var h = hex.startsWith('00') ? hex.substring(2) : hex;
          while (h.length < curve.fieldBytes * 2) {
            h = '0$h';
          }
          return h;
        }

        for (final c in cases) {
          if (c['result'] != 'valid') continue;
          final shared = curve.getSharedSecret(
              hexToBytes(norm(c['private'] as String)),
              hexToBytes(c['public'] as String));
          expect(bytesToHex(shared), equals(c['shared']),
              reason: 'tcId ${c['tcId']} (${c['comment']})');
        }
      }, skip: vectorsExist ? null : 'vectors missing');

      test('${curve.name}: invalid and acceptable cases throw', () {
        final cases = loadCases(s.file);
        for (final c in cases) {
          if (c['result'] == 'valid') continue;
          // `acceptable` here means Wycheproof accepted it with a warning:
          // both acceptable cases are compressed public keys (0x02/0x03
          // prefix), which the CG nominal-group interface rejects by
          // construction.
          expect(
            () => curve.getSharedSecret(hexToBytes(c['private'] as String),
                hexToBytes(c['public'] as String)),
            throwsArgumentError,
            reason: 'tcId ${c['tcId']} (${c['comment']}, ${c['result']})',
          );
        }
      }, skip: vectorsExist ? null : 'vectors missing');
    }
  });

  group('structure and edge cases', () {
    for (final s in sets) {
      final curve = s.curve;

      test('${curve.name}: malformed elements throw', () {
        final kp = curve.keygen();
        void bad(Uint8List bytes, [String reason = '']) {
          expect(() => curve.getSharedSecret(kp.secretKey, bytes),
              throwsArgumentError,
              reason: '${curve.name} $reason');
        }

        bad(Uint8List(curve.pointBytes - 1), 'wrong length');
        bad(Uint8List(curve.pointBytes + 1), 'wrong length');
        final compressed = Uint8List.fromList(kp.publicKey);
        compressed[0] = 0x02; // compressed prefix
        bad(compressed, 'compressed prefix');
        final bigX = Uint8List.fromList(kp.publicKey);
        for (var i = 1; i < bigX.length; i++) {
          bigX[i] = 0xff;
        }
        bad(bigX, 'x >= p');
        final offCurve = Uint8List.fromList(kp.publicKey);
        offCurve[offCurve.length - 1] ^= 0x01; // flip a y bit -> off curve
        bad(offCurve, 'off curve');
      });

      test('${curve.name}: out-of-range scalars throw', () {
        expect(
            () => curve.keygen(Uint8List(curve.seedBytes)), throwsArgumentError,
            reason: 'zero seed: every window is 0');
        expect(
            () => curve.getSharedSecret(
                Uint8List(curve.fieldBytes), curve.keygen().publicKey),
            throwsArgumentError);
        // scalar == order is rejected.
        expect(
            () => curve.getSharedSecret(
                hexToBytes(s.orderHex), curve.keygen().publicKey),
            throwsArgumentError);
      });

      test(
          '${curve.name}: rejection sampling is deterministic and skips bad windows',
          () {
        if (curve.seedBytes >= 2 * curve.fieldBytes) {
          // First window zero (skipped), second window = 1.
          final seed = Uint8List(curve.seedBytes);
          seed[curve.fieldBytes] = 1;
          final kp = curve.keygen(seed);
          final kp2 = curve.keygen(seed);
          expect(bytesToHex(kp.publicKey), equals(bytesToHex(kp2.publicKey)));
          expect(bytesToHex(kp.secretKey),
              equals('01${'00' * (curve.fieldBytes - 1)}'));
        } else {
          // P-384: Nseed == Nscalar, so a zero seed must exhaust the budget.
          expect(() => curve.keygen(Uint8List(curve.seedBytes)),
              throwsArgumentError,
              reason: 'rejection sampling failed');
        }
      });

      test(
          '${curve.name}: point roundtrip and scalar-1 identity (25 fresh scalars)',
          () {
        for (var i = 0; i < 25; i++) {
          final kp = curve.keygen(randomBytes(curve.seedBytes));
          // encode -> decode -> encode is idempotent...
          final decoded = curve.decodePoint(kp.publicKey);
          expect(bytesToHex(curve.encodePoint(decoded)),
              equals(bytesToHex(kp.publicKey)),
              reason: '#$i');
          // ...and 1 * P == P through the scalar-mult path.
          final identity = curve.scalarMultPoint(BigInt.one, decoded);
          expect(bytesToHex(curve.encodePoint(identity)),
              equals(bytesToHex(kp.publicKey)),
              reason: '#$i identity');
          // keygen(pk.secretKey-derived) is reproducible via scalarBaseMult.
          final base = curve.scalarBaseMult(bytesToNumberBE(kp.secretKey));
          expect(bytesToHex(curve.encodePoint(base)),
              equals(bytesToHex(kp.publicKey)),
              reason: '#$i base');
        }
      });
    }
  });
}
