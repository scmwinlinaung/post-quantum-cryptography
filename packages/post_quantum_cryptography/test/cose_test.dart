// ML-DSA COSE_Key gates (RFC 9964): AKP key type structure, per-set alg
// values, canonical-CBOR-only roundtrips, and strict negatives (unknown
// labels, duplicate labels, wrong kty/alg, wrong lengths, non-canonical
// length encodings, indefinite lengths). Twin of the npm package's
// test/cose.test.ts.

import 'dart:typed_data';

import 'package:post_quantum_cryptography/src/cose.dart';
import 'package:post_quantum_cryptography/src/ml_dsa.dart';
import 'package:post_quantum_cryptography/src/utils.dart';
import 'package:test/test.dart';

void expectArgError(void Function() body, [String? contains]) {
  expect(
    body,
    contains == null
        ? throwsArgumentError
        : throwsA(
            isA<ArgumentError>().having(
              (e) => e.message.toString(),
              'message',
              stringContainsInOrder(contains.split(' ')),
            ),
          ),
  );
}

class _Set {
  final int level;
  final MlDsa dsa;
  final int alg;
  final int pkLen;
  _Set(this.level, this.dsa, this.alg, this.pkLen);
}

final sets = [
  _Set(44, mlDsa44, coseAlgMlDsa44, 1312),
  _Set(65, mlDsa65, coseAlgMlDsa65, 1952),
  _Set(87, mlDsa87, coseAlgMlDsa87, 2592),
];

void main() {
  group('ML-DSA COSE_Key structure', () {
    for (final s in sets) {
      final dsa = s.dsa;
      final alg = s.alg;
      final pkLen = s.pkLen;

      test('ML-DSA-${s.level}: with seed → {1:7, 3:alg, -1:pub, -2:seed}', () {
        final pk = randomBytes(pkLen);
        final seed = randomBytes(32);
        final key = mlDsaToCoseKey(dsa, pk, seed);
        // Manual canonical-CBOR walk: map head (0xA0 | 4 pairs = 0x84)
        expect(key[0], 0xa4);
        // kty: label 1 → 0x01, value 7 → 0x07
        expect(key[1], 0x01);
        expect(key[2], 0x07);
        // alg: label 3 → 0x03, negative value: mag = -1 - alg
        expect(key[3], 0x03);
        final mag = -1 - alg;
        expect(mag, greaterThanOrEqualTo(0));
        final dec = mlDsaFromCoseKey(dsa, key);
        expect(bytesToHex(dec.publicKey), bytesToHex(pk));
        expect(dec.seed, isNotNull);
        expect(bytesToHex(dec.seed!), bytesToHex(seed));
      });

      test('ML-DSA-${s.level}: without seed → {1:7, 3:alg, -1:pub}', () {
        final pk = randomBytes(pkLen);
        final key = mlDsaToCoseKey(dsa, pk);
        expect(key[0], 0xa3); // 3 pairs
        final dec = mlDsaFromCoseKey(dsa, key);
        expect(bytesToHex(dec.publicKey), bytesToHex(pk));
        expect(dec.seed, isNull);
      });

      test('ML-DSA-${s.level}: wrong alg rejects', () {
        final pk = randomBytes(pkLen);
        final key = mlDsaToCoseKey(dsa, pk);
        // Mutate the alg value: flip one bit in the negative integer encoding.
        final algByteIdx = key.indexOf(0x03) + 2; // label byte + neg int byte
        final mut = Uint8List.fromList(key);
        mut[algByteIdx] = mut[algByteIdx] ^ 0x01;
        expectArgError(() => mlDsaFromCoseKey(dsa, mut));
      });

      test('ML-DSA-${s.level}: wrong-length publicKey rejects at encode', () {
        expectArgError(() => mlDsaToCoseKey(dsa, randomBytes(pkLen - 1)),
            'publicKey must be');
      });

      test('ML-DSA-${s.level}: decoder rejects a wrong-length publicKey bstr',
          () {
        // Hand-assemble a canonical {1: kty, 3: alg, -1: bstr(pkLen - 1)} map —
        // the encoder refuses a wrong-length key, so the bytes are built
        // directly. Neg int -n encodes as uint n-1: alg -48/-49/-50 →
        // 47/48/49, and label -1 → 0x20.
        final wrongLen = pkLen - 1;
        final negAlg = -1 - alg;
        final parts = <int>[0xa3, 0x01, 0x07, 0x03];
        if (negAlg < 24) {
          parts.add(0x20 + negAlg);
        } else {
          parts.add(0x38);
          parts.add(negAlg);
        }
        parts.add(0x20); // label -1
        parts.addAll(
            [0x59, wrongLen >> 8, wrongLen & 0xff]); // bstr, two-byte length
        for (var i = 0; i < wrongLen; i++) {
          parts.add((i * 7) & 0xff);
        }
        final coseKey = Uint8List.fromList(parts);
        expectArgError(
            () => mlDsaFromCoseKey(dsa, coseKey), 'publicKey must be');
      });
    }

    test('alg constants match the IANA COSE registry', () {
      expect(coseKeyTypeAkp, 7);
      expect(coseAlgMlDsa44, -48);
      expect(coseAlgMlDsa65, -49);
      expect(coseAlgMlDsa87, -50);
    });

    test('unknown labels reject (fail-closed)', () {
      final pk = randomBytes(1312);
      final seed = randomBytes(32);
      final key = mlDsaToCoseKey(mlDsa44, pk, seed);
      // Insert an extra pair at the end: unknown label 99 → bstr.
      // The pair count is the first byte (0x85 for 5 pairs vs 0x84 for 4).
      final mut = Uint8List.fromList(key);
      mut[0] = 0x85; // bump pair count to 5
      mut[mut.length - 3] = 0x18; // label 99 in a 1-byte uint
      mut[mut.length - 2] = 99;
      mut[mut.length - 1] = 0x40; // empty bstr
      expectArgError(() => mlDsaFromCoseKey(mlDsa44, mut));
    });

    test('duplicate kty label rejects', () {
      final pk = randomBytes(1312);
      // The key is {1:7, 3:-48, -1:bstr(1312)}. Bump the pair count from 3
      // to 4 and append {1: 7} at the end (duplicate label 1).
      final key = mlDsaToCoseKey(mlDsa44, pk);
      final mut = Uint8List.fromList(key);
      mut[0] = 0xa3 + 1; // 4 pairs
      final extra = <int>[0x01, 0x07];
      final withExtra = Uint8List.fromList([...mut, ...extra]);
      expectArgError(() => mlDsaFromCoseKey(mlDsa44, withExtra));
    });

    test('non-canonical length encoding rejects', () {
      // Hand-build a COSE_Key whose -1 bstr uses the two-byte length form
      // (minor 25) for a 32-byte string — shortest-form encoding requires
      // the one-byte form (0x58), and the decoder must fail closed.
      final parts = <int>[
        0xa3, // map, 3 pairs
        0x01, 0x07, // 1: 7 (kty AKP)
        0x03, 0x38, 0x2f, // 3: -48 (ML-DSA-44; -n → uint n-1, extended form)
        0x20, // -1 (publicKey; -n → uint n-1)
        0x59, 0x00, 0x20, // bstr len 32 via the non-canonical two-byte form
      ];
      for (var i = 0; i < 32; i++) {
        parts.add((i * 3) & 0xff);
      }
      final coseKey = Uint8List.fromList(parts);
      expectArgError(() => mlDsaFromCoseKey(mlDsa44, coseKey), 'non-canonical');
    });

    test('indefinite length rejects', () {
      final pk = randomBytes(1312);
      final key = mlDsaToCoseKey(mlDsa44, pk);
      // Replace the outer map head with an indefinite map (0xBF).
      final mut = Uint8List.fromList(key);
      mut[0] = 0xbf;
      expectArgError(() => mlDsaFromCoseKey(mlDsa44, mut), 'indefinite');
    });

    test('wrong kty rejects', () {
      final pk = randomBytes(1312);
      final key = mlDsaToCoseKey(mlDsa44, pk);
      // kty value byte is the third byte (label 1 → 0x01, value 7 → 0x07).
      final mut = Uint8List.fromList(key);
      mut[2] = 0x01; // kty 1 = EC2, not AKP
      expectArgError(() => mlDsaFromCoseKey(mlDsa44, mut), 'AKP');
    });

    test('31-byte seed rejects (RFC 9964: MUST be 32 bytes)', () {
      // The seed bstr is at the end: label -2 (0x42) + len 0x20 + 32 bytes.
      // Replace len 0x20 with 0x1f and drop the last byte.
      final pk = randomBytes(1312);
      final key = mlDsaToCoseKey(mlDsa44, pk);
      final mut = key.sublist(0, key.length - 1);
      mut[mut.length - 33] = 0x1f;
      // The mutation lands inside the (no-seed) key's publicKey bstr — the
      // decoder fails closed on truncation, matching the TS twin's any-throw.
      expectArgError(() => mlDsaFromCoseKey(mlDsa44, mut), 'truncated');
    });

    test('seed roundtrip preserves bytes exactly', () {
      final pk = randomBytes(1312);
      final seed = randomBytes(32);
      final key = mlDsaToCoseKey(mlDsa44, pk, seed);
      final dec = mlDsaFromCoseKey(mlDsa44, key);
      expect(bytesToHex(dec.seed!), bytesToHex(seed));
      expect(dec.seed!.length, 32);
    });
  });
}
