// Phase 0 gate: SHA-3/SHAKE against official NIST values and edge cases.
// The full CAVP KAT files land in ../../vectors/hashes via fetch-vectors;
// these inline cases are the always-on smoke layer.

import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

void main() {
  group('sha3', () {
    test('empty input known answers', () {
      // NIST examples for zero-length messages (verified against
      // OpenSSL/Python hashlib FIPS 202 implementations).
      expect(
        bytesToHex(sha3_256([Uint8List(0)])),
        'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
      );
      expect(
        bytesToHex(sha3_384([Uint8List(0)])),
        '0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a'
        'c3713831264adb47fb6bd1e058d5f004',
      );
      expect(
        bytesToHex(sha3_512([Uint8List(0)])),
        'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6'
        '15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
      );
    });
    test('short message known answer', () {
      // SHA3-256("abc") per NIST examples.
      expect(
        bytesToHex(sha3_256([hexToBytes('616263')])),
        '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
      );
    });
    test('streaming absorb equals one-shot', () {
      final msg = randomBytes(1000);
      final oneShot = sha3_256([msg]);
      final spongeParts = <Uint8List>[];
      for (var i = 0; i < msg.length; i += 7) {
        spongeParts.add(
          Uint8List.sublistView(msg, i, min(i + 7, msg.length)),
        );
      }
      expect(sha3_256(spongeParts), oneShot);
    });
  });

  group('shake', () {
    test('SHAKE128("") 32-byte known answer', () {
      expect(
        bytesToHex(shake128([Uint8List(0)], 32)),
        '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26',
      );
    });
    test('SHAKE256("") 32-byte known answer', () {
      expect(
        bytesToHex(shake256([Uint8List(0)], 32)),
        '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f',
      );
    });
    test('SHAKE128("abc...") variable output lengths stay consistent', () {
      // First 16 bytes of a longer squeeze must equal a short squeeze.
      final short = shake128([Uint8List.fromList('abc'.codeUnits)], 16);
      final long = shake128([Uint8List.fromList('abc'.codeUnits)], 64);
      expect(long.sublist(0, 16), short);
    });
    test('streaming squeeze continues one output stream', () {
      final xof = ShakeXof.shake256()..absorbFinal();
      final a = xof.squeeze(37);
      final b = xof.squeeze(53);
      final whole = shake256([Uint8List(0)], 37 + 53);
      expect(whole.sublist(0, 37), a);
      expect(whole.sublist(37), b);
    });
    test('multi-chunk absorb with odd sizes crosses block boundaries', () {
      // 1+167+168+169+3+142+50+0 = 700 — deliberately straddles the 136- and
      // 168-byte SHAKE rate boundaries with off-by-one chunk edges.
      final msg = randomBytes(700);
      final parts = <Uint8List>[];
      var i = 0;
      for (final size in [1, 167, 168, 169, 3, 142, 50, 0]) {
        parts.add(Uint8List.sublistView(msg, i, i + size));
        i += size;
      }
      expect(shake256(parts, 32), shake256([msg], 32));
      expect(shake128(parts, 32), shake128([msg], 32));
    });
  });

  group('utils', () {
    test('concatBytes / xorBytes / bytesEqual', () {
      expect(concatBytes([hexToBytes('0102'), hexToBytes('03')]),
          hexToBytes('010203'));
      expect(
          xorBytes(hexToBytes('ff00'), hexToBytes('0f0f')), hexToBytes('f00f'));
      expect(bytesEqual(hexToBytes('aa'), hexToBytes('aa')), isTrue);
      expect(bytesEqual(hexToBytes('aa'), hexToBytes('ab')), isFalse);
    });
    test('hex roundtrip', () {
      final bytes = randomBytes(97);
      expect(hexToBytes(bytesToHex(bytes)), bytes);
    });
    test('wipe zeroes the array', () {
      final bytes = randomBytes(16);
      wipe(bytes);
      expect(bytes.every((b) => b == 0), isTrue);
    });
  });

  // FIPS 180-4 §5.1.1 regression: the padding block carries the FULL 64-bit
  // message length — a zeroed high word silently corrupts every digest from
  // 2^29 bytes (512 MiB) up. Reference digests generated with CPython's
  // hashlib (independent implementation); the +55 and +63 cases exercise
  // both padding branches (terminator fits / spills to a second block).
  group('sha2 64-bit length field at and beyond 2^29 bytes', () {
    const cases = <(int mib, int extra, String want)>[
      (
        512,
        0,
        '9acca8e8c22201155389f65abbf6bc9723edc7384ead80503839f49dcc56d767',
      ),
      (
        512,
        55,
        'ceaa6c09561edc188572c426a24911aec9ae03aff26bc516f30aee86a9cccb1b',
      ),
      (
        512,
        63,
        '56a7b6d087f1fee2d664d83efe237e431adc59b0f6ad50c168b75095ad3dca9a',
      ),
    ];
    for (final (mib, extra, want) in cases) {
      test('$mib MiB + $extra bytes matches the hashlib reference', () {
        final chunk = Uint8List(1 << 20);
        final h = Sha256();
        for (var i = 0; i < mib; i++) {
          h.update(chunk);
        }
        h.update(Uint8List(extra));
        expect(bytesToHex(h.digest()), want);
      });
    }
  });
}

int min(int a, int b) => a < b ? a : b;
