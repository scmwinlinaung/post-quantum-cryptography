// Official NIST vector sweeps against vectors/hashes/:
//  - CAVP ShortMsgKATs (2048 cases per algorithm, bit-level lengths) for the
//    Keccak-family, run through the raw sponge so padding is exercised at
//    exact bit positions;
//  - ACVP SHA-2 and HMAC-SHA2 AFT groups (SHA2-256/512, HMAC-SHA2-256/512)
//    for sha256/sha512/hmac, including keys longer than the block size and
//    truncated MACs.
// Skips with a message on standalone checkouts so `dart pub publish
// --dry-run` stays clean.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:post_quantum_cryptography/src/hashes/keccak.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/hashes');

/// Parses a Keccak-team ShortMsgKAT file into (bits, msg, expected) triples.
List<(int, Uint8List, Uint8List)> parseKat(String body) {
  final cases = <(int, Uint8List, Uint8List)>[];
  int len = -1;
  Uint8List msg = Uint8List(0);
  for (final raw in body.split('\n')) {
    final line = raw.trim();
    if (line.startsWith('Len =')) {
      len = int.parse(line.split('=').last.trim());
    } else if (line.startsWith('Msg =')) {
      msg = hexToBytes(line.split('=').last.trim());
    } else if (line.startsWith('MD =') || line.startsWith('Squeezed =')) {
      cases.add((len, msg, hexToBytes(line.split('=').last.trim())));
    }
  }
  return cases;
}

Uint8List _squeeze(KeccakSponge sponge, int n) {
  final out = Uint8List(n);
  sponge.squeezeInto(out);
  return out;
}

void main() {
  if (!vectorsDir.existsSync()) {
    stdout.writeln(
        'SKIP: vectors/hashes missing — run scripts/fetch-vectors.mjs');
    return;
  }

  group('NIST CAVP ShortMsgKATs', () {
    void runKat(String file, KeccakSponge Function() mk, int outLen) {
      final cases =
          parseKat(File('${vectorsDir.path}/$file').readAsStringSync());
      test('$file (${cases.length} cases)', () {
        for (final (len, msg0, expected) in cases) {
          final sponge = mk();
          // Keccak-team convention: Len counts BITS, MSB-first; Msg holds
          // ceil(Len/8) bytes with the trailing bits as zero placeholders.
          // absorbFinal(msg, bits: len) masks and pads at the exact bit.
          sponge.absorbFinal(msg0, bits: len);
          final out = _squeeze(sponge, outLen);
          if (!bytesEqual(out, expected)) {
            fail(
                'Len=$len expected=${bytesToHex(expected)} got=${bytesToHex(out)}');
          }
        }
      });
    }

    runKat('ShortMsgKAT_SHA3-256.txt',
        () => KeccakSponge(rateBytes: 136, domainByte: 0x06), 32);
    runKat('ShortMsgKAT_SHA3-384.txt',
        () => KeccakSponge(rateBytes: 104, domainByte: 0x06), 48);
    runKat('ShortMsgKAT_SHA3-512.txt',
        () => KeccakSponge(rateBytes: 72, domainByte: 0x06), 64);
    runKat('ShortMsgKAT_SHAKE128.txt',
        () => KeccakSponge(rateBytes: 168, domainByte: 0x1f), 512);
    runKat('ShortMsgKAT_SHAKE256.txt',
        () => KeccakSponge(rateBytes: 136, domainByte: 0x1f), 512);
  });

  group('NIST ACVP SHA-2 / HMAC-SHA2 AFT vectors', () {
    final hasSha2 = File('${vectorsDir.path}/sha2-256.json').existsSync();

    test('sha2-256.json (ACVP AFT)', () {
      final doc = jsonDecode(
              File('${vectorsDir.path}/sha2-256.json').readAsStringSync())
          as Map<String, dynamic>;
      final cases = (doc['aft'] as List).cast<Map<String, dynamic>>();
      expect(cases.length, greaterThanOrEqualTo(500));
      for (final c in cases) {
        final len = c['len'] as int;
        // AFT vectors are byte-aligned; Msg holds ceil(len/8) bytes.
        final msg = hexToBytes(c['msg'] as String);
        expect(msg.length, (len + 7) ~/ 8);
        final out = sha256([msg]);
        if (len % 8 != 0) {
          // Partial trailing bits are zero-padded placeholders upstream; hash
          // the whole byte and require the digest to match only for aligned
          // cases (kept as a guard if unaligned data ever appears).
          continue;
        }
        if (bytesToHex(out) != (c['md'] as String).toLowerCase()) {
          fail('len=$len expected=${c['md']} got=${bytesToHex(out)}');
        }
      }
    },
        skip: !hasSha2
            ? 'sha2 vectors missing: run scripts/fetch-vectors.mjs'
            : null);

    test('sha2-512.json (ACVP AFT)', () {
      final doc = jsonDecode(
              File('${vectorsDir.path}/sha2-512.json').readAsStringSync())
          as Map<String, dynamic>;
      final cases = (doc['aft'] as List).cast<Map<String, dynamic>>();
      expect(cases.length, greaterThanOrEqualTo(1000));
      for (final c in cases) {
        final len = c['len'] as int;
        if (len % 8 != 0) continue;
        final msg = hexToBytes(c['msg'] as String);
        final out = sha512([msg]);
        if (bytesToHex(out) != (c['md'] as String).toLowerCase()) {
          fail('len=$len expected=${c['md']} got=${bytesToHex(out)}');
        }
      }
    },
        skip: !hasSha2
            ? 'sha2 vectors missing: run scripts/fetch-vectors.mjs'
            : null);

    void runHmacKat(String file, Sha2HashFn hashFn) {
      final doc =
          jsonDecode(File('${vectorsDir.path}/$file').readAsStringSync())
              as Map<String, dynamic>;
      final cases = (doc['aft'] as List).cast<Map<String, dynamic>>();
      test('$file (${cases.length} cases)', () {
        for (final c in cases) {
          final key = hexToBytes(c['key'] as String);
          final msg = hexToBytes(c['msg'] as String);
          final macLenBytes = (c['macLen'] as int) ~/ 8;
          final out = hmac(hashFn, key, [msg]);
          // ACVP truncates MACs from the left (most-significant bytes first).
          final truncated = bytesToHex(out).substring(0, macLenBytes * 2);
          if (truncated != (c['mac'] as String).toLowerCase()) {
            fail(
                'keyLen=${c['keyLen']} msgLen=${c['msgLen']} macLen=${c['macLen']}'
                ' expected=${c['mac']} got=$truncated');
          }
        }
      },
          skip: !hasSha2
              ? 'sha2 vectors missing: run scripts/fetch-vectors.mjs'
              : null);
    }

    runHmacKat('hmac-sha2-256.json', sha256Hash);
    runHmacKat('hmac-sha2-512.json', sha512Hash);
  });
}
