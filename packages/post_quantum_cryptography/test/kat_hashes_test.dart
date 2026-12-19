// Official NIST CAVP ShortMsgKAT sweep (2048 cases per algorithm, including
// bit-level lengths) against vectors/hashes/. Uses the raw sponge so the
// padding logic is exercised at exact bit positions. Skips with a message on
// standalone checkouts so `dart pub publish --dry-run` stays clean.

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
    stdout.writeln('SKIP: vectors/hashes missing — run scripts/fetch-vectors.mjs');
    return;
  }

  group('NIST CAVP ShortMsgKATs', () {
    void runKat(String file, KeccakSponge Function() mk, int outLen) {
      final cases = parseKat(File('${vectorsDir.path}/$file').readAsStringSync());
      test('$file (${cases.length} cases)', () {
        for (final (len, msg0, expected) in cases) {
          final sponge = mk();
          // Keccak-team convention: Len counts BITS, MSB-first; Msg holds
          // ceil(Len/8) bytes with the trailing bits as zero placeholders.
          // absorbFinal(msg, bits: len) masks and pads at the exact bit.
          sponge.absorbFinal(msg0, bits: len);
          final out = _squeeze(sponge, outLen);
          if (!bytesEqual(out, expected)) {
            fail('Len=$len expected=${bytesToHex(expected)} got=${bytesToHex(out)}');
          }
        }
      });
    }

    runKat('ShortMsgKAT_SHA3-256.txt', () => KeccakSponge(rateBytes: 136, domainByte: 0x06), 32);
    runKat('ShortMsgKAT_SHA3-384.txt', () => KeccakSponge(rateBytes: 104, domainByte: 0x06), 48);
    runKat('ShortMsgKAT_SHA3-512.txt', () => KeccakSponge(rateBytes: 72, domainByte: 0x06), 64);
    runKat('ShortMsgKAT_SHAKE128.txt', () => KeccakSponge(rateBytes: 168, domainByte: 0x1f), 512);
    runKat('ShortMsgKAT_SHAKE256.txt', () => KeccakSponge(rateBytes: 136, domainByte: 0x1f), 512);
  });
}
