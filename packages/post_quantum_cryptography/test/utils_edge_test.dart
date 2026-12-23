// Edge-case tests for utils.dart helpers and the shared formatters that the
// main suites only exercise indirectly (added in the 0.3.1 batch).
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

Uint8List hexBytes(String hex) => hexToBytes(hex);

void main() {
  group('utils edge cases', () {
    test('hexToBytes rejects odd length', () {
      expect(() => hexToBytes('abc'), throwsArgumentError);
    });
    test('hexToBytes rejects invalid digits', () {
      expect(() => hexToBytes('zz'), throwsFormatException);
    });
    test('hexToBytes tolerates whitespace and underscores', () {
      expect(hexToBytes('ab cd_ef'), hexBytes('abcdef'));
    });
    test('xorBytes throws on length mismatch', () {
      expect(() => xorBytes(hexBytes('ff'), hexBytes('0000')),
          throwsArgumentError);
    });
    test('bytesEqual requires equal length (false, not throw)', () {
      expect(bytesEqual(hexBytes('ff'), hexBytes('0000')), isFalse);
    });
    test('assertLen throws with exact message shape', () {
      expect(
          () => assertLen([1, 2], 3, 'secretKey'),
          throwsA(isA<ArgumentError>().having((e) => e.message, 'message',
              'secretKey must be 3 bytes, got 2')));
    });
    test('formatContextMessage: 0x00 || len || ctx || msg', () {
      final out = formatContextMessage(hexBytes('aabb'), hexBytes('cc'));
      expect(out, hexBytes('0001ccaabb'));
      // empty context: just the two-byte prefix
      expect(
          formatContextMessage(hexBytes('aabb'), null), hexBytes('0000aabb'));
    });
    test('formatContextMessage rejects >255-byte context', () {
      expect(() => formatContextMessage(Uint8List(1), Uint8List(256)),
          throwsRangeError);
    });
    test('concatBytes of empty parts yields empty', () {
      expect(concatBytes([]), Uint8List(0));
    });
  });

  group('Sha3 streaming', () {
    test('matches one-shot over the concatenation (all widths)', () {
      final a = Uint8List.fromList(List.generate(200, (i) => i & 0xff));
      final b = Uint8List.fromList(List.generate(53, (i) => (i * 7) & 0xff));
      for (final mk in [Sha3.sha3_256, Sha3.sha3_384, Sha3.sha3_512]) {
        final h = mk()
          ..update(a)
          ..update(b);
        final streamed = h.digest();
        final expected = switch (h.outputLen) {
          32 => sha3_256([a, b]),
          48 => sha3_384([a, b]),
          _ => sha3_512([a, b]),
        };
        expect(streamed, expected);
      }
    });
    test('update after digest throws', () {
      final h = Sha3.sha3_256()..update(Uint8List(4));
      h.digest();
      expect(() => h.update(Uint8List(4)), throwsStateError);
    });
    test('double digest throws', () {
      final h = Sha3.sha3_512()..update(Uint8List(4));
      h.digest();
      expect(() => h.digest(), throwsStateError);
    });
  });
}
