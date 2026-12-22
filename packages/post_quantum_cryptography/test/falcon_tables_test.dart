// Falcon (round 3) — M1 float-core tests (mirrors packages/post-quantum/test/
// falcon.test.ts).
//
// Table parity: every binary64 constant in lib/src/falcon_tables.dart is
// pinned bit-for-bit (u64 payloads) against the official round-3 reference
// sources vendored under vectors/falcon/round3/ — the fpr.h scalar tables and
// the fpr.c GM table, sha256-verified at fetch time by scripts/fetch-vectors.mjs
// (provenance chain: vectors/falcon/README.md → official Falcon-Round3.zip).
// Both sides of each comparison are parsed at test time; nothing here is
// transcribed from memory.
//
// The 200 round-3 KATs are the end-to-end oracle for the full algorithm
// (later milestones); these direct pins catch a table regression before any
// signature runs.

import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/src/falcon_tables.dart';
import 'package:post_quantum_cryptography/src/hashes/shake.dart';
import 'package:post_quantum_cryptography/src/utils.dart';
import 'package:test/test.dart';

final fprH = File('../../vectors/falcon/round3/fpr.h').readAsStringSync();
final fprC = File('../../vectors/falcon/round3/fpr.c').readAsStringSync();

/// Parse a `const fpr name[] = { ... };` block into u64 payload BigInts.
List<BigInt> fprTable(String src, String name) {
  final m =
      RegExp('(?:static const|const) fpr $name\\[\\] = \\{([\\s\\S]*?)\\};')
          .firstMatch(src);
  if (m == null) throw Exception('fpr table $name not found');
  return RegExp(r'(\d+)U?')
      .allMatches(m.group(1)!)
      .map((d) => BigInt.parse(d.group(1)!))
      .toList();
}

/// Scalar `static const fpr name = <literal>;` from fpr.h.
BigInt fprScalar(String src, String name) {
  final m = RegExp('static const fpr $name = (\\d+)U?;').firstMatch(src);
  if (m == null) throw Exception('fpr scalar $name not found');
  return BigInt.parse(m.group(1)!);
}

/// Exact u64 payload of a binary64 double, normalized to unsigned 64-bit
/// (negative sign-bit patterns come back as negative Dart ints).
BigInt bitsOf(double x) {
  final bd = ByteData(8)..setFloat64(0, x);
  return BigInt.from(bd.getUint64(0)).toUnsigned(64);
}

/// Finite, non-zero, normal (exponent field 1..2046) — Falcon never touches
/// 0/inf/nan/subnormals outside the documented zero placeholders.
bool isNormalNonZero(double x) {
  if (!x.isFinite || x == 0.0) return false;
  final bits = bitsOf(x);
  final exponent = (bits >> 52) & BigInt.from(0x7ff);
  return exponent != BigInt.zero && exponent != BigInt.from(0x7ff);
}

void main() {
  group('falcon tables vs round-3 reference (u64 parity)', () {
    test('INV_SIGMA matches fpr_inv_sigma bit-for-bit', () {
      final ref = fprTable(fprH, 'fpr_inv_sigma');
      expect(ref, hasLength(11));
      expect(invSigma, hasLength(11));
      for (var i = 0; i < 11; i++) {
        expect(bitsOf(invSigma[i]), ref[i]);
      }
    });

    test('SIGMA_MIN matches fpr_sigma_min bit-for-bit', () {
      final ref = fprTable(fprH, 'fpr_sigma_min');
      expect(ref, hasLength(11));
      expect(sigmaMin, hasLength(11));
      for (var i = 0; i < 11; i++) {
        expect(bitsOf(sigmaMin[i]), ref[i]);
      }
    });

    test('BNORM_MAX matches fpr_bnorm_max bit-for-bit', () {
      expect(bitsOf(bnormMax), fprScalar(fprH, 'fpr_bnorm_max'));
    });

    test('COMPLEX_ROOTS matches fpr_gm_tab bit-for-bit (2048 doubles)', () {
      final ref = fprTable(fprC, 'fpr_gm_tab');
      expect(ref, hasLength(2048));
      expect(complexRoots, hasLength(2048));
      for (var i = 0; i < 2048; i++) {
        expect(bitsOf(complexRoots[i]), ref[i]);
      }
    });

    test('COMPLEX_ROOTS digest canary matches the reference self-check', () {
      // Same pin the reference implementation asserts at module init over the
      // raw little-endian binary64 payload bytes (byte-swapped per-lane only
      // on big-endian hosts, which none of the supported platforms are).
      final u8 = complexRoots.buffer.asUint8List();
      expect(
        bytesToHex(shake256([u8], 32)),
        'f45a496cf56ccc6e3e3395a20209206d81d71a7905a661447bd5bc0e24e0af1e',
      );
    });

    test(
        'all float tables are finite normal non-zero doubles (except the zero placeholders)',
        () {
      // gm_tab's first three entries are +0.0, +0.0 and −0.0 in the reference
      // itself (index 0 unused by the forward schedule); every other entry is
      // a finite, normal, non-zero binary64.
      final audits = <(String, List<double>, List<int>)>[
        ('INV_SIGMA', invSigma, [0]),
        ('SIGMA_MIN', sigmaMin, [0]),
        ('COMPLEX_ROOTS', complexRoots, [0, 1, 2]),
      ];
      for (final (name, table, skipIdx) in audits) {
        for (var i = 0; i < table.length; i++) {
          // Value check only: the u64 parity test above already pins exact bits.
          if (skipIdx.contains(i)) {
            expect(table[i] == 0.0, isTrue);
          } else if (!isNormalNonZero(table[i])) {
            throw Exception('$name[$i] is not a finite normal double');
          }
        }
      }
    });
  });
}
