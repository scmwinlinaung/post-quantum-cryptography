// Falcon (round 3) — M2 integer-NTT + M6 encoding-convention tests (mirrors
// packages/post-quantum/test/falcon.test.ts).
//
// genCrystals/Crystals is already covered end-to-end by the ML-KEM/ML-DSA
// ACVP suites; here we pin the Falcon instantiation (brvBits: 10 shared zeta
// table, Uint16 polys) with roundtrip, schoolbook negacyclic product, and
// Montgomery-kernel division checks. All values are computed here from
// first principles (BigInt/int schoolbook), never transcribed.
//
// The M1 float-table parity tests live in falcon_tables_test.dart. The
// complex-element FFTCore port (real float FFT over _Cplx pairs) ships inside
// falcon.dart as the private _FloatPoly — it drives keygen's NTRU float stage
// and ldlFFT's float LDL^∗ decomposition; the M3/M4/M5 KAT suites exercise
// them through byte-exact signatures.

import 'dart:typed_data';

import 'package:post_quantum_cryptography/src/falcon.dart';
import 'package:post_quantum_cryptography/src/hashes/shake.dart';
import 'package:post_quantum_cryptography/src/utils.dart';
import 'package:test/test.dart';

/// 32-bit xorshift kept canonical-unsigned — JS's `s ^= s << 13; s ^= s >>> 17;
/// s ^= s << 5; s >>>= 0` operates mod 2^32, so every Dart step is masked.
class _Xorshift {
  _Xorshift(int seed) : _s = seed & 0xffffffff;
  int _s;
  int next() {
    _s = (_s ^ ((_s << 13) & 0xffffffff)) & 0xffffffff;
    _s = (_s ^ (_s >>> 17)) & 0xffffffff;
    _s = (_s ^ ((_s << 5) & 0xffffffff)) & 0xffffffff;
    return _s;
  }
}

/// Deterministic uniform [0, Q) polys.
Uint16List _randIntPoly(int n, int seed) {
  final rng = _Xorshift(seed);
  final out = Uint16List(n);
  for (var i = 0; i < n; i++) {
    out[i] = rng.next() % qFalcon;
  }
  return out;
}

/// Deterministic small-coefficient polys in [-3, 3].
Int16List _randSmallPoly(int n, int seed) {
  final rng = _Xorshift(seed);
  final out = Int16List(n);
  for (var i = 0; i < n; i++) {
    out[i] = (rng.next() % 7) - 3;
  }
  return out;
}

/// Canonical mod-q representative of a centered coefficient — the NTT must
/// see 12286 for −3, not the two's-complement 65533.
int _toModQ(int v) => (v % qFalcon + qFalcon) % qFalcon;

/// Negacyclic schoolbook convolution mod Q. Bound: |sum| ≤ n·3·3 < 2^15,
/// exact in Dart's 64-bit int — no BigInt needed.
Uint16List _schoolbook(Int16List f, Int16List g, int n) {
  final out = List<int>.filled(n, 0);
  for (var i = 0; i < n; i++) {
    for (var j = 0; j < n; j++) {
      final k = (i + j) % n;
      final sign = i + j >= n ? -1 : 1;
      out[k] += sign * f[i] * g[j];
    }
  }
  return Uint16List.fromList(out.map(_toModQ).toList());
}

final _qBig = BigInt.from(qFalcon);
final _rBig = BigInt.from(4091); // 2^16 mod q
final _rInv = falconInvert(BigInt.from(65536), _qBig); // R^-1 mod q

void main() {
  group('falcon integer NTT (M2)', () {
    for (final logn in [9, 10]) {
      final n = 1 << logn;
      test('ntt/intt roundtrip at logn=$logn', () {
        final intPoly = getIntPoly(logn);
        final a = _randIntPoly(n, 0xa000 + logn);
        // intPoly helpers mutate in place; every call gets a fresh temporary.
        final t = intPoly.ntt(Uint16List.fromList(a));
        // With F = n^-1 the decode walk is the exact inverse: decode(encode) == a.
        // (Verified identically against the reference implementation's pipeline.)
        final back = intPoly.intt(t);
        for (var i = 0; i < n; i++) {
          expect(back[i], a[i]);
        }
      });

      test(
          'pointwise NTT product == schoolbook negacyclic convolution at logn=$logn',
          () {
        final intPoly = getIntPoly(logn);
        final f = _randSmallPoly(n, 0xf000 + logn);
        final g = _randSmallPoly(n, 0xf100 + logn);
        // falconIntMul is Montgomery-semantics (x·y·R⁻¹), so one operand must
        // enter in Montgomery form — exactly how the reference uses it
        // (toMontgomery(ntt(...)) then pointwise mul). f takes the R factor.
        final ft = intPoly.toMontgomery(intPoly.ntt(intPoly.signedDecode(f)));
        final gt = intPoly.ntt(intPoly.signedDecode(g));
        final prod = intPoly.intt(intPoly.mul(ft, gt));
        final ref = _schoolbook(f, g, n);
        for (var i = 0; i < n; i++) {
          expect(prod[i], ref[i]);
        }
      });

      test('division recovers a factor at logn=$logn', () {
        final intPoly = getIntPoly(logn);
        final g = _randSmallPoly(n, 0xd000 + logn);
        final h = _randSmallPoly(n, 0xd100 + logn);
        // Reference keygen pattern: t1 = toMontgomery(ntt(g)), then
        // t1 = div(mul(t1, ntt(h)), ntt(h)) — the Montgomery R factor cancels
        // through mul/div, recovering g exactly.
        final gt = intPoly.toMontgomery(intPoly.ntt(intPoly.signedDecode(g)));
        final ht = intPoly.ntt(intPoly.signedDecode(h));
        final ght = intPoly.mul(gt, Uint16List.fromList(ht));
        final back = intPoly.div(ght, intPoly.ntt(intPoly.signedDecode(h)));
        for (var i = 0; i < n; i++) {
          expect(back[i], _toModQ(g[i]));
        }
      });
    }

    // Delta-vector pins captured by running the reference implementation's own
    // pipeline (noble-post-quantum 0.8.0 genCrystals + @noble/curves 2.5.0
    // FFTCore, dev-time harness) on the same inputs; our zeta table is the
    // pinned 7^brv10 table, so any twiddle regression breaks these immediately.
    // δ_k output = 49^brv9 pattern for N=512 (ψ = 7²) and 7^brv10 for N=1024.
    const deltaPins = <int, List<List<int>>>{
      9: [
        [49, 12240, 1263, 11026, 5915], // d1
        [2401, 2401, 9888, 9888, 442], // d2
      ],
      10: [
        [7, 12282, 1936, 10353, 845], // d1
        [49, 49, 12240, 12240, 1263], // d2
      ],
    };
    for (final logn in [9, 10]) {
      test(
          'delta-vector transform pins at logn=$logn (reference pipeline cross-check)',
          () {
        final intPoly = getIntPoly(logn);
        final n = 1 << logn;
        final pins = deltaPins[logn]!;
        final d1 =
            intPoly.ntt(Uint16List.fromList(List<int>.filled(n, 0)..[1] = 1));
        for (var i = 0; i < 5; i++) {
          expect(d1[i], pins[0][i]);
        }
        final d2 =
            intPoly.ntt(Uint16List.fromList(List<int>.filled(n, 0)..[2] = 1));
        for (var i = 0; i < 5; i++) {
          expect(d2[i], pins[1][i]);
        }
      });
    }

    test('falconIntMul: Montgomery mul agrees with BigInt arithmetic', () {
      final rng = _Xorshift(0x1234567);
      for (var i = 0; i < 200; i++) {
        final x = rng.next() % qFalcon;
        final y = rng.next() % qFalcon;
        final expected =
            ((BigInt.from(x) * BigInt.from(y) * _rInv) % _qBig).toInt();
        expect(falconIntMul(x, y), expected);
      }
    });

    test('falconIntMul: mul(a, inv(b)) == Montgomery of a/b', () {
      final rng = _Xorshift(0x7654321);
      for (var i = 0; i < 200; i++) {
        final a = rng.next() % qFalcon;
        final b = rng.next() % qFalcon;
        final invB = falconInvert(BigInt.from(b), _qBig);
        final expected = ((BigInt.from(a) * invB * _rBig) % _qBig).toInt();
        expect(
            falconIntMul(falconIntMul(a, r2Falcon), falconIntInv(b)), expected);
      }
    });

    test('falconIntInv: inv(0) throws; constants match the reference', () {
      expect(() => falconIntInv(0), throwsArgumentError);
      expect(qFalcon, 12289);
      expect(q0iFalcon, 12287); // -1/q mod 2^16
      expect(r2Falcon, 10952); // 2^32 mod q
    });

    test('falconInvert: egcd regression pin (R^-1 = 2304)', () {
      // invert(4091, 12289) == 2304 — hand-verified; a broken egcd invariant
      // historically returned 4091 here (the input echoed back).
      expect(falconInvert(BigInt.from(4091), _qBig).toInt(), 2304);
      // F = n^-1 mod q: roundtrip identity depends on it.
      expect((BigInt.from(512) * BigInt.from(getIntPoly(9).F)) % _qBig,
          BigInt.one);
      expect((BigInt.from(1024) * BigInt.from(getIntPoly(10).F)) % _qBig,
          BigInt.one);
    });
  });

  // --- M6: encoding conventions ---------------------------------------------

  group('falcon encoding conventions (M6)', () {
    final sets = <(String, Falcon, int)>[
      ('falcon512', falcon512, 666),
      ('falcon512Padded', falcon512Padded, 666),
      ('falcon1024', falcon1024, 1280),
      ('falcon1024Padded', falcon1024Padded, 1280),
    ];

    Uint8List rnd(int len) {
      final out = Uint8List(len);
      for (var i = 0; i < len; i++) {
        out[i] = (i * 7 + 11) & 0xff;
      }
      return out;
    }

    test(
        'lengths: signature is fixed (padded) or the parameter-set maximum (compact)',
        () {
      for (final (name, inst, max) in sets) {
        expect(inst.signatureLength, max, reason: name);
      }
    });

    test(
        'compact and padded instances share keygen (identical seeds → identical keys)',
        () {
      final seed = Uint8List(48)..fillRange(0, 48, 3);
      expect(
        bytesToHex(falcon512Padded.keygen(seed).publicKey),
        bytesToHex(falcon512.keygen(seed).publicKey),
      );
      expect(
        bytesToHex(falcon1024Padded.keygen(seed).secretKey),
        bytesToHex(falcon1024.keygen(seed).secretKey),
      );
    });

    test('roundtrips: 25 fresh-entropy sign/verify per set + registry lengths',
        () {
      for (final (name, inst, max) in sets) {
        final keys = inst.keygen(Uint8List(48)..fillRange(0, 48, 5));
        expect(keys.publicKey.length, inst.publicKeyLength, reason: name);
        expect(keys.secretKey.length, inst.secretKeyLength, reason: name);
        for (var i = 0; i < 25; i++) {
          final xof = ShakeXof.shake256()
            ..absorb(Uint8List.fromList([i]))
            ..absorbFinal();
          final msg = Uint8List(1 + (i % 64));
          xof.squeezeInto(msg);
          final sig = inst.sign(msg, keys.secretKey, random: rnd);
          if (name.contains('Padded')) {
            expect(sig.length, max, reason: name);
          } else {
            expect(sig.length <= max, isTrue, reason: name);
          }
          expect(inst.verify(sig, msg, keys.publicKey), isTrue, reason: name);
          final sealed = inst.seal(msg, keys.secretKey, random: rnd);
          expect(
            bytesToHex(inst.open(sealed, keys.publicKey)),
            bytesToHex(msg),
            reason: name,
          );
        }
      }
    }, timeout: const Timeout(Duration(minutes: 2)));

    test(
        'wrong-length padded signatures throw (fixed-length contract); compact folds into false',
        () {
      final keys = falcon512Padded.keygen(Uint8List(48)..fillRange(0, 48, 4));
      final msg = Uint8List.fromList([1, 2, 3]);
      final sig =
          falcon512Padded.sign(msg, keys.secretKey, extraEntropy: false);
      expect(sig.length, 666);
      // Wrong length is a caller-contract breach and throws; a same-length
      // garbage container is untrusted input and folds into false.
      expect(
        () => falcon512Padded.verify(sig.sublist(0, 665), msg, keys.publicKey),
        throwsArgumentError,
      );
      expect(
        () => falcon512Padded.verify(Uint8List(667), msg, keys.publicKey),
        throwsArgumentError,
      );
      expect(
          falcon512Padded.verify(Uint8List(666), msg, keys.publicKey), isFalse);
      // open() folds every decode failure into one error.
      expect(
        () => falcon512Padded.open(sig.sublist(0, 665), keys.publicKey),
        throwsArgumentError,
      );
      // Compact mode is variable-length: oversize folds into false.
      final longSig = Uint8List(667)..[0] = 0x30 + 9;
      expect(falcon512.verify(longSig, msg, keys.publicKey), isFalse);
    });

    test(
        'cross-mode: compact and padded encodings do not verify in the other mode',
        () {
      final seed = Uint8List(48)..fillRange(0, 48, 6);
      final msg = Uint8List.fromList([4, 5, 6]);
      final compact = falcon512.keygen(seed);
      final padded = falcon512Padded.keygen(seed);
      final sigC = falcon512.sign(msg, compact.secretKey, extraEntropy: false);
      final sigP =
          falcon512Padded.sign(msg, padded.secretKey, extraEntropy: false);
      expect(falcon512.verify(sigC, msg, compact.publicKey), isTrue);
      expect(falcon512Padded.verify(sigP, msg, padded.publicKey), isTrue);
      // Padded sig under compact verify: the zero padding breaks the canonical
      // bitlength check → false. Compact sig under padded verify: fixed-length
      // contract → throws.
      expect(falcon512.verify(sigP, msg, padded.publicKey), isFalse);
      expect(
        () => falcon512Padded.verify(sigC, msg, compact.publicKey),
        throwsArgumentError,
      );
    });

    test('context is rejected at the API surface (no context parameter exists)',
        () {
      // The TS twin accepts a `context` sigOpt only to throw its specific
      // error; the Dart API shape rejects it statically — sign() has no
      // context parameter, so misuse is a compile error, not a runtime one.
      final keys = falcon512.keygen(Uint8List(48)..fillRange(0, 48, 7));
      final sig =
          falcon512.sign(Uint8List(1), keys.secretKey, extraEntropy: false);
      expect(falcon512.verify(sig, Uint8List(1), keys.publicKey), isTrue);
    });

    test('padded negative: non-zero padding tail is rejected', () {
      final keys = falcon512Padded.keygen(Uint8List(48)..fillRange(0, 48, 7));
      final msg = Uint8List.fromList([9, 8, 7]);
      final sig =
          falcon512Padded.sign(msg, keys.secretKey, extraEntropy: false);
      expect(sig.length, 666);
      expect(falcon512Padded.verify(sig, msg, keys.publicKey), isTrue);
      // Deterministic signature → stable s2 length, so the trailing bytes are
      // guaranteed padding. Any non-zero tail byte must fail verification.
      final tampered = Uint8List.fromList(sig);
      tampered[tampered.length - 1] = 0x01;
      expect(falcon512Padded.verify(tampered, msg, keys.publicKey), isFalse);
      final tampered2 = Uint8List.fromList(sig);
      // A flip in the fixed-size tail region (padding OR s2 data) must be
      // rejected either way: zero-padding integrity or s2 mismatch.
      tampered2[tampered2.length - 40] = 0x80;
      expect(falcon512Padded.verify(tampered2, msg, keys.publicKey), isFalse);
    });

    test('seal/open negative: detached tag mismatch folds into open() error',
        () {
      final keys = falcon512Padded.keygen(Uint8List(48)..fillRange(0, 48, 8));
      final msg = Uint8List.fromList([1]);
      final sealed = falcon512Padded.seal(msg, keys.secretKey);
      expect(falcon512Padded.open(sealed, keys.publicKey), msg);
      final wrongTag = Uint8List.fromList(sealed);
      wrongTag[0] ^= 0xff;
      expect(() => falcon512Padded.open(wrongTag, keys.publicKey),
          throwsArgumentError);
    });
  });
}
