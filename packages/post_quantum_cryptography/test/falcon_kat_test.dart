// Falcon (round 3) — M3 keygen + M4 verify + M5 sign KATs (Dart twin of
// packages/post-quantum/test/falcon-kat.test.ts).
//
// Byte-exact against the official round-3 KATs (100 vectors per parameter
// set) and the PQClean clean-implementation NISTKATs (1 vector per set, which
// also exercise the padded instances — padded keys are identical to compact).
//
// The KAT protocol (vectors/falcon/README.md): each case's 48-byte `seed`
// instantiates the NIST AES256-CTR DRBG from the submission's katrng.c
// (vendored + sha256-pinned); the FIRST 48-byte draw is the keygen seed —
// the .rsp seed field itself is not. Later draws of the same stream feed
// signing randomness (used by the M5 sign KATs). test/drbg.dart is a
// line-for-line port of the vendored katrng.c; its AES tables are
// script-extracted from the twin's drbg.ts and re-verified below against
// katrng.c's own array literals on every run.
//
// Falcon keygen is implementation-specific (the spec under-specifies the
// NTRU solve), so these vectors pin THIS library's keygen — sign/verify
// remain portable across conformant implementations. The 200 byte-exact
// keypairs are the cross-library reference: noble-post-quantum 0.8.0 passes
// the identical loop (its test/falcon.test.ts).

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/src/falcon.dart';
import 'package:post_quantum_cryptography/src/hashes/sha2.dart';
import 'package:post_quantum_cryptography/src/hashes/shake.dart';
import 'package:post_quantum_cryptography/src/utils.dart';
import 'package:test/test.dart';

import 'drbg.dart';

Uint8List _hexToBytes(String h) {
  final out = Uint8List(h.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(h.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}

class _KatVector {
  _KatVector(this.count, this.seed, this.pk, this.sk, this.msg, this.sm);

  final int count;
  final Uint8List seed;
  final Uint8List pk;
  final Uint8List sk;
  final Uint8List msg;
  final Uint8List sm;
}

/// Parse a round-3/PQClean KAT file into structured vectors (hex is
/// case-insensitive). Signature fields only exist in the round-3 .rsp files
/// (PQClean NISTKATs are keygen-only); the verify suites load with
/// [withSig].
List<_KatVector> _loadKat(String file, {bool withSig = false}) {
  final src = File('../../vectors/falcon/$file').readAsStringSync();
  final out = <_KatVector>[];
  for (final block in src.split('\n\n')) {
    String? field(String k) => RegExp('^$k = ([0-9a-fA-F]*)\$', multiLine: true)
        .firstMatch(block)
        ?.group(1);
    final seed = field('seed');
    final pk = field('pk');
    final sk = field('sk');
    final count =
        RegExp(r'^count = (\d+)$', multiLine: true).firstMatch(block)?.group(1);
    if (seed == null || pk == null || sk == null) continue;
    out.add(
      _KatVector(
        int.parse(count ?? '0'),
        _hexToBytes(seed),
        _hexToBytes(pk),
        _hexToBytes(sk),
        withSig ? _hexToBytes(field('msg')!) : Uint8List(0),
        withSig ? _hexToBytes(field('sm')!) : Uint8List(0),
      ),
    );
  }
  return out;
}

/// Deterministic keygen comparison for one vector: seed → DRBG → 48B → keys.
void _checkVector(Falcon inst, _KatVector t) {
  final rng = aes256CtrDrbg(t.seed);
  final realSeed = rng(48);
  final keys = inst.keygen(realSeed);
  expect(bytesToHex(keys.secretKey), bytesToHex(t.sk));
  expect(bytesToHex(keys.publicKey), bytesToHex(t.pk));
  // getPublicKey must recover pk from the encoded secret key byte-exactly.
  expect(bytesToHex(inst.getPublicKey(keys.secretKey)), bytesToHex(t.pk));
}

/// Machine-checks the DRBG port's tables against the vendored katrng.c array
/// literals (belt-and-suspenders over the script extraction: a single wrong
/// nibble fails here before any vector comparison).
void _verifyDrbgTablesAgainstC() {
  final src = File('../../vectors/falcon/round3/katrng.c').readAsStringSync();
  List<int> parseCArray(String name) {
    final m = RegExp(r'\b' + name + r'\[\]\s*=\s*\{([^}]*)\};').firstMatch(src);
    if (m == null) throw StateError('C array $name not found');
    // int.parse rejects a 0x prefix under an explicit radix, so rely on its
    // auto-detection of the C literals instead.
    return RegExp('0x[0-9a-fA-F]+')
        .allMatches(m.group(1)!)
        .map((m) => int.parse(m.group(0)!))
        .toList();
  }

  final cS = parseCArray('S');
  final cRcon = parseCArray('Rcon');
  final cSsm0 = parseCArray('Ssm0');
  expect(cS, hasLength(sBox.length), reason: 'S length');
  expect(cRcon, hasLength(rcon.length), reason: 'Rcon length');
  expect(cSsm0, hasLength(ssm0.length), reason: 'Ssm0 length');
  for (var i = 0; i < sBox.length; i++) {
    expect(sBox[i], cS[i], reason: 'S[$i]');
  }
  for (var i = 0; i < rcon.length; i++) {
    expect(rcon[i], cRcon[i], reason: 'Rcon[$i]');
  }
  for (var i = 0; i < ssm0.length; i++) {
    expect(ssm0[i], cSsm0[i], reason: 'Ssm0[$i]');
  }
}

void main() {
  group('drbg tables vs vendored katrng.c', () {
    test('S / Rcon / Ssm0 entry-by-entry', _verifyDrbgTablesAgainstC);
  });

  // Chunk size mirrors the twin: each vector costs a full keygen, and chunked
  // tests keep individual failures localized and timeouts generous.
  const chunk = 10;

  group('falcon round-3 KAT keygen (byte-exact)', () {
    test('falcon512: 100 vectors present', () {
      expect(_loadKat('round3/falcon512-KAT.rsp'), hasLength(100));
    });
    for (var start = 0; start < 100; start += chunk) {
      final end = start + chunk > 100 ? 100 : start + chunk;
      test(
        'falcon512 KAT [$start-${end - 1}]',
        () {
          final vectors = _loadKat('round3/falcon512-KAT.rsp');
          for (final t in vectors.sublist(start, end)) {
            _checkVector(falcon512, t);
          }
        },
        timeout: const Timeout(Duration(minutes: 5)),
      );
    }

    test('falcon1024: 100 vectors present', () {
      expect(_loadKat('round3/falcon1024-KAT.rsp'), hasLength(100));
    });
    for (var start = 0; start < 100; start += chunk) {
      final end = start + chunk > 100 ? 100 : start + chunk;
      test(
        'falcon1024 KAT [$start-${end - 1}]',
        () {
          final vectors = _loadKat('round3/falcon1024-KAT.rsp');
          for (final t in vectors.sublist(start, end)) {
            _checkVector(falcon1024, t);
          }
        },
        timeout: const Timeout(Duration(minutes: 10)),
      );
    }

    test('pqclean keygen: 512 + 1024 (compact encodings)', () {
      for (final entry in [
        ('pqclean/nistkat_out_falcon-512_clean', falcon512),
        ('pqclean/nistkat_out_falcon-1024_clean', falcon1024),
      ]) {
        final vectors = _loadKat(entry.$1);
        expect(vectors, hasLength(1));
        _checkVector(entry.$2, vectors[0]);
      }
    });

    test('pqclean keygen: padded instances (keys identical to compact)', () {
      for (final entry in [
        ('pqclean/nistkat_out_falcon-padded-512_clean', falcon512Padded),
        ('pqclean/nistkat_out_falcon-padded-1024_clean', falcon1024Padded),
      ]) {
        final vectors = _loadKat(entry.$1);
        expect(vectors, hasLength(1));
        _checkVector(entry.$2, vectors[0]);
      }
    });
  });

  // --- M4: verify -----------------------------------------------------------

  /// One KAT vector through the whole verify surface: `open(sm)` must
  /// reproduce the embedded message (the official attached wire format:
  /// [2B len][40B nonce][msg][1B type][compressed s₂]); the detached
  /// re-framing ([1B 0x30+logn][nonce][compressed s₂]) must verify; the same
  /// signature under a different public key must fail.
  void checkVerify(Falcon inst, _KatVector t, Uint8List wrongPk) {
    final logn = inst == falcon512 ? 9 : 10;
    expect(bytesToHex(inst.open(t.sm, t.pk)), bytesToHex(t.msg));
    // Attached layout is [2B len][40B nonce][msg][1B type][compressed s₂], so
    // the nonce lives at sm[2..42] and the compressed s₂ field runs from
    // after the type byte to the end of sm.
    final nonce = t.sm.sublist(2, 2 + 40);
    final s2comp = t.sm.sublist(2 + 40 + t.msg.length + 1);
    final detached = concatBytes([
      Uint8List.fromList([0x30 + logn]),
      nonce,
      s2comp
    ]);
    expect(inst.verify(detached, t.msg, t.pk), isTrue);
    expect(inst.verify(detached, t.msg, wrongPk), isFalse);
  }

  const verChunk = 10;

  group('falcon round-3 KAT verify (200+ / 200-)', () {
    test('falcon512: 100 signed vectors present', () {
      expect(
          _loadKat('round3/falcon512-KAT.rsp', withSig: true), hasLength(100));
    });
    for (var start = 0; start < 100; start += verChunk) {
      final end = start + verChunk > 100 ? 100 : start + verChunk;
      test('falcon512 verify [$start-${end - 1}]', () {
        final vectors = _loadKat('round3/falcon512-KAT.rsp', withSig: true);
        for (var i = start; i < end; i++) {
          final wrongPk = vectors[(i + 1) % 100].pk;
          checkVerify(falcon512, vectors[i], wrongPk);
        }
      });
    }

    test('falcon1024: 100 signed vectors present', () {
      expect(
          _loadKat('round3/falcon1024-KAT.rsp', withSig: true), hasLength(100));
    });
    for (var start = 0; start < 100; start += verChunk) {
      final end = start + verChunk > 100 ? 100 : start + verChunk;
      test('falcon1024 verify [$start-${end - 1}]', () {
        final vectors = _loadKat('round3/falcon1024-KAT.rsp', withSig: true);
        for (var i = start; i < end; i++) {
          final wrongPk = vectors[(i + 1) % 100].pk;
          checkVerify(falcon1024, vectors[i], wrongPk);
        }
      });
    }

    // Malformed inputs fold into `false` — verify() must never throw for
    // untrusted bytes once argument types and fixed-length key checks pass.
    test('falcon verify adversarial (malformed never throws)', () {
      final t = _loadKat('round3/falcon512-KAT.rsp', withSig: true)[0];
      final nonce = t.sm.sublist(2, 2 + 40);
      final s2comp = t.sm.sublist(2 + 40 + t.msg.length + 1);
      final detached = concatBytes([
        Uint8List.fromList([0x30 + 9]),
        nonce,
        s2comp,
      ]);
      expect(falcon512.verify(detached, t.msg, t.pk), isTrue);

      // Flipped bit inside the compressed-s field: either the decode is
      // non-canonical or the norm check fails — both fold into false.
      final flipped = Uint8List.fromList(detached);
      flipped[flipped.length - 1] ^= 0x08;
      expect(falcon512.verify(flipped, t.msg, t.pk), isFalse);
      // Flipped hash-relevant byte (nonce).
      final flippedNonce = concatBytes([
        Uint8List.fromList([0x30 + 9]),
        nonce,
        s2comp,
      ]);
      flippedNonce[5] ^= 0x10;
      expect(falcon512.verify(flippedNonce, t.msg, t.pk), isFalse);
      // Truncated and empty containers.
      expect(
        falcon512.verify(detached.sublist(0, detached.length - 1), t.msg, t.pk),
        isFalse,
      );
      expect(falcon512.verify(Uint8List(0), t.msg, t.pk), isFalse);
      // Appended zero byte breaks the canonical unpadded bitlength.
      final appended = Uint8List(detached.length + 1);
      appended.setRange(0, detached.length, detached);
      expect(falcon512.verify(appended, t.msg, t.pk), isFalse);
      // Wrong tag byte.
      final wrongTag = Uint8List.fromList(detached);
      wrongTag[0] = 0x31;
      expect(falcon512.verify(wrongTag, t.msg, t.pk), isFalse);
      // Detached signature above the parameter-set maximum.
      final tooLong = Uint8List(1 + 40 + 712);
      tooLong[0] = 0x30 + 9;
      expect(falcon512.verify(tooLong, t.msg, t.pk), isFalse);
      // Wrong message.
      final wrongMsg = Uint8List.fromList(t.msg);
      wrongMsg[0] ^= 1;
      expect(falcon512.verify(detached, wrongMsg, t.pk), isFalse);
      // Non-canonical public key encoding (flipped coefficient bit) folds
      // into false instead of leaking a codec error.
      final badPk = Uint8List.fromList(t.pk);
      badPk[10] ^= 0x04;
      expect(falcon512.verify(detached, t.msg, badPk), isFalse);
    });
  });

  // --- M5: sign -------------------------------------------------------------

  /// One KAT vector through the whole sign surface: the DRBG stream feeds the
  /// keygen seed first, then the seal() `random` hook — so the attached sm is
  /// reproduced byte-exactly, and open(sm) returns the embedded message.
  void checkSign(Falcon inst, _KatVector t) {
    final rng = aes256CtrDrbg(t.seed);
    final realSeed = rng(48);
    final keys = inst.keygen(realSeed);
    expect(bytesToHex(keys.secretKey), bytesToHex(t.sk));
    final sm = inst.seal(t.msg, keys.secretKey, random: rng);
    expect(bytesToHex(sm), bytesToHex(t.sm));
    expect(bytesToHex(inst.open(t.sm, keys.publicKey)), bytesToHex(t.msg));
  }

  // Same cost profile as keygen: a full NTRU solve per vector plus signing.
  const signChunk = 10;

  group('falcon round-3 KAT sign (byte-exact sm)', () {
    test('falcon512: 100 signed vectors present', () {
      expect(
          _loadKat('round3/falcon512-KAT.rsp', withSig: true), hasLength(100));
    });
    for (var start = 0; start < 100; start += signChunk) {
      final end = start + signChunk > 100 ? 100 : start + signChunk;
      test(
        'falcon512 sign [$start-${end - 1}]',
        () {
          final vectors = _loadKat('round3/falcon512-KAT.rsp', withSig: true);
          for (final t in vectors.sublist(start, end)) {
            checkSign(falcon512, t);
          }
        },
        timeout: const Timeout(Duration(minutes: 5)),
      );
    }

    test('falcon1024: 100 signed vectors present', () {
      expect(
          _loadKat('round3/falcon1024-KAT.rsp', withSig: true), hasLength(100));
    });
    for (var start = 0; start < 100; start += signChunk) {
      final end = start + signChunk > 100 ? 100 : start + signChunk;
      test(
        'falcon1024 sign [$start-${end - 1}]',
        () {
          final vectors = _loadKat('round3/falcon1024-KAT.rsp', withSig: true);
          for (final t in vectors.sublist(start, end)) {
            checkSign(falcon1024, t);
          }
        },
        timeout: const Timeout(Duration(minutes: 10)),
      );
    }

    // One vector per file; the padded ones exercise the padded attached
    // encoder, the padded-1024 vector forces the padded encoder's resampling
    // path.
    test('pqclean sign: 4 vectors (compact + padded attached encoders)', () {
      for (final entry in [
        ('pqclean/nistkat_out_falcon-512_clean', falcon512),
        ('pqclean/nistkat_out_falcon-1024_clean', falcon1024),
        ('pqclean/nistkat_out_falcon-padded-512_clean', falcon512Padded),
        ('pqclean/nistkat_out_falcon-padded-1024_clean', falcon1024Padded),
      ]) {
        final vectors = _loadKat(entry.$1, withSig: true);
        expect(vectors, hasLength(1));
        checkSign(entry.$2, vectors[0]);
      }
    });

    // Round-3 KAT count=82 has a 1240-byte s2, one more than the padded
    // format holds, so padded signing samples again. The reference re-inits
    // the sampler PRNG per attempt (prng_init ends with prng_refill),
    // discarding the rejected attempt's unread buffer. There is no official
    // padded vector for a retry; the digest comes from a port of the round-3
    // reference signer.
    test('falcon1024padded: round-3 count=82 forces a padded retry', () {
      final t = _loadKat('round3/falcon1024-KAT.rsp', withSig: true)[82];
      // sm = [2B payloadLen][nonce][msg][hdr][s2]; payloadLen - 1 is the s2
      // length.
      final s2Len = ((t.sm[0] << 8) | t.sm[1]) - 1;
      expect(s2Len, 1240); // one byte over the 1239-byte padded budget
      final rng = aes256CtrDrbg(t.seed);
      rng(48); // keygen seed
      final sm = falcon1024Padded.seal(t.msg, t.sk, random: rng);
      expect(sm.length, 1280 + t.msg.length);
      expect(
        bytesToHex(sha256([sm])),
        '1717a4a2fef0a67efea899394a93457eb6c25ae4a3fbce141d3b973278edb448',
      );
      expect(bytesToHex(falcon1024Padded.open(sm, t.pk)), bytesToHex(t.msg));
    }, timeout: const Timeout(Duration(minutes: 5)));
  });

  // Deterministic Falcon (Lazar-Peikert, github.com/algorand/falcon): the
  // unpadded `extraEntropy: false` derivation (fixed FALCON_DET salt +
  // SHAKE256(logn || sk || msg) sampler stream) must match the upstream KATs'
  // framing exactly: detached signature with the 40-byte salt dropped, header
  // MSB set (0x30+logn | 0x80), and a leading salt-version byte 0x00.
  group('falcon deterministic signing (algorand/falcon KATs)', () {
    test('extraEntropy: false matches Deterministic Falcon KATs (32+16)', () {
      for (final entry in [(falcon512, 512, 32), (falcon1024, 1024, 16)]) {
        final scheme = entry.$1;
        final n = entry.$2;
        final count = entry.$3;
        final file = '../../vectors/falcon/algorand-det/falcon-det$n-KAT.txt';
        final kats = File(file).readAsStringSync().trim().split('\n');
        expect(kats, hasLength(count));
        final inst = n == 512 ? falcon512 : falcon1024;
        for (var i = 0; i < kats.length; i++) {
          final id = i.toString().padLeft(4, '0');
          final xof = ShakeXof.shake256()
            ..absorb(utf8.encode('msg-$id'))
            ..absorbFinal();
          final msg = Uint8List(i);
          xof.squeezeInto(msg);
          final keys = inst.tests.keygenRaw(utf8.encode('key-$id'));
          final sig = scheme.sign(msg, keys.secretKey, extraEntropy: false);
          expect(scheme.verify(sig, msg, keys.publicKey), isTrue);
          final det = Uint8List(2 + sig.length - 41);
          det[0] = sig[0] | 0x80;
          det[1] = 0;
          det.setRange(2, det.length, sig.sublist(41));
          expect(bytesToHex(det), kats[i]);
        }
      }
    }, timeout: const Timeout(Duration(minutes: 10)));
  });

  // The entropy contract: `extraEntropy: false` is reproducible and bound to
  // (key, message); supplied entropy is mixed in, not used as the stream; the
  // hedged path differs from the deterministic one; all three verify.
  group('falcon signing determinism + entropy binding', () {
    test('deterministic / hedged / fixed-random semantics', () {
      Uint8List nonceOf(Uint8List sig) => sig.sublist(1, 41);
      Uint8List bodyOf(Uint8List sig) => sig.sublist(41);
      const m1 = <int>[1, 2, 3];
      const m2 = <int>[1, 2, 4];
      final msg1 = Uint8List.fromList(m1);
      final msg2 = Uint8List.fromList(m2);
      for (final entry in [
        (falcon512, false, 9),
        (falcon512Padded, true, 9),
        (falcon1024, false, 10),
      ]) {
        final scheme = entry.$1;
        final padded = entry.$2;
        final logn = entry.$3;
        final k1 = scheme.keygen(Uint8List(48)..fillRange(0, 48, 1));
        final k2 = scheme.keygen(Uint8List(48)..fillRange(0, 48, 2));
        final a = scheme.sign(msg1, k1.secretKey, extraEntropy: false);
        final b = scheme.sign(msg2, k1.secretKey, extraEntropy: false);
        final c = scheme.sign(msg1, k2.secretKey, extraEntropy: false);
        expect(
          bytesToHex(scheme.sign(msg1, k1.secretKey, extraEntropy: false)),
          bytesToHex(a),
        );
        expect(scheme.verify(a, msg1, k1.publicKey), isTrue);
        expect(scheme.verify(b, msg2, k1.publicKey), isTrue);
        expect(scheme.verify(c, msg1, k2.publicKey), isTrue);
        // The sampler stream is bound to the secret key and the message.
        expect(bytesToHex(bodyOf(b)), isNot(bytesToHex(bodyOf(a))));
        expect(bytesToHex(bodyOf(c)), isNot(bytesToHex(bodyOf(a))));
        if (padded) {
          expect(bytesToHex(nonceOf(b)), isNot(bytesToHex(nonceOf(a))));
          expect(bytesToHex(nonceOf(c)), isNot(bytesToHex(nonceOf(a))));
        } else {
          // Deterministic Falcon salt: version || logn || "FALCON_DET" || 0s
          final salt = Uint8List(40);
          salt.setAll(0, [0, logn, ...utf8.encode('FALCON_DET')]);
          expect(bytesToHex(nonceOf(a)), bytesToHex(salt));
          expect(bytesToHex(nonceOf(b)), bytesToHex(salt));
        }
        // Supplied entropy is mixed in, not used as the stream itself, and is
        // left untouched.
        final entropy = Uint8List(48)..fillRange(0, 48, 9);
        final h = scheme.sign(msg1, k1.secretKey, extraEntropy: entropy);
        expect(bytesToHex(entropy),
            bytesToHex(Uint8List(48)..fillRange(0, 48, 9)));
        expect(
          bytesToHex(scheme.sign(msg1, k1.secretKey, extraEntropy: entropy)),
          bytesToHex(h),
        );
        expect(scheme.verify(h, msg1, k1.publicKey), isTrue);
        expect(bytesToHex(nonceOf(h)), isNot(bytesToHex(nonceOf(a))));
        expect(
          bytesToHex(
            nonceOf(scheme.sign(msg2, k1.secretKey, extraEntropy: entropy)),
          ),
          isNot(bytesToHex(nonceOf(h))),
        );
        // All-zero entropy is not the same input as no entropy.
        expect(
          bytesToHex(
            nonceOf(scheme.sign(
              msg1,
              k1.secretKey,
              extraEntropy: Uint8List(48),
            )),
          ),
          isNot(bytesToHex(nonceOf(a))),
        );
        expect(
          () => scheme.sign(
            msg1,
            k1.secretKey,
            extraEntropy: Uint8List(47),
          ),
          throwsArgumentError,
        );
      }
      // One key used in both modes must not sign the same hashed point twice.
      final k = falcon512.keygen(Uint8List(48)..fillRange(0, 48, 1));
      expect(
        bytesToHex(
          nonceOf(falcon512.sign(msg1, k.secretKey, extraEntropy: false)),
        ),
        isNot(
          bytesToHex(
            nonceOf(
                falcon512Padded.sign(msg1, k.secretKey, extraEntropy: false)),
          ),
        ),
      );
    }, timeout: const Timeout(Duration(minutes: 10)));

    test('fixed random hook is reproducible', () {
      Uint8List rnd(int len) => Uint8List(len)..fillRange(0, len, 7);
      final msg = Uint8List.fromList([1, 2, 3]);
      for (final scheme in [falcon512, falcon512Padded, falcon1024]) {
        final keys = scheme.keygen(Uint8List(48)..fillRange(0, 48, 1));
        final s1 = scheme.sign(msg, keys.secretKey, random: rnd);
        final s2 = scheme.sign(msg, keys.secretKey, random: rnd);
        expect(bytesToHex(s2), bytesToHex(s1));
        expect(scheme.verify(s1, msg, keys.publicKey), isTrue);
      }
    }, timeout: const Timeout(Duration(minutes: 10)));
  });

  // Decode/re-encode idempotence over every official vector signature: the
  // compressed-s payload must survive decode→encode byte-exactly (the
  // canonical compressed form is a fixed point of the codec). This
  // self-contained decoder oracle replaces the dropped differential block
  // over every official vector.
  group('falcon compressed-s decode/re-encode idempotence', () {
    test('round-3 KAT sm (200) + PQClean padded (4): encode(decode(s2)) == s2',
        () {
      final files = <(String, Falcon, bool)>[
        ('round3/falcon512-KAT.rsp', falcon512, false),
        ('round3/falcon1024-KAT.rsp', falcon1024, false),
        ('pqclean/nistkat_out_falcon-512_clean', falcon512, false),
        ('pqclean/nistkat_out_falcon-1024_clean', falcon1024, false),
        ('pqclean/nistkat_out_falcon-padded-512_clean', falcon512Padded, true),
        (
          'pqclean/nistkat_out_falcon-padded-1024_clean',
          falcon1024Padded,
          true
        ),
      ];
      var checked = 0;
      for (final (file, inst, padded) in files) {
        for (final t in _loadKat(file, withSig: true)) {
          // compact attached sm: [2B payloadLen][40B nonce][msg][1B type][s2comp]
          // padded attached sm: [1B tag][40B nonce][fixed-width s2comp][msg]
          final off = padded ? 1 + 40 : 2 + 40 + t.msg.length + 1;
          final end = padded ? t.sm.length - t.msg.length : t.sm.length;
          final s2comp = t.sm.sublist(off, end);
          expect(s2comp.length, greaterThan(0), reason: file);
          final s2 = inst.tests.compCoder.decode(s2comp);
          // Compact payloads are canonical, so re-encoding reproduces them
          // byte-exactly. Padded payloads carry an all-zero tail the codec
          // normalizes away — re-encoding must equal the canonical prefix,
          // and every stripped byte must be zero (the same invariant verify()
          // pins).
          var canon = s2comp.length;
          while (canon > 0 && s2comp[canon - 1] == 0) {
            canon--;
          }
          expect(
            bytesToHex(inst.tests.compCoder.encode(s2)),
            bytesToHex(s2comp.sublist(0, canon)),
            reason: file,
          );
          checked++;
        }
      }
      expect(checked, 204);
    });

    test('algorand det lines (32+16): det framing payload idempotent', () {
      for (final (n, count, inst) in [
        (512, 32, falcon512),
        (1024, 16, falcon1024),
      ]) {
        final kats =
            File('../../vectors/falcon/algorand-det/falcon-det$n-KAT.txt')
                .readAsStringSync()
                .trim()
                .split('\n');
        expect(kats, hasLength(count));
        for (final line in kats) {
          // det line framing: [0x30+logn|0x80][0x00][compressed s2]
          final s2comp = _hexToBytes(line).sublist(2);
          final s2 = inst.tests.compCoder.decode(s2comp);
          expect(
            bytesToHex(inst.tests.compCoder.encode(s2)),
            line.substring(4),
          );
        }
      }
    });
  });
}
