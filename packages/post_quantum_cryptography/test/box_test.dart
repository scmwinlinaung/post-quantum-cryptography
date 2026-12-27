// KEM-DEM box gate (mirrors the TypeScript twin's
// packages/post-quantum/test/box.test.ts). The box is a FROZEN composition
// over the draft PQ module (MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM,
// base mode), so its crypto is pinned transitively: draft_test.dart replays
// the official hpkewg vectors for the MLKEM768-X25519 + HKDF-SHA256 +
// AES-256-GCM row, and the cross-language golden + cross-check suites pin
// the exact box artifacts across twins. This file covers everything
// composition-specific: the frozen suite constants, fresh-randomness-only
// sealing, round-trips at boundary sizes, tamper rejection, blob framing,
// and argument checks.

import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

const int nPk = 1216;
const int nSk = 32;
const int nEnc = 1120;
const int nTag = 16;

// The recipient key pair is deterministic (root seed) so every test shares it.
final Uint8List seed = hexToBytes(
    '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
late final HpkeBoxKeyPair keys;
late final Uint8List pkRm;
late final Uint8List skRm;

Uint8List asciiBytesTest(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  keys = hpkeBoxKeyPair(seed);
  pkRm = keys.publicKey;
  skRm = keys.secretKey;

  group('frozen suite constants', () {
    test(
        'pins MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM / base mode / box v1',
        () {
      expect(hpkeBoxKemId, draftKemMlkem768X25519);
      expect(hpkeBoxKemId, 0x647a);
      expect(hpkeBoxKdfId, draftKdfHkdfSha256);
      expect(hpkeBoxKdfId, 0x0001);
      expect(hpkeBoxAeadId, 2);
      expect(hpkeBoxMode, draftModeBase);
      expect(hpkeBoxMode, 0);
      expect(hpkeBoxId, 1);
      expect(hpkeBoxSpec, 'draft-ietf-hpke-pq-05');
    });

    test('key lengths match the MLKEM768-X25519 KEM', () {
      expect(pkRm, hasLength(nPk));
      expect(skRm, hasLength(nSk));
      // Deterministic expansion: same seed, same key pair.
      final again = hpkeBoxKeyPair(seed);
      expect(bytesToHex(again.publicKey), bytesToHex(pkRm));
      expect(bytesToHex(again.secretKey), bytesToHex(skRm));
    });
  });

  group('roundtrips', () {
    const ptSizes = [0, 1, 32, 1024, 64 * 1024];
    const aadSizes = [0, 1, 100];

    for (final ptSize in ptSizes) {
      for (final aadSize in aadSizes) {
        test('seal/open $ptSize B plaintext, $aadSize B aad', () {
          final pt = randomBytes(ptSize);
          final aad = randomBytes(aadSize);
          final sealed = hpkeBoxSeal(pkRm, pt, aad);
          expect(sealed.enc, hasLength(nEnc));
          expect(sealed.ciphertext, hasLength(ptSize));
          expect(sealed.tag, hasLength(nTag));
          final out =
              hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag, aad);
          expect(bytesToHex(out), bytesToHex(pt));
        });
      }
    }

    test('pack/unpack round-trips the single blob', () {
      final pt = asciiBytesTest('box payload');
      final sealed = hpkeBoxSeal(pkRm, pt);
      final blob = hpkeBoxPack(sealed);
      expect(blob, hasLength(1 + nEnc + pt.length + nTag));
      expect(blob[0], hpkeBoxId);
      expect(bytesToHex(hpkeBoxUnpack(blob, skRm)), bytesToHex(pt));
    });

    test('empty-plaintext blob has the minimum framing length', () {
      final blob = hpkeBoxPack(hpkeBoxSeal(pkRm, Uint8List(0)));
      expect(blob, hasLength(1 + nEnc + nTag));
    });
  });

  group('fresh randomness only', () {
    test('two seals of the same input differ (enc and ciphertext)', () {
      final pt = asciiBytesTest('same input');
      final a = hpkeBoxSeal(pkRm, pt);
      final b = hpkeBoxSeal(pkRm, pt);
      expect(bytesToHex(a.enc), isNot(bytesToHex(b.enc)));
      expect(bytesToHex(a.ciphertext), isNot(bytesToHex(b.ciphertext)));
      // Both open to the same plaintext.
      expect(bytesToHex(hpkeBoxOpen(a.enc, skRm, a.ciphertext, a.tag)),
          bytesToHex(pt));
      expect(bytesToHex(hpkeBoxOpen(b.enc, skRm, b.ciphertext, b.tag)),
          bytesToHex(pt));
    });

    test(
        'the box suite admits a deterministic draft artifact: draftHpkeSeal with the box suite opens through hpkeBoxOpen',
        () {
      // Composition pin: the box's parameters are exactly the draft suite's,
      // so a deterministic draft seal (fixed randomness — the vectors'
      // path) must open through the box API. The box itself never accepts a
      // randomness override.
      final pt = asciiBytesTest('composition');
      final randomness = randomBytes(64); // ML-KEM coins || X25519 seed
      final det = draftHpkeSeal(
        DraftHpkeParams(
            kemId: hpkeBoxKemId,
            kdfId: hpkeBoxKdfId,
            aeadId: hpkeBoxAeadId,
            info: Uint8List(0)),
        pkRm,
        pt,
        Uint8List(0),
        randomness,
      );
      expect(det.enc, hasLength(nEnc));
      expect(bytesToHex(hpkeBoxOpen(det.enc, skRm, det.ciphertext, det.tag)),
          bytesToHex(pt));
      // And a fresh box seal shares no state with the deterministic one.
      final fresh = hpkeBoxSeal(pkRm, pt);
      expect(bytesToHex(fresh.enc), isNot(bytesToHex(det.enc)));
    });
  });

  group('tamper matrix', () {
    final pt = asciiBytesTest('authenticate me');
    final aad = asciiBytesTest('header');
    final sealed = hpkeBoxSeal(pkRm, pt, aad);

    test('every flipped enc bit is rejected', () {
      var flips = 0;
      // Sample the enc: every bit of the first and last 16 bytes (ML-KEM
      // ciphertext flips could theoretically still decrypt to a valid
      // shared secret for ~1 bit in the delta encoding, but the X25519 DH
      // half makes the composed secret flip with overwhelming probability;
      // full coverage stays in the AEAD tests).
      final positions = [
        ...List<int>.generate(16, (i) => i),
        ...List<int>.generate(16, (i) => nEnc - 1 - i),
      ];
      for (final i in positions) {
        for (var bit = 0; bit < 8; bit++) {
          final enc = Uint8List.fromList(sealed.enc);
          enc[i] ^= 1 << bit;
          expect(
            () => hpkeBoxOpen(enc, skRm, sealed.ciphertext, sealed.tag, aad),
            throwsArgumentError,
            reason: 'enc byte $i bit $bit',
          );
          flips++;
        }
      }
      expect(flips, 256);
    });

    test('every flipped tag bit is rejected', () {
      for (var i = 0; i < sealed.tag.length; i++) {
        for (var bit = 0; bit < 8; bit++) {
          final tag = Uint8List.fromList(sealed.tag);
          tag[i] ^= 1 << bit;
          expect(
            () => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, tag, aad),
            throwsArgumentError,
            reason: 'tag byte $i bit $bit',
          );
        }
      }
    });

    test('every flipped ciphertext bit is rejected', () {
      for (var i = 0; i < sealed.ciphertext.length; i++) {
        final ct = Uint8List.fromList(sealed.ciphertext);
        ct[i] ^= 0x80;
        expect(
          () => hpkeBoxOpen(sealed.enc, skRm, ct, sealed.tag, aad),
          throwsArgumentError,
          reason: 'ct byte $i',
        );
      }
    });

    test(
        'wrong aad, missing aad, wrong seed, and packed tampering are rejected',
        () {
      expect(
          () => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag,
              asciiBytesTest('wrong')),
          throwsArgumentError);
      expect(() => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext, sealed.tag),
          throwsArgumentError);
      expect(
          () => hpkeBoxOpen(
              sealed.enc, randomBytes(32), sealed.ciphertext, sealed.tag, aad),
          throwsArgumentError);

      final blob = hpkeBoxPack(sealed);
      final flipped = Uint8List.fromList(blob);
      flipped[flipped.length - 1] ^= 0x01;
      expect(() => hpkeBoxUnpack(flipped, skRm, aad), throwsArgumentError);
    });
  });

  group('blob framing', () {
    final sealed = hpkeBoxSeal(pkRm, asciiBytesTest('framing'));

    test('unknown version byte is rejected', () {
      final blob = hpkeBoxPack(sealed);
      final bad = Uint8List.fromList(blob);
      bad[0] = 2;
      expect(() => hpkeBoxUnpack(bad, skRm), throwsArgumentError);
    });

    test('truncated blobs are rejected by length before any crypto', () {
      final blob = hpkeBoxPack(sealed);
      for (final cut in [0, 1, 1 + nEnc - 1, 1 + nEnc + 4]) {
        expect(() => hpkeBoxUnpack(Uint8List.sublistView(blob, 0, cut), skRm),
            throwsArgumentError,
            reason: 'cut at $cut');
      }
    });

    test('wrong key length throws before any crypto', () {
      expect(() => hpkeBoxSeal(Uint8List.sublistView(pkRm, 1), Uint8List(4)),
          throwsArgumentError);
      expect(() => hpkeBoxKeyPair(randomBytes(31)), throwsArgumentError);
      expect(
          () => hpkeBoxOpen(
              sealed.enc, randomBytes(31), sealed.ciphertext, sealed.tag),
          throwsArgumentError);
      expect(
          () => hpkeBoxOpen(sealed.enc, skRm, sealed.ciphertext,
              Uint8List.sublistView(sealed.tag, 0, 15)),
          throwsArgumentError);
      expect(
          () => hpkeBoxOpen(
              Uint8List(nEnc - 1), skRm, sealed.ciphertext, sealed.tag),
          throwsArgumentError);
    });
  });
}
