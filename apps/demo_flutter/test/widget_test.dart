// End-to-end smoke of the Flutter demo app across all three tabs:
//   - Chat: ML-KEM/hybrid channel + ML-DSA/SLH-DSA signed messages
//   - PQ Box: hpkeBoxKeyPair → Seal & Pack → Unpack & Open + Tamper + RFC 9180
//   - Encodings: X.509 SPKI / PKCS#8 / PEM + ML-DSA COSE_Key encode, decode,
//     and strict canonical tamper checks.

import 'package:demo_flutter/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> _scrollAndVerify(
  WidgetTester tester,
  Finder scrollable,
  Finder target,
) async {
  await tester.scrollUntilVisible(target, 200, scrollable: scrollable);
  await tester.pumpAndSettle();
  expect(target, findsOneWidget);
}

Future<void> _tapVisible(
  WidgetTester tester,
  Finder finder, {
  Finder? scrollable,
}) async {
  if (scrollable != null) {
    await tester.scrollUntilVisible(finder, -200, scrollable: scrollable);
  } else {
    await tester.ensureVisible(finder);
  }
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('channel establishes and a signed message verifies', (
    tester,
  ) async {
    await tester.pumpWidget(const PqcDemoApp());

    // Establish the secure channel (runs keygen → encapsulate → decapsulate).
    await tester.tap(find.textContaining('Establish secure channel'));
    // The timeline animates steps at ~120 ms intervals; let them finish.
    await tester.pumpAndSettle(const Duration(milliseconds: 300));
    expect(find.textContaining('Secure channel established'), findsOneWidget);
    expect(find.byIcon(Icons.verified), findsNothing);

    // Send a message as Alice; Bob must verify the ML-DSA-65 signature
    // (the default scheme selected in the app bar).
    await tester.enterText(find.byType(TextField), 'hello post-quantum world');
    await tester.tap(find.byIcon(Icons.send));
    await tester.pumpAndSettle();

    expect(find.text('hello post-quantum world'), findsOneWidget);
    expect(find.byIcon(Icons.verified), findsOneWidget);
    expect(find.textContaining('ML-DSA-65 ✓'), findsOneWidget);
  });

  testWidgets('SLH-DSA scheme signs and verifies chat messages', (
    tester,
  ) async {
    await tester.pumpWidget(const PqcDemoApp());

    // Switch the signature scheme to SLH-DSA-SHA2-128f before establishing.
    await tester.tap(find.text('ML-DSA-65'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('SLH-DSA-SHA2-128f').last);
    await tester.pumpAndSettle();

    await tester.tap(find.textContaining('Establish secure channel'));
    await tester.pumpAndSettle(const Duration(milliseconds: 300));
    expect(
      find.textContaining('SLH-DSA-SHA2-128f signing keys'),
      findsOneWidget,
    );

    await tester.enterText(find.byType(TextField), 'hash-based hello');
    await tester.tap(find.byIcon(Icons.send));
    await tester.pumpAndSettle();

    expect(find.textContaining('SLH-DSA-SHA2-128f ✓'), findsOneWidget);
    expect(find.byIcon(Icons.verified), findsOneWidget);
  });

  testWidgets(
    'PQ Box tab seals, opens, rejects tamper, and runs RFC 9180 HPKE',
    (tester) async {
      await tester.pumpWidget(const PqcDemoApp());

      await tester.tap(find.text('PQ Box'));
      await tester.pumpAndSettle();

      await _tapVisible(tester, find.text('1 · Recipient keypair'));
      expect(
        find.textContaining('Recipient keypair (MLKEM768-X25519)'),
        findsOneWidget,
      );

      await _tapVisible(tester, find.text('2 · Seal & Pack'));
      await tester.ensureVisible(
        find.textContaining('Sealed & packed box blob'),
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('Sealed & packed box blob'), findsOneWidget);

      await _tapVisible(tester, find.text('3 · Unpack & Open'));
      await tester.ensureVisible(find.textContaining('Unpacked & opened box'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Unpacked & opened box'), findsOneWidget);

      await _tapVisible(tester, find.text('4 · Tamper blob'));
      await tester.ensureVisible(find.textContaining('Tampered box blob'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Tampered box blob'), findsOneWidget);
      expect(find.textContaining('threw:'), findsOneWidget);

      await _tapVisible(tester, find.text('RFC 9180 X25519 HPKE'));
      await tester.ensureVisible(
        find.textContaining('RFC 9180 HPKE (DHKEM(X25519)'),
      );
      await tester.pumpAndSettle();
      expect(
        find.textContaining('RFC 9180 HPKE (DHKEM(X25519)'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'Encodings tab encodes ML-DSA-65 SPKI/PKCS#8/COSE and rejects tamper',
    (tester) async {
      await tester.pumpWidget(const PqcDemoApp());

      await tester.tap(find.text('Encodings'));
      await tester.pumpAndSettle();

      // Pick ML-DSA-65 (+ COSE) and PKCS#8 'both' form (exercises §8.2 check).
      await _tapVisible(tester, find.text('ML-KEM-768'));
      await _tapVisible(tester, find.text('ML-DSA-65 (+ COSE)').last);

      await _tapVisible(tester, find.text('PKCS#8: seed'));
      await _tapVisible(tester, find.text('PKCS#8: both (§8.2)').last);

      final list = find
          .descendant(
            of: find.byType(EncodingsScreen),
            matching: find.byType(Scrollable),
          )
          .first;
      await _tapVisible(
        tester,
        find.text('1 · Generate & Encode'),
        scrollable: list,
      );
      final coseCard = find.textContaining('COSE_Key (RFC 9964');
      await _scrollAndVerify(tester, list, coseCard);

      await _tapVisible(
        tester,
        find.text('2 · Decode & Verify'),
        scrollable: list,
      );
      final roundtripCard = find.textContaining(
        'Canonical PEM → DER / CBOR decode roundtrip',
      );
      await _scrollAndVerify(tester, list, roundtripCard);

      await _tapVisible(
        tester,
        find.text('3 · Tamper DER & Decode'),
        scrollable: list,
      );
      final tamperCard = find.textContaining(
        'Strict canonical decoder tamper checks',
      );
      await _scrollAndVerify(tester, list, tamperCard);
      expect(
        find.textContaining('PKCS#8 (§8.2 mismatch) rejected'),
        findsOneWidget,
      );
      expect(
        find.textContaining('COSE (non-canonical CBOR) rejected'),
        findsOneWidget,
      );
    },
  );
}
