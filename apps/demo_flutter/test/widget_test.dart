// End-to-end smoke of the demo: establish the ML-KEM channel, send a signed
// message, and confirm the receiver verified it. Exercises the real
// `post_quantum_cryptography` implementations (keygen/encapsulate/decapsulate/sign/verify).

import 'package:demo_flutter/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('channel establishes and a signed message verifies', (tester) async {
    await tester.pumpWidget(const PqcDemoApp());

    // Establish the secure channel (runs keygen → encapsulate → decapsulate).
    await tester.tap(find.textContaining('Establish secure channel'));
    // The timeline animates steps at ~120 ms intervals; let them finish.
    await tester.pumpAndSettle(const Duration(milliseconds: 300));
    expect(find.textContaining('Secure channel established'), findsOneWidget);
    expect(find.byIcon(Icons.verified), findsNothing);

    // Send a message as Alice; Bob must verify the ML-DSA signature.
    await tester.enterText(find.byType(TextField), 'hello post-quantum world');
    await tester.tap(find.byIcon(Icons.send));
    await tester.pumpAndSettle();

    expect(find.text('hello post-quantum world'), findsOneWidget);
    expect(find.byIcon(Icons.verified), findsOneWidget);
    expect(find.textContaining('ML-DSA ✓'), findsOneWidget);
  });
}
