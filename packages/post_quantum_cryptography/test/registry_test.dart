// Registry self-consistency gates: the registry feeds docs, test length
// assertions and the CI parity check against the TypeScript twin's
// src/registry.ts — every implemented row's byte lengths must match the
// live instance it describes (cross-language parity itself runs in CI via
// scripts/check-registry-parity.mjs).

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

void main() {
  test('every implemented row resolves to a live algorithm instance', () {
    final live = <String, List<int?>>{
      'ml-kem512': [
        mlKem512.seedLength,
        mlKem512.publicKeyLength,
        mlKem512.secretKeyLength,
        mlKem512.cipherTextLength,
        mlKem512.sharedSecretLength,
        null,
      ],
      'ml-kem768': [
        mlKem768.seedLength,
        mlKem768.publicKeyLength,
        mlKem768.secretKeyLength,
        mlKem768.cipherTextLength,
        mlKem768.sharedSecretLength,
        null,
      ],
      'ml-kem1024': [
        mlKem1024.seedLength,
        mlKem1024.publicKeyLength,
        mlKem1024.secretKeyLength,
        mlKem1024.cipherTextLength,
        mlKem1024.sharedSecretLength,
        null,
      ],
      'ml-dsa44': [
        mlDsa44.seedLength,
        mlDsa44.publicKeyLength,
        mlDsa44.secretKeyLength,
        null,
        null,
        mlDsa44.signatureLength,
      ],
      'ml-dsa65': [
        mlDsa65.seedLength,
        mlDsa65.publicKeyLength,
        mlDsa65.secretKeyLength,
        null,
        null,
        mlDsa65.signatureLength,
      ],
      'ml-dsa87': [
        mlDsa87.seedLength,
        mlDsa87.publicKeyLength,
        mlDsa87.secretKeyLength,
        null,
        null,
        mlDsa87.signatureLength,
      ],
      'x25519': [X25519.keygen().secretKey.length, 32, 32, null, 32, null],
      'ml-kem768-x25519': [
        HybridKem.seedLength,
        HybridKem.publicKeyLength,
        HybridKem.secretKeyLength,
        HybridKem.cipherTextLength,
        HybridKem.sharedSecretLength,
        null,
      ],
    };
    for (final row in algorithms.where((a) => a.implemented)) {
      final lengths = live[row.name];
      expect(lengths, isNotNull, reason: '${row.name}: no live instance wired');
      expect(
        [
          row.seedLength,
          row.publicKeyLength,
          row.secretKeyLength,
          row.cipherTextLength,
          row.sharedSecretLength,
          row.signatureLength,
        ],
        equals(lengths),
        reason: '${row.name}: registry lengths diverge from the instance',
      );
    }
  });

  test('registry covers exactly the v0.1.0 scope (8 rows)', () {
    expect(algorithms.length, equals(8));
    expect(algorithms.every((a) => a.implemented), true,
        reason: 'v0.1.0 ships only fully validated rows');
    expect(
      algorithms.map((a) => a.name).toSet(),
      equals({
        'ml-kem512',
        'ml-kem768',
        'ml-kem1024',
        'ml-dsa44',
        'ml-dsa65',
        'ml-dsa87',
        'x25519',
        'ml-kem768-x25519',
      }),
    );
  });
}
