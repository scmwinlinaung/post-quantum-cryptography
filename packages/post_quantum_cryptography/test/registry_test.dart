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
      'p-256': [
        p256.seedLength,
        p256.publicKeyLength,
        p256.secretKeyLength,
        null,
        p256.sharedSecretLength,
        null
      ],
      'p-384': [
        p384.seedLength,
        p384.publicKeyLength,
        p384.secretKeyLength,
        null,
        p384.sharedSecretLength,
        null
      ],
      'ml-kem768-x25519': [
        HybridKem.seedLength,
        HybridKem.publicKeyLength,
        HybridKem.secretKeyLength,
        HybridKem.cipherTextLength,
        HybridKem.sharedSecretLength,
        null,
      ],
      'ml-kem768-p256': [
        mlKem768P256.seedLength,
        mlKem768P256.publicKeyLength,
        mlKem768P256.secretKeyLength,
        mlKem768P256.cipherTextLength,
        mlKem768P256.sharedSecretLength,
        null,
      ],
      'ml-kem1024-p384': [
        mlKem1024P384.seedLength,
        mlKem1024P384.publicKeyLength,
        mlKem1024P384.secretKeyLength,
        mlKem1024P384.cipherTextLength,
        mlKem1024P384.sharedSecretLength,
        null,
      ],
      'slh-dsa-sha2-128s': [
        slhDsaSha2_128s.seedLength,
        slhDsaSha2_128s.publicKeyLength,
        slhDsaSha2_128s.secretKeyLength,
        null,
        null,
        slhDsaSha2_128s.signatureLength,
      ],
      'slh-dsa-sha2-128f': [
        slhDsaSha2_128f.seedLength,
        slhDsaSha2_128f.publicKeyLength,
        slhDsaSha2_128f.secretKeyLength,
        null,
        null,
        slhDsaSha2_128f.signatureLength,
      ],
      'slh-dsa-sha2-192s': [
        slhDsaSha2_192s.seedLength,
        slhDsaSha2_192s.publicKeyLength,
        slhDsaSha2_192s.secretKeyLength,
        null,
        null,
        slhDsaSha2_192s.signatureLength,
      ],
      'slh-dsa-sha2-192f': [
        slhDsaSha2_192f.seedLength,
        slhDsaSha2_192f.publicKeyLength,
        slhDsaSha2_192f.secretKeyLength,
        null,
        null,
        slhDsaSha2_192f.signatureLength,
      ],
      'slh-dsa-sha2-256s': [
        slhDsaSha2_256s.seedLength,
        slhDsaSha2_256s.publicKeyLength,
        slhDsaSha2_256s.secretKeyLength,
        null,
        null,
        slhDsaSha2_256s.signatureLength,
      ],
      'slh-dsa-sha2-256f': [
        slhDsaSha2_256f.seedLength,
        slhDsaSha2_256f.publicKeyLength,
        slhDsaSha2_256f.secretKeyLength,
        null,
        null,
        slhDsaSha2_256f.signatureLength,
      ],
      'slh-dsa-shake-128s': [
        slhDsaShake_128s.seedLength,
        slhDsaShake_128s.publicKeyLength,
        slhDsaShake_128s.secretKeyLength,
        null,
        null,
        slhDsaShake_128s.signatureLength,
      ],
      'slh-dsa-shake-128f': [
        slhDsaShake_128f.seedLength,
        slhDsaShake_128f.publicKeyLength,
        slhDsaShake_128f.secretKeyLength,
        null,
        null,
        slhDsaShake_128f.signatureLength,
      ],
      'slh-dsa-shake-192s': [
        slhDsaShake_192s.seedLength,
        slhDsaShake_192s.publicKeyLength,
        slhDsaShake_192s.secretKeyLength,
        null,
        null,
        slhDsaShake_192s.signatureLength,
      ],
      'slh-dsa-shake-192f': [
        slhDsaShake_192f.seedLength,
        slhDsaShake_192f.publicKeyLength,
        slhDsaShake_192f.secretKeyLength,
        null,
        null,
        slhDsaShake_192f.signatureLength,
      ],
      'slh-dsa-shake-256s': [
        slhDsaShake_256s.seedLength,
        slhDsaShake_256s.publicKeyLength,
        slhDsaShake_256s.secretKeyLength,
        null,
        null,
        slhDsaShake_256s.signatureLength,
      ],
      'slh-dsa-shake-256f': [
        slhDsaShake_256f.seedLength,
        slhDsaShake_256f.publicKeyLength,
        slhDsaShake_256f.secretKeyLength,
        null,
        null,
        slhDsaShake_256f.signatureLength,
      ],
      'falcon-512': [
        falcon512.seedLength,
        falcon512.publicKeyLength,
        falcon512.secretKeyLength,
        null,
        null,
        falcon512.signatureLength,
      ],
      'falcon-1024': [
        falcon1024.seedLength,
        falcon1024.publicKeyLength,
        falcon1024.secretKeyLength,
        null,
        null,
        falcon1024.signatureLength,
      ],
      'falcon-padded-512': [
        falcon512Padded.seedLength,
        falcon512Padded.publicKeyLength,
        falcon512Padded.secretKeyLength,
        null,
        null,
        falcon512Padded.signatureLength,
      ],
      'falcon-padded-1024': [
        falcon1024Padded.seedLength,
        falcon1024Padded.publicKeyLength,
        falcon1024Padded.secretKeyLength,
        null,
        null,
        falcon1024Padded.signatureLength,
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

  test('registry covers exactly the v0.4.1 scope (28 rows)', () {
    expect(algorithms.length, equals(28));
    expect(algorithms.every((a) => a.implemented), true,
        reason: 'only fully validated rows ship');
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
        'p-256',
        'p-384',
        'ml-kem768-x25519',
        'ml-kem768-p256',
        'ml-kem1024-p384',
        'slh-dsa-sha2-128s',
        'slh-dsa-sha2-128f',
        'slh-dsa-sha2-192s',
        'slh-dsa-sha2-192f',
        'slh-dsa-sha2-256s',
        'slh-dsa-sha2-256f',
        'slh-dsa-shake-128s',
        'slh-dsa-shake-128f',
        'slh-dsa-shake-192s',
        'slh-dsa-shake-192f',
        'slh-dsa-shake-256s',
        'slh-dsa-shake-256f',
        'falcon-512',
        'falcon-1024',
        'falcon-padded-512',
        'falcon-padded-1024',
      }),
    );
  });
}
