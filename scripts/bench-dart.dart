// Zero-dependency benchmark harness for the Dart twin — mirrors
// scripts/bench-ts.mjs so TS and Dart numbers are directly comparable.
//
// Usage (from repo root, after `dart pub get` in packages/post_quantum_cryptography):
//   dart --packages=packages/post_quantum_cryptography/.dart_tool/package_config.json scripts/bench-dart.dart
//
// Prints median ops/sec over _rounds per operation.
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

const int _rounds = 5;
const int _msTarget = 700;

double _bench(String label, void Function() fn) {
  final times = <double>[];
  final sw = Stopwatch();
  for (var r = 0; r < _rounds; r++) {
    var ops = 0;
    sw
      ..reset()
      ..start();
    while (sw.elapsedMilliseconds < _msTarget) {
      fn();
      ops++;
    }
    sw.stop();
    final secs = sw.elapsedMicroseconds / 1e6;
    times.add(ops / secs);
  }
  times.sort();
  final med = times[times.length ~/ 2];
  final opsStr = med.toStringAsFixed(1).padLeft(12);
  print('${label.padRight(34)} $opsStr ops/s');
  return med;
}

void main() {
  final msg32 = Uint8List(32)..fillRange(0, 32, 0xab);
  final msg1024 = Uint8List(1024)..fillRange(0, 1024, 0xcd);

  print('== post_quantum_cryptography (Dart) benchmarks ==\n== hashes ==');
  _bench('sha3_256(1024B)', () => sha3_256([msg1024]));
  _bench('shake256 xof(1024B->64B)', () => shake256([msg1024], 64));
  _bench('sha256(1024B)', () => sha256([msg1024]));
  _bench('sha512(1024B)', () => sha512([msg1024]));

  print('\n== ML-KEM-768 ==');
  final kp768 = mlKem768.keygen();
  _bench('keygen', () => mlKem768.keygen());
  _bench('encapsulate', () => mlKem768.encapsulate(kp768.publicKey));
  final enc768 = mlKem768.encapsulate(kp768.publicKey);
  _bench(
    'decapsulate',
    () => mlKem768.decapsulate(enc768.cipherText, kp768.secretKey),
  );

  print('\n== ML-DSA-65 ==');
  final dsa65 = mlDsa65.keygen();
  _bench('keygen', () => mlDsa65.keygen());
  _bench('sign', () => mlDsa65.sign(msg32, dsa65.secretKey));
  final sig65 = mlDsa65.sign(msg32, dsa65.secretKey);
  _bench('verify', () => mlDsa65.verify(sig65, msg32, dsa65.publicKey));

  print('\n== SLH-DSA-SHA2-128f ==');
  final slh = slhDsaSha2_128f.keygen();
  _bench('keygen', () => slhDsaSha2_128f.keygen());
  _bench('sign', () => slhDsaSha2_128f.sign(msg32, slh.secretKey));
  final ssig = slhDsaSha2_128f.sign(msg32, slh.secretKey);
  _bench('verify', () => slhDsaSha2_128f.verify(ssig, msg32, slh.publicKey));

  print('\n== Falcon-512 ==');
  final fal = falcon512.keygen();
  _bench('keygen', () => falcon512.keygen());
  _bench('sign', () => falcon512.sign(msg32, fal.secretKey));
  final fsig = falcon512.sign(msg32, fal.secretKey);
  _bench('verify', () => falcon512.verify(fsig, msg32, fal.publicKey));

  print('\n== CG hybrid ML-KEM-768-P256 ==');
  final cgP256 = mlKem768P256.keygen();
  _bench('keygen', () => mlKem768P256.keygen());
  _bench('encapsulate', () => mlKem768P256.encapsulate(cgP256.publicKey));
  final cgEncP256 = mlKem768P256.encapsulate(cgP256.publicKey);
  _bench(
    'decapsulate',
    () => mlKem768P256.decapsulate(cgEncP256.cipherText, cgP256.secretKey),
  );

  print('\n== CG hybrid ML-KEM-1024-P384 ==');
  final cgP384 = mlKem1024P384.keygen();
  _bench('keygen', () => mlKem1024P384.keygen());
  _bench('encapsulate', () => mlKem1024P384.encapsulate(cgP384.publicKey));
  final cgEncP384 = mlKem1024P384.encapsulate(cgP384.publicKey);
  _bench(
    'decapsulate',
    () => mlKem1024P384.decapsulate(cgEncP384.cipherText, cgP384.secretKey),
  );

  print('\n== X-Wing (ML-KEM-768 + X25519) ==');
  final xw = mlKem768X25519.keygen();
  _bench('keygen', () => mlKem768X25519.keygen());
  _bench('encapsulate', () => mlKem768X25519.encapsulate(xw.publicKey));
  final xwEnc = mlKem768X25519.encapsulate(xw.publicKey);
  _bench(
    'decapsulate',
    () => mlKem768X25519.decapsulate(xwEnc.cipherText, xw.secretKey),
  );

  print('\n== HPKE (RFC 9180 X25519 + AES-128-GCM) ==');
  const hpkeParams = HpkeParams(
    kemId: kemDhX25519,
    kdfId: kdfHkdfSha256,
    aeadId: aeadAes128Gcm,
    mode: modeBase,
  );
  final hpkeKp = deriveKeyPair(msg32);
  _bench(
    'hpkeSeal (1024B)',
    () => hpkeSeal(hpkeParams, hpkeKp.publicKey, msg1024),
  );
  final hpkeSealed = hpkeSeal(hpkeParams, hpkeKp.publicKey, msg1024);
  _bench(
    'hpkeOpen (1024B)',
    () => hpkeOpen(
      hpkeParams,
      hpkeSealed.enc,
      hpkeKp.secretKey,
      hpkeSealed.ciphertext,
      hpkeSealed.tag,
    ),
  );

  print('\n== KEM-DEM Box (MLKEM768-X25519 + AES-256-GCM) ==');
  final boxKp = hpkeBoxKeyPair(msg32);
  _bench('hpkeBoxSeal (1024B)', () => hpkeBoxSeal(boxKp.publicKey, msg1024));
  final boxBlob = hpkeBoxPack(hpkeBoxSeal(boxKp.publicKey, msg1024));
  _bench(
    'hpkeBoxUnpack/Open (1024B)',
    () => hpkeBoxUnpack(boxBlob, boxKp.secretKey),
  );
}
