// Zero-dependency benchmark harness for the Dart twin. Run from the package
// directory:  dart run bench.dart
// Prints median ops/sec over ROUNDS per operation; regression-watch numbers
// for the perf work: keccak/sha2 block throughput and the KEM/sign hot paths.
import 'dart:io';
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

const rounds = 5;
const millisecondTarget = 700;

double bench(String label, Function() fn) {
  final times = <double>[];
  for (var r = 0; r < rounds; r++) {
    var ops = 0;
    final sw = Stopwatch()..start();
    while (sw.elapsedMilliseconds < millisecondTarget) {
      fn();
      ops++;
    }
    sw.stop();
    times.add(ops / (sw.elapsedMicroseconds / 1e6));
  }
  times.sort();
  final med = times[times.length ~/ 2];
  stdout.writeln(
      '${label.padRight(34)} ${med.toStringAsFixed(1).padLeft(12)} ops/s');
  return med;
}

void main() {
  final msg32 = Uint8List(32)..fillRange(0, 32, 0xab);
  final msg1024 = Uint8List(1024)..fillRange(0, 1024, 0xcd);

  stdout.writeln('== post_quantum_cryptography benchmarks ==\n== hashes ==');
  bench('sha3_256(1024B)', () => sha3_256([msg1024]));
  bench('shake256(1024B→64B)', () => shake256([msg1024], 64));
  bench('sha256(1024B)', () => sha256([msg1024]));
  bench('sha512(1024B)', () => sha512([msg1024]));

  stdout.writeln('\n== ML-KEM-768 ==');
  final kp768 = mlKem768.keygen();
  bench('keygen', mlKem768.keygen);
  bench('encapsulate', () => mlKem768.encapsulate(kp768.publicKey));
  final enc768 = mlKem768.encapsulate(kp768.publicKey);
  bench('decapsulate',
      () => mlKem768.decapsulate(enc768.cipherText, kp768.secretKey));

  stdout.writeln('\n== ML-DSA-65 ==');
  final dsa65 = mlDsa65.keygen();
  bench('keygen', mlDsa65.keygen);
  bench('sign', () => mlDsa65.sign(msg32, dsa65.secretKey));
  final sig65 = mlDsa65.sign(msg32, dsa65.secretKey);
  bench('verify', () => mlDsa65.verify(sig65, msg32, dsa65.publicKey));

  stdout.writeln('\n== SLH-DSA-SHA2-128f ==');
  final slh = slhDsaSha2_128f.keygen();
  bench('keygen', slhDsaSha2_128f.keygen);
  bench('sign', () => slhDsaSha2_128f.sign(msg32, slh.secretKey));
  final ssig = slhDsaSha2_128f.sign(msg32, slh.secretKey);
  bench('verify', () => slhDsaSha2_128f.verify(ssig, msg32, slh.publicKey));

  stdout.writeln('\n== Falcon-512 ==');
  final fal = falcon512.keygen();
  bench('keygen', falcon512.keygen);
  bench('sign', () => falcon512.sign(msg32, fal.secretKey));
  final fsig = falcon512.sign(msg32, fal.secretKey);
  bench('verify', () => falcon512.verify(fsig, msg32, fal.publicKey));

  stdout.writeln('\n== CG hybrid ML-KEM-768-P256 ==');
  final cgP256 = mlKem768P256.keygen();
  bench('keygen', mlKem768P256.keygen);
  bench('encapsulate', () => mlKem768P256.encapsulate(cgP256.publicKey));
  final cgEncP256 = mlKem768P256.encapsulate(cgP256.publicKey);
  bench('decapsulate',
      () => mlKem768P256.decapsulate(cgEncP256.cipherText, cgP256.secretKey));

  stdout.writeln('\n== CG hybrid ML-KEM-1024-P384 ==');
  final cgP384 = mlKem1024P384.keygen();
  bench('keygen', mlKem1024P384.keygen);
  bench('encapsulate', () => mlKem1024P384.encapsulate(cgP384.publicKey));
  final cgEncP384 = mlKem1024P384.encapsulate(cgP384.publicKey);
  bench('decapsulate',
      () => mlKem1024P384.decapsulate(cgEncP384.cipherText, cgP384.secretKey));
}
