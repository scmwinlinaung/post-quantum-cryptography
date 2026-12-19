// Minimal example: SHA-3 and SHAKE from the postquantum package.
//
// ML-KEM / ML-DSA usage examples land with v0.1.0 — see the README table for
// the release that adds each algorithm family.
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

void main() {
  final message = Uint8List.fromList('post-quantum'.codeUnits);

  // Fixed-output hashes.
  print('SHA3-256: ${bytesToHex(sha3_256([message]))}');
  print('SHA3-512: ${bytesToHex(sha3_512([message]))}');

  // Extendable-output functions: squeeze as many bytes as you need.
  print('SHAKE256 (64 B): ${bytesToHex(shake256([message], 64))}');

  // Streaming absorb/squeeze for large inputs.
  final xof = ShakeXof.shake128()..absorb(message)..absorbFinal();
  final first = xof.squeeze(32);
  final second = xof.squeeze(32);
  print('SHAKE128 stream: ${bytesToHex(first)}${bytesToHex(second)}');
  print('matches one-shot: ${bytesEqual(shake128([message], 64), concatBytes([first, second]))}');
}
