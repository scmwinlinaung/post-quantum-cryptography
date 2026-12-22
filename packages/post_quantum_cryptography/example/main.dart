// Runnable tour of the package: key encapsulation (ML-KEM-768), signatures
// (ML-DSA-65, Falcon-512), and the hashes underneath them. Fixed seeds make
// the output reproducible; drop them for fresh randomness.
// Run: dart run example/main.dart
import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

Uint8List _seed(int n, int fill) => Uint8List(n)..fillRange(0, n, fill);

void main() {
  // --- Key encapsulation (ML-KEM-768, FIPS 203) -----------------------------
  // Alice publishes a key pair; Bob encapsulates a shared secret to it; only
  // Alice's secret key decapsulates the same secret.
  final alice = mlKem768.keygen(_seed(64, 0x01));
  // The encapsulating party needs no key pair of their own — just Alice's
  // public key.
  final enc = mlKem768.encapsulate(alice.publicKey);
  final decapsulated = mlKem768.decapsulate(enc.cipherText, alice.secretKey);
  print('ML-KEM-768 ciphertext: ${enc.cipherText.length} bytes');
  print('  Bob derived:   ${bytesToHex(enc.sharedSecret)}');
  print('  Alice derived: ${bytesToHex(decapsulated)}');
  print('  match: ${bytesEqual(enc.sharedSecret, decapsulated)}');

  // Flip one ciphertext bit: no exception, but a DIFFERENT secret (FIPS 203
  // implicit rejection — the malleability countermeasure).
  final tampered = Uint8List.fromList(enc.cipherText);
  tampered[tampered.length >> 1] ^= 0x01;
  final rejected = mlKem768.decapsulate(tampered, alice.secretKey);
  print('  tampered ct -> same secret? '
      '${bytesEqual(rejected, enc.sharedSecret)} (false = rejected)');

  // --- Signatures (ML-DSA-65, FIPS 204) --------------------------------------
  // Hedged by default; extraEntropy: false gives the deterministic FIPS 204
  // variant (Appendix A).
  final msg = Uint8List.fromList('post-quantum'.codeUnits);
  final signer = mlDsa65.keygen(_seed(32, 0x03));
  final sig = mlDsa65.sign(msg, signer.secretKey, extraEntropy: false);
  print('ML-DSA-65 signature: ${sig.length} bytes');
  print('  verify (untampered): ${mlDsa65.verify(sig, msg, signer.publicKey)}');
  sig[sig.length >> 1] ^= 0x01;
  print(
      '  verify (1 flipped bit): ${mlDsa65.verify(sig, msg, signer.publicKey)}');
  wipe(sig);

  // --- Signatures (Falcon-512, round 3) ----------------------------------------
  // Compact Falcon signatures are variable-length (≤ 666 bytes for Falcon-
  // 512); the padded sets (falcon512Padded / falcon1024Padded) emit fixed-
  // length 666/1280-byte signatures. Hedged by default; extraEntropy: false
  // gives the deterministic derivation (Algorand-compatible).
  final falconKeys = falcon512.keygen(_seed(48, 0x05));
  final fSig = falcon512.sign(msg, falconKeys.secretKey, extraEntropy: false);
  print(
      'Falcon-512 signature: ${fSig.length} bytes (≤ ${falcon512.signatureLength})');
  print(
      '  verify (untampered): ${falcon512.verify(fSig, msg, falconKeys.publicKey)}');
  fSig[fSig.length >> 1] ^= 0x01;
  print(
      '  verify (1 flipped bit): ${falcon512.verify(fSig, msg, falconKeys.publicKey)}');
  wipe(fSig);

  // --- Hashes (FIPS 202 / FIPS 180-4) ----------------------------------------
  print('SHA3-256: ${bytesToHex(sha3_256([msg]))}');
  print('SHAKE256 (64 B): ${bytesToHex(shake256([msg], 64))}');
  print('SHA-256: ${bytesToHex(sha256([msg]))}');
}
