// Algorithm registry: names, spec references and byte lengths for everything
// this package exposes (or will expose, in later releases). Feeds docs, test
// length assertions, and the CI parity gate against the Dart twin's
// lib/src/registry.dart — keep rows single-line and identical across both
// files.

/** One registry row describing an algorithm's identity and sizes (bytes). */
export type AlgorithmInfo = {
  name: string;
  /** 'kem', 'signature' or 'ecdh'. */
  family: string;
  /** Spec reference, e.g. 'FIPS 203' or 'RFC 7748'. */
  fips: string;
  /** Deterministic keygen seed length, where the API exposes one. */
  seedLength?: number;
  publicKeyLength: number;
  secretKeyLength: number;
  cipherTextLength?: number;
  sharedSecretLength?: number;
  signatureLength?: number;
  /** true only after the full 8-layer validation regime passed for v1. */
  implemented: boolean;
};

/** Every algorithm across both releases (rows appear as phases land). */
export const algorithms: AlgorithmInfo[] = [
  { name: 'ml-kem512', family: 'kem', fips: 'FIPS 203', seedLength: 64, publicKeyLength: 800, secretKeyLength: 1632, cipherTextLength: 768, sharedSecretLength: 32, implemented: true },
  { name: 'ml-kem768', family: 'kem', fips: 'FIPS 203', seedLength: 64, publicKeyLength: 1184, secretKeyLength: 2400, cipherTextLength: 1088, sharedSecretLength: 32, implemented: true },
  { name: 'ml-kem1024', family: 'kem', fips: 'FIPS 203', seedLength: 64, publicKeyLength: 1568, secretKeyLength: 3168, cipherTextLength: 1568, sharedSecretLength: 32, implemented: true },
  { name: 'ml-dsa44', family: 'signature', fips: 'FIPS 204', seedLength: 32, publicKeyLength: 1312, secretKeyLength: 2560, signatureLength: 2420, implemented: true },
  { name: 'ml-dsa65', family: 'signature', fips: 'FIPS 204', seedLength: 32, publicKeyLength: 1952, secretKeyLength: 4032, signatureLength: 3309, implemented: true },
  { name: 'ml-dsa87', family: 'signature', fips: 'FIPS 204', seedLength: 32, publicKeyLength: 2592, secretKeyLength: 4896, signatureLength: 4627, implemented: true },
  { name: 'x25519', family: 'ecdh', fips: 'RFC 7748', seedLength: 32, publicKeyLength: 32, secretKeyLength: 32, sharedSecretLength: 32, implemented: true },
  { name: 'p-256', family: 'ecdh', fips: 'SP 800-186', seedLength: 128, publicKeyLength: 65, secretKeyLength: 32, sharedSecretLength: 32, implemented: true },
  { name: 'p-384', family: 'ecdh', fips: 'SP 800-186', seedLength: 48, publicKeyLength: 97, secretKeyLength: 48, sharedSecretLength: 48, implemented: true },
  { name: 'ml-kem768-x25519', family: 'kem', fips: 'draft-connolly-cfrg-xwing-kem', seedLength: 32, publicKeyLength: 1216, secretKeyLength: 32, cipherTextLength: 1120, sharedSecretLength: 32, implemented: true },
  { name: 'ml-kem768-p256', family: 'kem', fips: 'draft-irtf-cfrg-concrete-hybrid-kems', seedLength: 32, publicKeyLength: 1249, secretKeyLength: 32, cipherTextLength: 1153, sharedSecretLength: 32, implemented: true },
  { name: 'ml-kem1024-p384', family: 'kem', fips: 'draft-irtf-cfrg-concrete-hybrid-kems', seedLength: 32, publicKeyLength: 1665, secretKeyLength: 32, cipherTextLength: 1665, sharedSecretLength: 32, implemented: true },
  { name: 'slh-dsa-sha2-128s', family: 'signature', fips: 'FIPS 205', seedLength: 48, publicKeyLength: 32, secretKeyLength: 64, signatureLength: 7856, implemented: true },
  { name: 'slh-dsa-sha2-128f', family: 'signature', fips: 'FIPS 205', seedLength: 48, publicKeyLength: 32, secretKeyLength: 64, signatureLength: 17088, implemented: true },
  { name: 'slh-dsa-sha2-192s', family: 'signature', fips: 'FIPS 205', seedLength: 72, publicKeyLength: 48, secretKeyLength: 96, signatureLength: 16224, implemented: true },
  { name: 'slh-dsa-sha2-192f', family: 'signature', fips: 'FIPS 205', seedLength: 72, publicKeyLength: 48, secretKeyLength: 96, signatureLength: 35664, implemented: true },
  { name: 'slh-dsa-sha2-256s', family: 'signature', fips: 'FIPS 205', seedLength: 96, publicKeyLength: 64, secretKeyLength: 128, signatureLength: 29792, implemented: true },
  { name: 'slh-dsa-sha2-256f', family: 'signature', fips: 'FIPS 205', seedLength: 96, publicKeyLength: 64, secretKeyLength: 128, signatureLength: 49856, implemented: true },
  { name: 'slh-dsa-shake-128s', family: 'signature', fips: 'FIPS 205', seedLength: 48, publicKeyLength: 32, secretKeyLength: 64, signatureLength: 7856, implemented: true },
  { name: 'slh-dsa-shake-128f', family: 'signature', fips: 'FIPS 205', seedLength: 48, publicKeyLength: 32, secretKeyLength: 64, signatureLength: 17088, implemented: true },
  { name: 'slh-dsa-shake-192s', family: 'signature', fips: 'FIPS 205', seedLength: 72, publicKeyLength: 48, secretKeyLength: 96, signatureLength: 16224, implemented: true },
  { name: 'slh-dsa-shake-192f', family: 'signature', fips: 'FIPS 205', seedLength: 72, publicKeyLength: 48, secretKeyLength: 96, signatureLength: 35664, implemented: true },
  { name: 'slh-dsa-shake-256s', family: 'signature', fips: 'FIPS 205', seedLength: 96, publicKeyLength: 64, secretKeyLength: 128, signatureLength: 29792, implemented: true },
  { name: 'slh-dsa-shake-256f', family: 'signature', fips: 'FIPS 205', seedLength: 96, publicKeyLength: 64, secretKeyLength: 128, signatureLength: 49856, implemented: true },
  // Falcon signatureLength is the fixed padded length and the compact
  // parameter-set maximum (666/1280 detached bytes; actual compact outputs
  // are ≤ this) — one number per row per the registry convention.
  { name: 'falcon-512', family: 'signature', fips: 'Falcon round 3', seedLength: 48, publicKeyLength: 897, secretKeyLength: 1281, signatureLength: 666, implemented: true },
  { name: 'falcon-1024', family: 'signature', fips: 'Falcon round 3', seedLength: 48, publicKeyLength: 1793, secretKeyLength: 2305, signatureLength: 1280, implemented: true },
  { name: 'falcon-padded-512', family: 'signature', fips: 'Falcon round 3', seedLength: 48, publicKeyLength: 897, secretKeyLength: 1281, signatureLength: 666, implemented: true },
  { name: 'falcon-padded-1024', family: 'signature', fips: 'Falcon round 3', seedLength: 48, publicKeyLength: 1793, secretKeyLength: 2305, signatureLength: 1280, implemented: true },
];

/** Registry row by canonical name (`'ml-kem768'`, `'falcon-padded-512'`, …),
 * or undefined when the name is unknown. Convenience lookup — consumers no
 * longer hand-build a name→row map (which could drift from `algorithms`). */
export function algorithmByName(name: string): AlgorithmInfo | undefined {
  return algorithms.find((a) => a.name === name);
}
