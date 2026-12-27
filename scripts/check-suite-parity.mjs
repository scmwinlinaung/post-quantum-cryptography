// Suite parity: the Dart twin (packages/post_quantum_cryptography/lib/src/)
// and the npm twin (packages/post-quantum/src/) must declare the SAME HPKE
// suite registries — RFC 9180 KEM/KDF/AEAD/mode IDs, draft-ietf-hpke-pq IDs,
// and the KEM-DEM box's frozen suite bundle. A divergence means one language
// speaks a suite the other doesn't, so their docs and cross-language vectors
// would drift apart. CI blocks that.
//
//   node scripts/check-suite-parity.mjs

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DART_HPKE = join(ROOT, 'packages', 'post_quantum_cryptography', 'lib', 'src', 'hpke.dart');
const TS_HPKE = join(ROOT, 'packages', 'post-quantum', 'src', 'hpke.ts');
const DART_DRAFT = join(ROOT, 'packages', 'post_quantum_cryptography', 'lib', 'src', 'draft.dart');
const TS_DRAFT = join(ROOT, 'packages', 'post-quantum', 'src', 'draft.ts');
const DART_BOX = join(ROOT, 'packages', 'post_quantum_cryptography', 'lib', 'src', 'box.dart');
const TS_BOX = join(ROOT, 'packages', 'post-quantum', 'src', 'box.ts');

// RFC 9180 §7 suite IDs, with each twin's spelling (Dart lowerCamelCase /
// TypeScript SCREAMING_SNAKE_CASE).
const SUITES = [
  ['kem_dh_x25519', 'kemDhX25519', 'KEM_DH_X25519'],
  ['kdf_hkdf_sha256', 'kdfHkdfSha256', 'KDF_HKDF_SHA256'],
  ['aead_aes_128_gcm', 'aeadAes128Gcm', 'AEAD_AES_128_GCM'],
  ['aead_aes_256_gcm', 'aeadAes256Gcm', 'AEAD_AES_256_GCM'],
  ['aead_chacha20_poly1305', 'aeadChaCha20Poly1305', 'AEAD_CHACHA20_POLY1305'],
  ['aead_export_only', 'aeadExportOnly', 'AEAD_EXPORT_ONLY'],
  ['mode_base', 'modeBase', 'MODE_BASE'],
  ['mode_psk', 'modePsk', 'MODE_PSK'],
  ['mode_auth', 'modeAuth', 'MODE_AUTH'],
  ['mode_auth_psk', 'modeAuthPsk', 'MODE_AUTH_PSK'],
];

// draft-ietf-hpke-pq ids (draft module), same parity rule.
const DRAFT_SUITES = [
  ['draft_kem_ml_kem_512', 'draftKemMlKem512', 'DRAFT_KEM_ML_KEM_512'],
  ['draft_kem_ml_kem_768', 'draftKemMlKem768', 'DRAFT_KEM_ML_KEM_768'],
  ['draft_kem_ml_kem_1024', 'draftKemMlKem1024', 'DRAFT_KEM_ML_KEM_1024'],
  ['draft_kem_mlkem768_p256', 'draftKemMlkem768P256', 'DRAFT_KEM_MLKEM768_P256'],
  ['draft_kem_mlkem1024_p384', 'draftKemMlkem1024P384', 'DRAFT_KEM_MLKEM1024_P384'],
  ['draft_kem_mlkem768_x25519', 'draftKemMlkem768X25519', 'DRAFT_KEM_MLKEM768_X25519'],
  ['draft_kem_dh_p256', 'draftKemDhP256', 'DRAFT_KEM_DH_P256'],
  ['draft_kem_dh_p384', 'draftKemDhP384', 'DRAFT_KEM_DH_P384'],
  ['draft_kem_dh_x25519', 'draftKemDhX25519', 'DRAFT_KEM_DH_X25519'],
  ['draft_kdf_hkdf_sha256', 'draftKdfHkdfSha256', 'DRAFT_KDF_HKDF_SHA256'],
  ['draft_kdf_hkdf_sha384', 'draftKdfHkdfSha384', 'DRAFT_KDF_HKDF_SHA384'],
  ['draft_kdf_hkdf_sha512', 'draftKdfHkdfSha512', 'DRAFT_KDF_HKDF_SHA512'],
  ['draft_kdf_shake128', 'draftKdfShake128', 'DRAFT_KDF_SHAKE128'],
  ['draft_kdf_shake256', 'draftKdfShake256', 'DRAFT_KDF_SHAKE256'],
  ['draft_kdf_turboshake128', 'draftKdfTurboShake128', 'DRAFT_KDF_TURBOSHAKE128'],
  ['draft_kdf_turboshake256', 'draftKdfTurboShake256', 'DRAFT_KDF_TURBOSHAKE256'],
  ['draft_mode_base', 'draftModeBase', 'DRAFT_MODE_BASE'],
  ['draft_mode_psk', 'draftModePsk', 'DRAFT_MODE_PSK'],
];

// KEM-DEM box frozen bundle (box module).
const BOX_SUITES = [
  ['hpke_box_id', 'hpkeBoxId', 'HPKE_BOX_ID'],
  ['hpke_box_kem_id', 'hpkeBoxKemId', 'HPKE_BOX_KEM_ID'],
  ['hpke_box_kdf_id', 'hpkeBoxKdfId', 'HPKE_BOX_KDF_ID'],
  ['hpke_box_aead_id', 'hpkeBoxAeadId', 'HPKE_BOX_AEAD_ID'],
  ['hpke_box_mode', 'hpkeBoxMode', 'HPKE_BOX_MODE'],
];

// Number() (not parseInt) so the hex 0xffff literal parses as 65535.
const readValue = (src, pattern) => {
  const m = src.match(pattern);
  return m ? Number(m[1]) : undefined;
};

// Raw match (no Number) for resolving identifier chains.
const readRaw = (src, pattern) => {
  const m = src.match(pattern);
  return m ? m[1] : undefined;
};

// Every Dart box const is initialized from a draft const, not a literal —
// resolve chains of `const int name = otherName;` across box.dart AND
// draft.dart before comparing.
const resolveConst = (name) => {
  const seen = new Set();
  let current = name;
  while (!seen.has(current)) {
    seen.add(current);
    const v =
      readRaw(dartBoxSrc, new RegExp(`\\bconst int ${current} = (\\w+);`)) ??
      readRaw(dartDraftSrc, new RegExp(`\\bconst int ${current} = (\\w+);`));
    if (v === undefined) return undefined;
    if (/^0x/.test(v) || /^\d+$/.test(v)) return Number(v);
    current = v;
  }
  return undefined;
};

const check = (label, entries, dartSrc, tsSrc, dartRead, tsRead) => {
  const problems = [];
  for (const [id, dartName, tsName] of entries) {
    const d = dartRead(dartSrc, dartName);
    const t = tsRead(tsSrc, tsName);
    if (d === undefined || t === undefined) {
      const missing = [d === undefined ? 'dart' : null, t === undefined ? 'ts' : null]
        .filter(Boolean)
        .join(' and ');
      problems.push(`${id}: missing from ${missing}`);
    } else if (d !== t) {
      problems.push(`${id}: dart=${d} ts=${t}`);
    }
  }
  if (problems.length > 0) {
    console.error(`suite parity FAILED (${label}: ${problems.length} divergence(s)):`);
    for (const p of problems) console.error(`  - ${p}`);
    process.exit(1);
  }
  return entries.length;
};

const dartHpkeSrc = readFileSync(DART_HPKE, 'utf8');
const tsHpkeSrc = readFileSync(TS_HPKE, 'utf8');
const dartDraftSrc = readFileSync(DART_DRAFT, 'utf8');
const tsDraftSrc = readFileSync(TS_DRAFT, 'utf8');
const dartBoxSrc = readFileSync(DART_BOX, 'utf8');
const tsBoxSrc = readFileSync(TS_BOX, 'utf8');

const literalDart = (src, name) =>
  readValue(src, new RegExp(`\\bconst int ${name} = (\\w+);`));
const literalTs = (src, name) =>
  readValue(src, new RegExp(`\\bexport const ${name} = (\\w+);`));

const nRfc = check('RFC 9180', SUITES, dartHpkeSrc, tsHpkeSrc, literalDart, literalTs);
const nDraft = check('draft', DRAFT_SUITES, dartDraftSrc, tsDraftSrc, literalDart, literalTs);
// Box consts: TS literals work (DRAFT_* resolve to literals inside box.ts's
// import scope? no — they're imported, so resolve the Dart chain and accept
// either a literal or an identifier chain on the TS side too).
const nBox = check('box', BOX_SUITES, dartBoxSrc, tsBoxSrc, (_src, name) => resolveConst(name), (_src, name) => {
  // TS box consts may be literals or imported identifiers, e.g.
  // HPKE_BOX_KEM_ID = DRAFT_KEM_MLKEM768_X25519.
  const raw = readRaw(tsBoxSrc, new RegExp(`\\bexport const ${name} = (\\w+);`));
  if (raw === undefined) return undefined;
  if (/^0x/.test(raw) || /^\d+$/.test(raw)) return Number(raw);
  const ref =
    readValue(tsDraftSrc, new RegExp(`\\bexport const ${raw} = (\\w+);`)) ??
    readValue(tsHpkeSrc, new RegExp(`\\bexport const ${raw} = (\\w+);`));
  return ref;
});

console.log(
  `suite parity: ${nRfc} RFC + ${nDraft} draft + ${nBox} box id(s) identical across dart and ts`,
);
