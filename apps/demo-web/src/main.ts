// Post-quantum playground — everything runs locally; the library is the only
// import and no network calls exist. The page mirrors the library's own test
// guarantees: implicit rejection never throws, tampered signatures fail.

import {
  AEAD_AES_128_GCM,
  AEAD_AES_256_GCM,
  AEAD_CHACHA20_POLY1305,
  KDF_HKDF_SHA256,
  KEM_DH_X25519,
  MODE_BASE,
  algorithms,
  bytesToHex,
  deriveKeyPair,
  falcon1024,
  falcon1024padded,
  falcon512,
  falcon512padded,
  hpkeBoxKeyPair,
  hpkeBoxPack,
  hpkeBoxSeal,
  hpkeBoxUnpack,
  hpkeOpen,
  hpkeSeal,
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
  ml_kem1024,
  ml_kem512,
  ml_kem768,
  ml_kem768_x25519,
  ml_kem768_p256,
  ml_kem1024_p384,
  mlDsaFromCoseKey,
  mlDsaFromPkcs8,
  mlDsaFromSpki,
  mlDsaToCoseKey,
  mlDsaToPkcs8,
  mlDsaToSpki,
  mlKemFromPkcs8,
  mlKemFromSpki,
  mlKemToPkcs8,
  mlKemToSpki,
  pemDecode,
  pemEncode,
  randomBytes,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_256f,
  slh_dsa_shake_128f,
  slh_dsa_shake_192f,
  slh_dsa_shake_256f,
  x25519,
  type MlDsa,
  type MLKEM,
  type Pkcs8Form,
} from '@winlinaung/post-quantum';
import './style.css';

// Minimal structural types: ML-KEM and X-Wing expose the same KEM shape and
// the ML-DSA sets and SLH-DSA f-variants the same signer shape; the demo only
// needs those.
interface KemApi {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(
    publicKey: Uint8Array,
    msg?: Uint8Array
  ): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

interface DsaApi {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(
    message: Uint8Array,
    secretKey: Uint8Array,
    opts?: { extraEntropy?: Uint8Array | false }
  ): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

const KEMS: Record<string, KemApi> = {
  'ml-kem512': ml_kem512,
  'ml-kem768': ml_kem768,
  'ml-kem1024': ml_kem1024,
  'ml-kem768-x25519': ml_kem768_x25519,
  // CG curve-growing hybrids (draft-irtf-cfrg-concrete-hybrid-kems) — the
  // pure-JS Weierstrass scalar mult makes them a few ms per op, still
  // comfortably playable.
  'ml-kem768-p256': ml_kem768_p256,
  'ml-kem1024-p384': ml_kem1024_p384,
};
const DSAS: Record<string, DsaApi> = {
  'ml-dsa44': ml_dsa44,
  'ml-dsa65': ml_dsa65,
  'ml-dsa87': ml_dsa87,
  // SLH-DSA f-variants only — the s-variants take minutes per sign in pure
  // JS and would freeze the tab, so they are documented in the picker hint
  // but not wired to buttons.
  'slh-dsa-sha2-128f': slh_dsa_sha2_128f,
  'slh-dsa-sha2-192f': slh_dsa_sha2_192f,
  'slh-dsa-sha2-256f': slh_dsa_sha2_256f,
  'slh-dsa-shake-128f': slh_dsa_shake_128f,
  'slh-dsa-shake-192f': slh_dsa_shake_192f,
  'slh-dsa-shake-256f': slh_dsa_shake_256f,
  // Falcon signs in milliseconds and keygens in under a second — all four
  // parameter sets are playable. The compact sets return variable-length
  // signatures (≤ the registry maximum); the padded sets return fixed-length.
  'falcon-512': falcon512,
  'falcon-1024': falcon1024,
  'falcon-padded-512': falcon512padded,
  'falcon-padded-1024': falcon1024padded,
};
const HASHES: Record<string, (msg: Uint8Array, opts?: { dkLen: number }) => Uint8Array> = {
  'sha3-256': (m) => sha3_256(m),
  'sha3-384': (m) => sha3_384(m),
  'sha3-512': (m) => sha3_512(m),
  // The XOF rows always run with an out-length (XOF set below), so the opts
  // argument is defined at runtime — the 0.3.1 ShakeFn type now says so.
  shake128: (m, o) => shake128(m, o as { dkLen: number }),
  shake256: (m, o) => shake256(m, o as { dkLen: number }),
};
const XOF = new Set(['shake128', 'shake256']);

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing #${id}`);
  return el as T;
};

const fmtMs = (ms: number): string => (ms < 1 ? '<1 ms' : `${ms.toFixed(1)} ms`);
const fmtBytes = (n: number): string =>
  n < 1024 ? `${n} B` : `${(n / 1024).toFixed(2)} kB`;

const hexPreview = (bytes: Uint8Array, head = 48): string => {
  const hex = bytesToHex(bytes);
  return hex.length <= head * 2
    ? hex
    : `${hex.slice(0, head * 2)}<span class="dim"> … (${bytes.length} bytes total)</span>`;
};

/** One result card. Replaces the card with the same key if present. */
function card(section: HTMLElement, key: string, html: string): void {
  let el = section.querySelector<HTMLElement>(`[data-key="${key}"]`);
  if (!el) {
    el = document.createElement('div');
    el.className = 'step';
    el.dataset.key = key;
    section.appendChild(el);
  }
  el.innerHTML = html;
}

const escapeHtml = (s: string): string =>
  s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');

const field = (name: string, bytes: Uint8Array, ms: number): string => `
  <div class="head"><span class="title">${name}</span>
  <span class="meta">${fmtBytes(bytes.length)} · ${fmtMs(ms)}</span></div>
  <div class="hex">${hexPreview(bytes)}</div>`;

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((v, i) => v === b[i]);

// --- KEM playground -----------------------------------------------------------
let kemKp: { publicKey: Uint8Array; secretKey: Uint8Array } | null = null;
let kemEnc: { cipherText: Uint8Array; sharedSecret: Uint8Array } | null = null;

const kemOut = $<HTMLElement>('kem-out');
const kemBtn = {
  keygen: $<HTMLButtonElement>('kem-keygen'),
  encap: $<HTMLButtonElement>('kem-encap'),
  decap: $<HTMLButtonElement>('kem-decap'),
  tamper: $<HTMLButtonElement>('kem-tamper'),
};
const kemReset = (): void => {
  kemKp = null;
  kemEnc = null;
  kemOut.innerHTML = '';
  kemBtn.encap.disabled = true;
  kemBtn.decap.disabled = true;
  kemBtn.tamper.disabled = true;
};

$('kem-select').addEventListener('change', kemReset);
kemBtn.keygen.addEventListener('click', () => {
  const kem = KEMS[$<HTMLSelectElement>('kem-select').value]!;
  let ms = 0;
  const t0 = performance.now();
  kemKp = kem.keygen();
  ms = performance.now() - t0;
  kemEnc = null;
  kemOut.innerHTML = '';
  card(kemOut, 'keygen', `${field('Keypair', kemKp.publicKey, ms)}<div class="hex"><span class="dim">secret key:</span> ${hexPreview(kemKp.secretKey, 24)}</div>`);
  kemBtn.encap.disabled = false;
  kemBtn.decap.disabled = true;
  kemBtn.tamper.disabled = true;
});
kemBtn.encap.addEventListener('click', () => {
  if (!kemKp) return;
  const kem = KEMS[$<HTMLSelectElement>('kem-select').value]!;
  const t0 = performance.now();
  kemEnc = kem.encapsulate(kemKp.publicKey);
  const ms = performance.now() - t0;
  card(kemOut, 'encap', `${field('Ciphertext (sent over the wire)', kemEnc.cipherText, ms)}<div class="hex"><span class="dim">encapsulated shared secret (sender):</span> ${hexPreview(kemEnc.sharedSecret, 24)}</div>`);
  kemBtn.decap.disabled = false;
  kemBtn.tamper.disabled = false;
});
kemBtn.decap.addEventListener('click', () => {
  if (!kemKp || !kemEnc) return;
  const kem = KEMS[$<HTMLSelectElement>('kem-select').value]!;
  const t0 = performance.now();
  const decapsulated = kem.decapsulate(kemEnc.cipherText, kemKp.secretKey);
  const ms = performance.now() - t0;
  const match = bytesToHex(decapsulated) === bytesToHex(kemEnc.sharedSecret);
  card(kemOut, 'decap', `<div class="head"><span class="title">Decapsulated shared secret (receiver)</span>
    <span class="meta">${fmtBytes(decapsulated.length)} · ${fmtMs(ms)}</span>
    <span class="badge ${match ? 'ok' : 'bad'}">${match ? 'secrets match ✓' : 'MISMATCH'}</span></div>
    <div class="hex">${hexPreview(decapsulated, 24)}</div>`);
});
kemBtn.tamper.addEventListener('click', () => {
  if (!kemKp || !kemEnc) return;
  const kem = KEMS[$<HTMLSelectElement>('kem-select').value]!;
  const bad = Uint8Array.from(kemEnc.cipherText);
  bad[bad.length >> 1] = bad[bad.length >> 1]! ^ 0x01;
  const t0 = performance.now();
  const rejected = kem.decapsulate(bad, kemKp.secretKey);
  const ms = performance.now() - t0;
  const sameAsReal = bytesToHex(rejected) === bytesToHex(kemEnc.sharedSecret);
  card(kemOut, 'tamper', `<div class="head"><span class="title">Tampered ciphertext → implicit rejection</span>
    <span class="meta">${fmtMs(ms)}</span>
    <span class="badge ${sameAsReal ? 'bad' : 'ok'}">no throw, different secret${sameAsReal ? '' : ' ✓'}</span></div>
    <div class="hex"><span class="dim">rejection secret:</span> ${hexPreview(rejected, 24)}</div>`);
});

// --- PQ KEM-DEM Box & RFC 9180 HPKE playground --------------------------------
let boxKp: { publicKey: Uint8Array; secretKey: Uint8Array } | null = null;
let boxLast: {
  blob: Uint8Array;
  aad: Uint8Array;
  plaintext: Uint8Array;
  encLen: number;
  ctLen: number;
  tagLen: number;
} | null = null;

const boxOut = $<HTMLElement>('box-out');
const boxBtn = {
  keygen: $<HTMLButtonElement>('box-keygen'),
  seal: $<HTMLButtonElement>('box-seal'),
  open: $<HTMLButtonElement>('box-open'),
  tamper: $<HTMLButtonElement>('box-tamper'),
  rfcRun: $<HTMLButtonElement>('hpke-rfc-run'),
};

boxBtn.keygen.addEventListener('click', () => {
  const seed = randomBytes(32);
  const t0 = performance.now();
  boxKp = hpkeBoxKeyPair(seed);
  const ms = performance.now() - t0;
  boxLast = null;
  boxOut.innerHTML = '';
  card(
    boxOut,
    'keygen',
    `${field('Recipient public key (MLKEM768-X25519)', boxKp.publicKey, ms)}
     <div class="hex"><span class="dim">32-byte root seed (secretKey):</span> ${hexPreview(seed, 32)}</div>`,
  );
  boxBtn.seal.disabled = false;
  boxBtn.open.disabled = true;
  boxBtn.tamper.disabled = true;
});

boxBtn.seal.addEventListener('click', () => {
  if (!boxKp) return;
  const plaintext = new TextEncoder().encode($<HTMLTextAreaElement>('box-msg').value);
  const aad = new TextEncoder().encode($<HTMLInputElement>('box-aad').value);
  const t0 = performance.now();
  const sealed = hpkeBoxSeal(boxKp.publicKey, plaintext, aad);
  const blob = hpkeBoxPack(sealed);
  const ms = performance.now() - t0;
  boxLast = {
    blob,
    aad,
    plaintext,
    encLen: sealed.enc.length,
    ctLen: sealed.ciphertext.length,
    tagLen: sealed.tag.length,
  };
  card(
    boxOut,
    'seal',
    `<div class="head"><span class="title">Sealed &amp; packed box blob (0x01 ‖ enc ‖ ct ‖ tag)</span>
      <span class="meta">${fmtBytes(blob.length)} (enc ${sealed.enc.length} B · ct ${sealed.ciphertext.length} B · tag ${sealed.tag.length} B) · ${fmtMs(ms)}</span></div>
     <div class="hex">${hexPreview(blob, 40)}</div>`,
  );
  boxBtn.open.disabled = false;
  boxBtn.tamper.disabled = false;
});

boxBtn.open.addEventListener('click', () => {
  if (!boxKp || !boxLast) return;
  const t0 = performance.now();
  const pt = hpkeBoxUnpack(boxLast.blob, boxKp.secretKey, boxLast.aad);
  const ms = performance.now() - t0;
  const match = bytesEqual(pt, boxLast.plaintext);
  const decodedText = new TextDecoder().decode(pt);
  card(
    boxOut,
    'open',
    `<div class="head"><span class="title">Unpacked &amp; opened box</span>
      <span class="meta">${fmtBytes(pt.length)} · ${fmtMs(ms)}</span>
      <span class="badge ${match ? 'ok' : 'bad'}">${match ? 'plaintext matches ✓' : 'MISMATCH'}</span></div>
     <div class="plain-out">${escapeHtml(decodedText)}</div>`,
  );
});

boxBtn.tamper.addEventListener('click', () => {
  if (!boxKp || !boxLast) return;
  const bad = Uint8Array.from(boxLast.blob);
  // Flip one bit inside the ciphertext/tag region.
  const idx = 1 + boxLast.encLen + Math.max(0, boxLast.ctLen >> 1);
  bad[idx] = bad[idx]! ^ 0x01;
  const t0 = performance.now();
  try {
    hpkeBoxUnpack(bad, boxKp.secretKey, boxLast.aad);
    throw new Error('tampered box opened — library broken');
  } catch (err) {
    const ms = performance.now() - t0;
    const msg = err instanceof Error ? err.message : String(err);
    card(
      boxOut,
      'tamper',
      `<div class="head"><span class="title">Tampered box blob (1 flipped bit) → fail-closed</span>
        <span class="meta">${fmtMs(ms)}</span>
        <span class="badge ok">rejected ✓</span></div>
       <div class="hex"><span class="dim">threw:</span> ${escapeHtml(msg)}</div>`,
    );
  }
});

boxBtn.rfcRun.addEventListener('click', () => {
  const aeadId = AEAD_AES_128_GCM;
  const params = {
    kemId: KEM_DH_X25519,
    kdfId: KDF_HKDF_SHA256,
    aeadId,
    mode: MODE_BASE,
  };
  const ikm = randomBytes(32);
  const plaintext = new TextEncoder().encode($<HTMLTextAreaElement>('box-msg').value);
  const aad = new TextEncoder().encode($<HTMLInputElement>('box-aad').value);
  const t0 = performance.now();
  const kp = deriveKeyPair(ikm);
  const sealed = hpkeSeal(params, kp.publicKey, plaintext, aad);
  const pt = hpkeOpen(params, sealed.enc, kp.secretKey, sealed.ciphertext, sealed.tag, aad);
  const ms = performance.now() - t0;
  const match = bytesEqual(pt, plaintext);
  const aeadNames: Record<number, string> = {
    [AEAD_AES_128_GCM]: 'AES-128-GCM',
    [AEAD_AES_256_GCM]: 'AES-256-GCM',
    [AEAD_CHACHA20_POLY1305]: 'ChaCha20-Poly1305',
  };
  card(
    boxOut,
    'rfc9180',
    `<div class="head"><span class="title">RFC 9180 HPKE (DHKEM(X25519) + HKDF-SHA256 + ${aeadNames[aeadId]})</span>
      <span class="meta">pk ${kp.publicKey.length} B · enc ${sealed.enc.length} B · ct ${sealed.ciphertext.length} B · tag ${sealed.tag.length} B · ${fmtMs(ms)}</span>
      <span class="badge ${match ? 'ok' : 'bad'}">${match ? 'roundtrip ✓' : 'MISMATCH'}</span></div>
     <div class="hex"><span class="dim">enc:</span> ${hexPreview(sealed.enc, 32)}</div>`,
  );
});

// --- Key encodings playground (SPKI / PKCS#8 / PEM / COSE_Key) ----------------
type EncEntry =
  | { kind: 'ml-kem'; kem: MLKEM; seedLen: 64 }
  | { kind: 'ml-dsa'; dsa: MlDsa; seedLen: 32 };

const ENC_SCHEMES: Record<string, EncEntry> = {
  'ml-kem512': { kind: 'ml-kem', kem: ml_kem512, seedLen: 64 },
  'ml-kem768': { kind: 'ml-kem', kem: ml_kem768, seedLen: 64 },
  'ml-kem1024': { kind: 'ml-kem', kem: ml_kem1024, seedLen: 64 },
  'ml-dsa44': { kind: 'ml-dsa', dsa: ml_dsa44, seedLen: 32 },
  'ml-dsa65': { kind: 'ml-dsa', dsa: ml_dsa65, seedLen: 32 },
  'ml-dsa87': { kind: 'ml-dsa', dsa: ml_dsa87, seedLen: 32 },
};

let encState: {
  entry: EncEntry;
  form: Pkcs8Form;
  seed: Uint8Array;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  spkiDer: Uint8Array;
  spkiPem: string;
  pkcs8Der: Uint8Array;
  pkcs8Pem: string;
  coseKey?: Uint8Array | undefined;
} | null = null;

const encOut = $<HTMLElement>('enc-out');
const encBtn = {
  gen: $<HTMLButtonElement>('enc-gen'),
  roundtrip: $<HTMLButtonElement>('enc-roundtrip'),
  tamper: $<HTMLButtonElement>('enc-tamper'),
};

const resetEnc = (): void => {
  encState = null;
  encOut.innerHTML = '';
  encBtn.roundtrip.disabled = true;
  encBtn.tamper.disabled = true;
};
$('enc-select').addEventListener('change', resetEnc);
$('enc-form').addEventListener('change', resetEnc);

encBtn.gen.addEventListener('click', () => {
  const entry = ENC_SCHEMES[$<HTMLSelectElement>('enc-select').value]!;
  const form = $<HTMLSelectElement>('enc-form').value as Pkcs8Form;
  const seed = randomBytes(entry.seedLen);
  const t0 = performance.now();
  const kp = entry.kind === 'ml-kem' ? entry.kem.keygen(seed) : entry.dsa.keygen(seed);
  const spkiDer =
    entry.kind === 'ml-kem'
      ? mlKemToSpki(entry.kem, kp.publicKey)
      : mlDsaToSpki(entry.dsa, kp.publicKey);
  const pkcs8Der =
    entry.kind === 'ml-kem'
      ? mlKemToPkcs8(entry.kem, { seed, secretKey: kp.secretKey }, { form })
      : mlDsaToPkcs8(entry.dsa, { seed, secretKey: kp.secretKey }, { form });
  const spkiPem = pemEncode('PUBLIC KEY', spkiDer);
  const pkcs8Pem = pemEncode('PRIVATE KEY', pkcs8Der);
  const coseKey =
    entry.kind === 'ml-dsa' ? mlDsaToCoseKey(entry.dsa, kp.publicKey, seed) : undefined;
  const ms = performance.now() - t0;
  encState = {
    entry,
    form,
    seed,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    spkiDer,
    spkiPem,
    pkcs8Der,
    pkcs8Pem,
    coseKey,
  };
  encOut.innerHTML = '';
  const coseHtml = coseKey
    ? `<div class="hex"><span class="dim">COSE_Key (RFC 9964, ${fmtBytes(coseKey.length)}):</span> ${hexPreview(coseKey, 32)}</div>`
    : '';
  card(
    encOut,
    'encode',
    `<div class="head"><span class="title">Encoded SPKI, PKCS#8 (${form})${coseKey ? ' &amp; COSE_Key' : ''}</span>
      <span class="meta">SPKI ${fmtBytes(spkiDer.length)} · PKCS#8 ${fmtBytes(pkcs8Der.length)} · ${fmtMs(ms)}</span></div>
     <pre class="pem">${escapeHtml(spkiPem)}</pre>
     <pre class="pem">${escapeHtml(pkcs8Pem)}</pre>${coseHtml}`,
  );
  encBtn.roundtrip.disabled = false;
  encBtn.tamper.disabled = false;
});

encBtn.roundtrip.addEventListener('click', () => {
  if (!encState) return;
  const t0 = performance.now();
  const spkiDecodedDer = pemDecode(encState.spkiPem, 'PUBLIC KEY');
  const pkcs8DecodedDer = pemDecode(encState.pkcs8Pem, 'PRIVATE KEY');
  let ok: boolean;
  let detail: string;
  if (encState.entry.kind === 'ml-kem') {
    const pk = mlKemFromSpki(encState.entry.kem, spkiDecodedDer);
    const priv = mlKemFromPkcs8(encState.entry.kem, pkcs8DecodedDer);
    ok =
      bytesEqual(pk, encState.publicKey) &&
      priv.form === encState.form &&
      (encState.form !== 'seed' || (priv.seed !== undefined && bytesEqual(priv.seed, encState.seed))) &&
      (encState.form !== 'expanded' ||
        (priv.expandedKey !== undefined && bytesEqual(priv.expandedKey, encState.secretKey))) &&
      (encState.form !== 'both' ||
        (priv.seed !== undefined &&
          bytesEqual(priv.seed, encState.seed) &&
          priv.expandedKey !== undefined &&
          bytesEqual(priv.expandedKey, encState.secretKey)));
    detail = `SPKI pk ${fmtBytes(pk.length)} · PKCS#8 form=${priv.form}`;
  } else {
    const pk = mlDsaFromSpki(encState.entry.dsa, spkiDecodedDer);
    const priv = mlDsaFromPkcs8(encState.entry.dsa, pkcs8DecodedDer);
    const cose = mlDsaFromCoseKey(encState.entry.dsa, encState.coseKey!);
    ok =
      bytesEqual(pk, encState.publicKey) &&
      priv.form === encState.form &&
      (encState.form !== 'seed' || (priv.seed !== undefined && bytesEqual(priv.seed, encState.seed))) &&
      (encState.form !== 'expanded' ||
        (priv.expandedKey !== undefined && bytesEqual(priv.expandedKey, encState.secretKey))) &&
      (encState.form !== 'both' ||
        (priv.seed !== undefined &&
          bytesEqual(priv.seed, encState.seed) &&
          priv.expandedKey !== undefined &&
          bytesEqual(priv.expandedKey, encState.secretKey))) &&
      bytesEqual(cose.publicKey, encState.publicKey) &&
      cose.seed !== undefined &&
      bytesEqual(cose.seed, encState.seed);
    detail = `SPKI pk ${fmtBytes(pk.length)} · PKCS#8 form=${priv.form} · COSE_Key alg=${encState.entry.dsa.info.type} (${fmtBytes(cose.publicKey.length)} pk + 32 B seed)`;
  }
  const ms = performance.now() - t0;
  card(
    encOut,
    'roundtrip',
    `<div class="head"><span class="title">Canonical PEM → DER / CBOR decode roundtrip</span>
      <span class="meta">${detail} · ${fmtMs(ms)}</span>
      <span class="badge ${ok ? 'ok' : 'bad'}">${ok ? 'byte-exact ✓' : 'MISMATCH'}</span></div>`,
  );
});

encBtn.tamper.addEventListener('click', () => {
  if (!encState) return;
  const t0 = performance.now();
  const errors: string[] = [];
  // Corrupt SPKI BIT STRING unused-bits byte (must be 0 per RFC 9935/9881).
  const badSpki = Uint8Array.from(encState.spkiDer);
  const unusedBitsIdx = badSpki.length - encState.publicKey.length - 1;
  badSpki[unusedBitsIdx] = badSpki[unusedBitsIdx]! ^ 0x01;

  // For PKCS#8 'both' form, flipping the last byte corrupts expandedKey and
  // triggers the RFC 9935/9881 §8.2 seed↔expanded consistency check; for
  // 'seed'/'expanded', append a trailing byte to test strict canonical DER.
  const badPkcs8 =
    encState.form === 'both'
      ? (() => {
          const copy = Uint8Array.from(encState.pkcs8Der);
          copy[copy.length - 1] = copy[copy.length - 1]! ^ 0x01;
          return copy;
        })()
      : (() => {
          const copy = new Uint8Array(encState.pkcs8Der.length + 1);
          copy.set(encState.pkcs8Der);
          copy[encState.pkcs8Der.length] = 0x00;
          return copy;
        })();

  try {
    if (encState.entry.kind === 'ml-kem') mlKemFromSpki(encState.entry.kem, badSpki);
    else mlDsaFromSpki(encState.entry.dsa, badSpki);
    errors.push('SPKI unexpectedly accepted');
  } catch (e) {
    errors.push(`SPKI rejected: ${e instanceof Error ? e.message : String(e)}`);
  }

  try {
    if (encState.entry.kind === 'ml-kem') mlKemFromPkcs8(encState.entry.kem, badPkcs8);
    else mlDsaFromPkcs8(encState.entry.dsa, badPkcs8);
    errors.push('PKCS#8 unexpectedly accepted');
  } catch (e) {
    const label = encState.form === 'both' ? 'PKCS#8 (§8.2 mismatch)' : 'PKCS#8 (trailing byte)';
    errors.push(`${label} rejected: ${e instanceof Error ? e.message : String(e)}`);
  }

  if (encState.coseKey && encState.entry.kind === 'ml-dsa') {
    const badCose = Uint8Array.from(encState.coseKey);
    badCose[0] = 0x9f; // indefinite map — forbidden by canonical CBOR
    try {
      mlDsaFromCoseKey(encState.entry.dsa, badCose);
      errors.push('COSE unexpectedly accepted');
    } catch (e) {
      errors.push(`COSE (non-canonical CBOR) rejected: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  const ms = performance.now() - t0;
  const allRejected = errors.every((e) => !e.includes('unexpectedly'));
  card(
    encOut,
    'tamper',
    `<div class="head"><span class="title">Strict canonical decoder tamper checks</span>
      <span class="meta">${fmtMs(ms)}</span>
      <span class="badge ${allRejected ? 'ok' : 'bad'}">${allRejected ? 'all rejected ✓' : 'FAILED'}</span></div>
     <div class="hex">${errors.map((e) => escapeHtml(e)).join('<br>')}</div>`,
  );
});

// --- Signature playground -----------------------------------------------------
let dsaKp: { publicKey: Uint8Array; secretKey: Uint8Array } | null = null;
let dsaSig: Uint8Array | null = null;

const dsaOut = $<HTMLElement>('dsa-out');
const dsaBtn = {
  keygen: $<HTMLButtonElement>('dsa-keygen'),
  sign: $<HTMLButtonElement>('dsa-sign'),
  verify: $<HTMLButtonElement>('dsa-verify'),
  tamper: $<HTMLButtonElement>('dsa-tamper'),
};
const dsaMsg = (): Uint8Array =>
  new TextEncoder().encode($<HTMLTextAreaElement>('dsa-msg').value);

$('dsa-select').addEventListener('change', () => {
  dsaKp = null;
  dsaSig = null;
  dsaOut.innerHTML = '';
  dsaBtn.sign.disabled = true;
  dsaBtn.verify.disabled = true;
  dsaBtn.tamper.disabled = true;
});

dsaBtn.keygen.addEventListener('click', () => {
  const dsa = DSAS[$<HTMLSelectElement>('dsa-select').value]!;
  const t0 = performance.now();
  dsaKp = dsa.keygen();
  const ms = performance.now() - t0;
  dsaSig = null;
  dsaOut.innerHTML = '';
  card(dsaOut, 'keygen', `${field('Public key', dsaKp.publicKey, ms)}<div class="hex"><span class="dim">secret key:</span> ${hexPreview(dsaKp.secretKey, 24)}</div>`);
  dsaBtn.sign.disabled = false;
  dsaBtn.verify.disabled = true;
  dsaBtn.tamper.disabled = true;
});
dsaBtn.sign.addEventListener('click', () => {
  if (!dsaKp) return;
  const dsa = DSAS[$<HTMLSelectElement>('dsa-select').value]!;
  const deterministic = $<HTMLSelectElement>('dsa-mode').value === 'deterministic';
  const t0 = performance.now();
  dsaSig = dsa.sign(dsaMsg(), dsaKp.secretKey, {
    ...(deterministic ? { extraEntropy: false as const } : {}),
  });
  const ms = performance.now() - t0;
  card(dsaOut, 'sign', `<div class="head"><span class="title">Signature (${deterministic ? 'deterministic' : 'hedged'})</span>
    <span class="meta">${fmtBytes(dsaSig.length)} · ${fmtMs(ms)}</span></div>
    <div class="hex">${hexPreview(dsaSig)}</div>`);
  dsaBtn.verify.disabled = false;
  dsaBtn.tamper.disabled = false;
});
const verifyCard = (key: string, sig: Uint8Array, label: string, ok: boolean, ms: number): void => {
  card(dsaOut, key, `<div class="head"><span class="title">${label}</span>
    <span class="meta">${fmtMs(ms)}</span>
    <span class="badge ${ok ? 'ok' : 'bad'}">${ok ? 'valid ✓' : 'rejected ✗'}</span></div>`);
};
dsaBtn.verify.addEventListener('click', () => {
  if (!dsaKp || !dsaSig) return;
  const dsa = DSAS[$<HTMLSelectElement>('dsa-select').value]!;
  const t0 = performance.now();
  const ok = dsa.verify(dsaSig, dsaMsg(), dsaKp.publicKey);
  verifyCard('verify', dsaSig, 'Verify untampered signature', ok, performance.now() - t0);
});
dsaBtn.tamper.addEventListener('click', () => {
  if (!dsaKp || !dsaSig) return;
  const dsa = DSAS[$<HTMLSelectElement>('dsa-select').value]!;
  const bad = Uint8Array.from(dsaSig);
  bad[bad.length >> 1] = bad[bad.length >> 1]! ^ 0x01;
  const t0 = performance.now();
  const ok = dsa.verify(bad, dsaMsg(), dsaKp.publicKey);
  verifyCard('tamper', bad, 'Verify tampered signature (1 flipped bit)', ok, performance.now() - t0);
  if (ok) throw new Error('tampered signature verified — the library is broken');
});

// --- Hash playground ----------------------------------------------------------
const runHash = (): void => {
  const algo = $<HTMLSelectElement>('hash-select').value;
  const xof = XOF.has(algo);
  $<HTMLElement>('hash-dklen-label').style.visibility = xof ? 'visible' : 'hidden';
  const input = new TextEncoder().encode($<HTMLTextAreaElement>('hash-msg').value);
  const dkLen = Math.max(1, Math.min(4096, Number($<HTMLInputElement>('hash-dklen').value) || 64));
  const t0 = performance.now();
  const digest = HASHES[algo]!(input, xof ? { dkLen } : undefined);
  const ms = performance.now() - t0;
  card($<HTMLElement>('hash-out'), 'digest', `<div class="head"><span class="title">${algo} digest</span>
    <span class="meta">${fmtBytes(digest.length)} · ${fmtMs(ms)}</span></div>
    <div class="hex">${hexPreview(digest, 64)}</div>`);
};
$('hash-run').addEventListener('click', runHash);
$('hash-msg').addEventListener('input', runHash);
$('hash-select').addEventListener('change', runHash);
$('hash-dklen').addEventListener('input', runHash);
runHash();

// --- Size table (registry-driven + classical baselines) -----------------------
type SizeRow = {
  name: string;
  family: string;
  fips: string;
  publicKeyLength: number;
  secretKeyLength: number;
  cipherTextLength?: number;
  signatureLength?: number;
  sharedSecretLength?: number;
};

// Classical baselines for contrast (x25519 is already a registry row above).
const CLASSICAL: SizeRow[] = [
  {
    name: 'ed25519 (classical signature)',
    family: 'classical',
    fips: 'RFC 8032',
    publicKeyLength: 32,
    secretKeyLength: 32,
    signatureLength: 64,
  },
  {
    name: 'ecdsa p-256 (classical signature)',
    family: 'classical',
    fips: 'FIPS 186-5',
    publicKeyLength: 64,
    secretKeyLength: 32,
    signatureLength: 64,
  },
];

const sizeBody = $<HTMLElement>('size-body');
const rows: SizeRow[] = [
  ...algorithms.filter((a) => a.implemented),
  ...CLASSICAL.map((c) => ({ ...c, family: 'classical' })),
];
for (const row of rows) {
  const tr = document.createElement('tr');
  if (row.family === 'classical') tr.className = 'classical';
  const cell = (v: number | undefined): string =>
    v === undefined ? '<td class="dash">—</td>' : `<td>${fmtBytes(v)}</td>`;
  tr.innerHTML = `
    <td class="name">${row.name}</td>
    <td>${row.fips}</td>
    ${cell(row.publicKeyLength)}
    ${cell(row.secretKeyLength)}
    ${cell(row.cipherTextLength)}
    ${cell(row.signatureLength)}
    ${cell(row.sharedSecretLength)}`;
  sizeBody.appendChild(tr);
}

// X25519 one-liner demo under the size table: classical ECDH ships in the
// same package (used by the X-Wing hybrid).
{
  const a = x25519.keygen();
  const b = x25519.keygen();
  const ssAB = x25519.getSharedSecret(a.secretKey, b.publicKey);
  const ssBA = x25519.getSharedSecret(b.secretKey, a.publicKey);
  const match = bytesToHex(ssAB) === bytesToHex(ssBA);
  card($<HTMLElement>('sizes'), 'x25519-note', `<div class="head"><span class="title">Bonus: X25519 agreement (the classical half of X-Wing)</span>
    <span class="badge ${match ? 'ok' : 'bad'}">${match ? 'secrets match ✓' : 'MISMATCH'}</span></div>
    <div class="hex"><span class="dim">shared secret:</span> ${hexPreview(ssAB, 32)}</div>`);
}

// --- Guided demo ---------------------------------------------------------------
// Plays the full story once: KEM keygen → encapsulate → decapsulate ("secrets
// match ✓") → tampered ciphertext (implicit rejection), then ML-DSA keygen →
// sign → verify ("valid ✓") → tampered signature ("rejected ✗"). The header
// button triggers it; `#demo` in the URL auto-plays (shareable deep link).
const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

let demoRunning = false;

/** Scroll to `btn`, pulse-highlight it, click it, hold the result visible. */
async function press(btn: HTMLButtonElement, holdMs: number): Promise<void> {
  btn.scrollIntoView({ behavior: 'smooth', block: 'center' });
  await sleep(400);
  btn.classList.add('demo-pulse');
  btn.click();
  await sleep(holdMs);
  btn.classList.remove('demo-pulse');
}

async function playDemo(): Promise<void> {
  if (demoRunning) return;
  demoRunning = true;
  document.body.classList.add('demo-playing');
  try {
    await press(kemBtn.keygen, 1400);
    await press(kemBtn.encap, 1400);
    await press(kemBtn.decap, 1800);
    await press(kemBtn.tamper, 2000);
    await press(boxBtn.keygen, 1400);
    await press(boxBtn.seal, 1600);
    await press(boxBtn.open, 1800);
    await press(boxBtn.tamper, 2000);
    await press(dsaBtn.keygen, 1400);
    await press(dsaBtn.sign, 1600);
    await press(dsaBtn.verify, 1800);
    await press(dsaBtn.tamper, 2000);
  } finally {
    document.body.classList.remove('demo-playing');
    demoRunning = false;
  }
}

document.getElementById('play-demo')?.addEventListener('click', playDemo);
if (location.hash === '#demo') {
  // let the page settle first — a shareable #demo link (and a screen
  // recording that opens it) should show the pristine page for a beat
  void sleep(1500).then(playDemo);
}
