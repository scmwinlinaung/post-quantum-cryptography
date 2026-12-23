// Post-quantum playground — everything runs locally; the library is the only
// import and no network calls exist. The page mirrors the library's own test
// guarantees: implicit rejection never throws, tampered signatures fail.

import {
  algorithms,
  bytesToHex,
  falcon1024,
  falcon1024padded,
  falcon512,
  falcon512padded,
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
  ml_kem1024,
  ml_kem512,
  ml_kem768,
  ml_kem768_x25519,
  ml_kem768_p256,
  ml_kem1024_p384,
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

const field = (name: string, bytes: Uint8Array, ms: number): string => `
  <div class="head"><span class="title">${name}</span>
  <span class="meta">${fmtBytes(bytes.length)} · ${fmtMs(ms)}</span></div>
  <div class="hex">${hexPreview(bytes)}</div>`;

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
    await press(kemBtn.keygen, 1600);
    await press(kemBtn.encap, 1600);
    await press(kemBtn.decap, 2000);
    await press(kemBtn.tamper, 2200);
    await press(dsaBtn.keygen, 1600);
    await press(dsaBtn.sign, 1700);
    await press(dsaBtn.verify, 1900);
    await press(dsaBtn.tamper, 2200);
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
