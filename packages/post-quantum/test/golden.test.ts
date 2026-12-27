// Cross-language golden pins: both twins assert byte equality against the
// SAME committed fixture (vectors/cross-language/golden-v0.6.0.json), so they
// stay pinned together even if a toolchain breaks. The canary proves the
// comparison detects a corrupted value (the harness can fail).

import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ml_kem512,
  ml_kem768,
  ml_kem1024,
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
  ml_kem768_x25519,
  ml_kem768_p256,
  ml_kem1024_p384,
  x25519,
  sha3_256,
  shake256,
  slh_dsa_sha2_128f,
  slh_dsa_shake_128f,
  sha256,
  sha512,
  hmac,
  falcon512,
  falcon1024,
  falcon512padded,
  falcon1024padded,
} from '../src/index.js';
import { bytesToHex, hexToBytes } from '../src/utils.js';
import { hkdfExtract, hkdfExpand } from '../src/hkdf.js';
import { chacha20poly1305Seal } from '../src/chacha20poly1305.js';
import { aesGcmSeal } from '../src/gcm.js';
import { poly1305 } from '../src/poly1305.js';
import {
  deriveKeyPair,
  KEM_DH_X25519,
  KDF_HKDF_SHA256,
  newSenderContext,
  newReceiverContext,
} from '../src/hpke.js';
import {
  draftDeriveKeyPair,
  draftNewSenderContext,
  draftNewReceiverContext,
} from '../src/draft.js';
import {
  HPKE_BOX_AEAD_ID,
  HPKE_BOX_KDF_ID,
  HPKE_BOX_KEM_ID,
  HPKE_BOX_MODE,
  hpkeBoxKeyPair,
  hpkeBoxOpen,
  hpkeBoxPack,
  hpkeBoxUnpack,
} from '../src/box.js';
import { concatBytes } from '../src/utils.js';
import {
  mlDsaToCoseKey,
  mlDsaFromCoseKey,
  mlDsaToSpki,
  mlDsaFromSpki,
  mlDsaToPkcs8,
  mlDsaFromPkcs8,
  mlKemToSpki,
  mlKemFromSpki,
  mlKemToPkcs8,
  mlKemFromPkcs8,
  pemEncode,
} from '../src/index.js';
import { aes256CtrDrbg } from './drbg.js';

const GOLDEN = resolve(import.meta.dirname, '../../../vectors/cross-language/golden-v0.6.0.json');
const goldenExists = existsSync(GOLDEN);

type GoldenCase = {
  name: string;
  algo: string;
  in: Record<string, unknown>;
  out: Record<string, string>;
};
const load = (): GoldenCase[] =>
  (JSON.parse(readFileSync(GOLDEN, 'utf8')) as { cases: GoldenCase[] }).cases;

const KEMS: Record<string, typeof ml_kem768> = {
  'ML-KEM-512': ml_kem512,
  'ML-KEM-768': ml_kem768,
  'ML-KEM-1024': ml_kem1024,
};
const DSAS: Record<string, typeof ml_dsa65> = {
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
};
const SLHS: Record<string, typeof slh_dsa_shake_128f> = {
  'SLH-DSA-SHA2-128f': slh_dsa_sha2_128f,
  'SLH-DSA-SHAKE-128f': slh_dsa_shake_128f,
};
const FALCONS: Record<string, typeof falcon1024> = {
  'falcon-512': falcon512,
  'falcon-1024': falcon1024,
  'falcon-padded-512': falcon512padded,
  'falcon-padded-1024': falcon1024padded,
};
const CG_HYBRIDS = {
  'mlkem768-p256': ml_kem768_p256,
  'mlkem1024-p384': ml_kem1024_p384,
};

// Recomputes a golden case's outputs with the TS twin; the returned field
// names must match the fixture exactly.
function computeCase(c: GoldenCase): Record<string, string> {
  const input = c.in;
  switch (c.algo) {
    case 'ml-kem-chain': {
      const kem = KEMS[input.set as string]!;
      const kp = kem.keygen(hexToBytes(input.seed as string));
      const r = kem.encapsulate(kp.publicKey, hexToBytes(input.m as string));
      const bad = Uint8Array.from(r.cipherText);
      bad[100] = bad[100]! ^ 0x40;
      return {
        ek: bytesToHex(kp.publicKey),
        dk: bytesToHex(kp.secretKey),
        c: bytesToHex(r.cipherText),
        K: bytesToHex(r.sharedSecret),
        Kdecap: bytesToHex(kem.decapsulate(r.cipherText, kp.secretKey)),
        Krej: bytesToHex(kem.decapsulate(bad, kp.secretKey)),
      };
    }
    case 'ml-dsa-chain': {
      const dsa = DSAS[input.set as string]!;
      const msg = hexToBytes(input.msg as string);
      const ctx = hexToBytes(input.ctx as string);
      const rnd = hexToBytes(input.rnd as string);
      const kp = dsa.keygen(hexToBytes(input.seed as string));
      const sigDet = dsa.sign(msg, kp.secretKey, { context: ctx, extraEntropy: false });
      const sigRnd = dsa.sign(msg, kp.secretKey, { context: ctx, extraEntropy: rnd });
      return {
        pk: bytesToHex(kp.publicKey),
        sk: bytesToHex(kp.secretKey),
        sigDet: bytesToHex(sigDet),
        sigRnd: bytesToHex(sigRnd),
        okDet: `${dsa.verify(sigDet, msg, kp.publicKey, { context: ctx })}`,
        okRnd: `${dsa.verify(sigRnd, msg, kp.publicKey, { context: ctx })}`,
      };
    }
    case 'x25519-agreement': {
      const skA = hexToBytes(input.skA as string);
      const skB = hexToBytes(input.skB as string);
      const pkA = x25519.getPublicKey(skA);
      const pkB = x25519.getPublicKey(skB);
      return {
        pkA: bytesToHex(pkA),
        pkB: bytesToHex(pkB),
        ssAB: bytesToHex(x25519.getSharedSecret(skA, pkB)),
        ssBA: bytesToHex(x25519.getSharedSecret(skB, pkA)),
      };
    }
    case 'xwing-chain': {
      const kem = ml_kem768_x25519;
      const kp = kem.keygen(hexToBytes(input.seed as string));
      const r = kem.encapsulate(kp.publicKey, hexToBytes(input.randomness as string));
      const bad = Uint8Array.from(r.cipherText);
      bad[5] = bad[5]! ^ 0x08;
      return {
        pk: bytesToHex(kp.publicKey),
        sk: bytesToHex(kp.secretKey),
        ct: bytesToHex(r.cipherText),
        ss: bytesToHex(r.sharedSecret),
        ssDecap: bytesToHex(kem.decapsulate(r.cipherText, kp.secretKey)),
        ssRej: bytesToHex(kem.decapsulate(bad, kp.secretKey)),
      };
    }
    case 'cg-hybrid-chain': {
      const kem = (CG_HYBRIDS as Record<string, typeof ml_kem768_x25519>)[input.set as string]!;
      const kp = kem.keygen(hexToBytes(input.seed as string));
      const r = kem.encapsulate(kp.publicKey, hexToBytes(input.randomness as string));
      const bad = Uint8Array.from(r.cipherText);
      bad[5] = bad[5]! ^ 0x08;
      return {
        pk: bytesToHex(kp.publicKey),
        sk: bytesToHex(kp.secretKey),
        ct: bytesToHex(r.cipherText),
        ss: bytesToHex(r.sharedSecret),
        ssDecap: bytesToHex(kem.decapsulate(r.cipherText, kp.secretKey)),
        ssRej: bytesToHex(kem.decapsulate(bad, kp.secretKey)),
      };
    }
    case 'slh-dsa-chain': {
      const slh = SLHS[input.set as string]!;
      const msg = hexToBytes(input.msg as string);
      const ctx = hexToBytes(input.ctx as string);
      const rnd = hexToBytes(input.rnd as string);
      const kp = slh.keygen(hexToBytes(input.seed as string));
      const sigDet = slh.sign(msg, kp.secretKey, { context: ctx, extraEntropy: false });
      const sigRnd = slh.sign(msg, kp.secretKey, { context: ctx, extraEntropy: rnd });
      return {
        pk: bytesToHex(kp.publicKey),
        sk: bytesToHex(kp.secretKey),
        sigDet: bytesToHex(sigDet),
        sigRnd: bytesToHex(sigRnd),
        okDet: `${slh.verify(sigDet, msg, kp.publicKey, { context: ctx })}`,
        okRnd: `${slh.verify(sigRnd, msg, kp.publicKey, { context: ctx })}`,
      };
    }
    case 'falcon-chain': {
      const inst = FALCONS[input.set as string]!;
      // Keys: DRBG(seed) → keygen, mirroring the round-3 KAT protocol —
      // byte-identical to the fixture's KAT-sourced pk/sk.
      const realSeed = aes256CtrDrbg(hexToBytes(input.seed as string))(48);
      const kp = inst.keygen(realSeed);
      const msg = hexToBytes(input.msg as string);
      // The gen script's random hook draws (i * 7 + 0xca) & 0xff per byte;
      // this must match on both sides — any divergence fails the pin loudly.
      const rndHook = (n: number): Uint8Array =>
        Uint8Array.from({ length: n }, (_, i) => (i * 7 + 0xca) & 0xff);
      const sigDet = inst.sign(msg, kp.secretKey, { extraEntropy: false });
      const sigRnd = inst.sign(msg, kp.secretKey, { random: rndHook });
      return {
        pk: bytesToHex(kp.publicKey),
        sk: bytesToHex(kp.secretKey),
        sigDet: bytesToHex(sigDet),
        sigRnd: bytesToHex(sigRnd),
        okDet: `${inst.verify(sigDet, msg, kp.publicKey)}`,
        okRnd: `${inst.verify(sigRnd, msg, kp.publicKey)}`,
      };
    }
    case 'ml-dsa-cose-key': {
      const dsa = DSAS[input.set as string]!;
      const pub = hexToBytes(input.pub as string);
      const seed = hexToBytes(input.seed as string);
      const coseBuf = mlDsaToCoseKey(dsa, pub, seed);
      const bare = mlDsaToCoseKey(dsa, pub);
      const d1 = mlDsaFromCoseKey(dsa, coseBuf);
      const d2 = mlDsaFromCoseKey(dsa, bare);
      return {
        cose: bytesToHex(coseBuf),
        coseBare: bytesToHex(bare),
        pubBack: bytesToHex(d1.publicKey),
        seedBack: bytesToHex(d1.seed!),
        pubBackBare: bytesToHex(d2.publicKey),
      };
    }
    case 'ml-dsa-x509': {
      const dsa = DSAS[input.set as string]!;
      const pub = hexToBytes(input.pub as string);
      const seed = hexToBytes(input.seed as string);
      const kp = dsa.keygen(seed);
      const spki = mlDsaToSpki(dsa, pub);
      const pkcs8Seed = mlDsaToPkcs8(dsa, { seed });
      const pkcs8Both = mlDsaToPkcs8(dsa, { seed, secretKey: kp.secretKey }, { form: 'both' });
      const pkcs8BothPk = mlDsaToPkcs8(dsa, { seed, secretKey: kp.secretKey }, { form: 'both', includePublicKey: true });
      const dBoth = mlDsaFromPkcs8(dsa, pkcs8Both);
      const dBothPk = mlDsaFromPkcs8(dsa, pkcs8BothPk);
      const dRfc = mlDsaFromPkcs8(dsa, hexToBytes(input.rfcPkcs8 as string));
      return {
        spki: bytesToHex(spki),
        spkiPub: bytesToHex(mlDsaFromSpki(dsa, hexToBytes(input.rfcSpki as string))),
        pkcs8Seed: bytesToHex(pkcs8Seed),
        rfcPkcs8SeedBack: bytesToHex(dRfc.seed!),
        pkcs8SeedPem: pemEncode('PRIVATE KEY', pkcs8Seed),
        pkcs8Both: bytesToHex(pkcs8Both),
        pkcs8BothPk: bytesToHex(pkcs8BothPk),
        bothForm: dBoth.form,
        bothSeed: bytesToHex(dBoth.seed!),
        bothSk: bytesToHex(dBoth.expandedKey!),
        bothPk: bytesToHex(dBothPk.publicKey!),
      };
    }
    case 'ml-kem-x509': {
      const kem = KEMS[input.set as string]!;
      const pub = hexToBytes(input.pub as string);
      const seed = hexToBytes(input.seed as string);
      const kp = kem.keygen(seed);
      const spki = mlKemToSpki(kem, pub);
      const pkcs8Seed = mlKemToPkcs8(kem, { seed });
      const pkcs8Expanded = mlKemToPkcs8(kem, { secretKey: kp.secretKey }, { form: 'expanded' });
      const dRfc = mlKemFromPkcs8(kem, hexToBytes(input.rfcPkcs8 as string));
      return {
        spki: bytesToHex(spki),
        spkiPub: bytesToHex(mlKemFromSpki(kem, hexToBytes(input.rfcSpki as string))),
        pkcs8Seed: bytesToHex(pkcs8Seed),
        rfcPkcs8SeedBack: bytesToHex(dRfc.seed!),
        pkcs8SeedPem: pemEncode('PRIVATE KEY', pkcs8Seed),
        pkcs8Expanded: bytesToHex(pkcs8Expanded),
        expandedSk: bytesToHex(mlKemFromPkcs8(kem, pkcs8Expanded).expandedKey!),
      };
    }
    case 'hash-stream': {
      const chunks = (input.chunks as string[]).map((h) => hexToBytes(h));
      let len = 0;
      for (const c2 of chunks) len += c2.length;
      const msg = new Uint8Array(len);
      let off = 0;
      for (const c2 of chunks) {
        msg.set(c2, off);
        off += c2.length;
      }
      return {
        sha3_256: bytesToHex(sha3_256(msg)),
        shake256_64: bytesToHex(shake256(msg, { dkLen: 64 })),
        sha256: bytesToHex(sha256(msg)),
        sha512: bytesToHex(sha512(msg)),
      };
    }
    case 'hmac-longkey': {
      const key = hexToBytes(input.key as string);
      const msg = hexToBytes(input.msg as string);
      return {
        hmacSha256: bytesToHex(hmac(sha256, key, msg)),
        hmacSha512: bytesToHex(hmac(sha512, key, msg)),
      };
    }
    case 'hkdf-sha256': {
      const prk = hkdfExtract(sha256, hexToBytes(input.salt as string), hexToBytes(input.ikm as string));
      const okm = hkdfExpand(sha256, prk, hexToBytes(input.info as string), input.len as number);
      return { prk: bytesToHex(prk), okm: bytesToHex(okm) };
    }
    case 'aead-seal': {
      const seal = input.kind === 'aes-256-gcm' ? aesGcmSeal : chacha20poly1305Seal;
      const r = seal(
        hexToBytes(input.key as string),
        hexToBytes(input.nonce as string),
        hexToBytes(input.pt as string),
        hexToBytes(input.aad as string),
      );
      return { ct: bytesToHex(r.ciphertext), tag: bytesToHex(r.tag) };
    }
    case 'poly1305':
      return { tag: bytesToHex(poly1305(hexToBytes(input.key as string), hexToBytes(input.msg as string))) };
    case 'derive-keypair': {
      const kp = deriveKeyPair(hexToBytes(input.ikm as string));
      return { sk: bytesToHex(kp.secretKey), pk: bytesToHex(kp.publicKey) };
    }
    case 'draft-derive-keypair': {
      const kp = draftDeriveKeyPair(input.kemId as number, hexToBytes(input.ikm as string));
      return { sk: bytesToHex(kp.secretKey), pk: bytesToHex(kp.publicKey) };
    }
    case 'hpke-session':
      return computeHpkeSession(input);
    case 'draft-session':
      return computeDraftSession(input);
    case 'box-seal':
    case 'box-pack':
      return computeBoxCase(c.algo, input);
    default:
      throw new Error(`unknown algo ${c.algo}`);
  }
}

// RFC 9180 session recompute: enc, ct||tag per message, per-message opens
// ('ok'/'throws' when the case's flip index fires), exports from both sides.
function computeHpkeSession(input: Record<string, unknown>): Record<string, string> {
  const inp = input as {
    mode: number;
    aead: number;
    skRm: string;
    skEm: string;
    info: string;
    skSm?: string;
    psk?: string;
    pskId?: string;
    msgs: { pt: string; aad: string }[];
    exports: { ctx: string; L: number }[];
    flip?: number;
  };
  const senderParams = {
    kemId: KEM_DH_X25519,
    kdfId: KDF_HKDF_SHA256,
    aeadId: inp.aead,
    mode: inp.mode,
    info: hexToBytes(inp.info),
    ...(inp.psk ? { psk: hexToBytes(inp.psk), pskId: hexToBytes(inp.pskId!) } : {}),
    ...(inp.skSm ? { skSm: hexToBytes(inp.skSm) } : {}),
  };
  const session = newSenderContext(senderParams, x25519.getPublicKey(hexToBytes(inp.skRm)), hexToBytes(inp.skEm));
  const out: Record<string, string> = { enc: bytesToHex(session.enc) };
  const sealedMsgs = inp.msgs.map((m) => session.context.seal(hexToBytes(m.pt), hexToBytes(m.aad)));
  sealedMsgs.forEach((sealed, i) => {
    out[`msg${i}`] = bytesToHex(concatBytes(sealed.ciphertext, sealed.tag));
  });
  const receiver = newReceiverContext(
    { ...senderParams, pkSm: inp.skSm ? x25519.getPublicKey(hexToBytes(inp.skSm)) : undefined },
    session.enc, hexToBytes(inp.skRm),
  );
  sealedMsgs.forEach((sealed, i) => {
    let tag = sealed.tag;
    let corrupted = false;
    if (inp.flip !== undefined && inp.flip === i) {
      tag = Uint8Array.from(tag);
      tag[0] = tag[0]! ^ 0x01;
      corrupted = true;
    }
    try {
      receiver.open(sealed.ciphertext, tag, hexToBytes(inp.msgs[i]!.aad));
      if (corrupted) throw new Error('corrupted message opened on the TS side');
      out[`open${i}`] = 'ok';
    } catch (err) {
      if (!corrupted) throw err;
      out[`open${i}`] = 'throws';
    }
  });
  inp.exports.forEach((x, i) => {
    out[`exp${i}`] = bytesToHex(session.context.export(hexToBytes(x.ctx), x.L));
    out[`rexp${i}`] = bytesToHex(receiver.export(hexToBytes(x.ctx), x.L));
  });
  return out;
}

// Draft PQ session recompute (deterministic: randomness travels in the case).
function computeDraftSession(input: Record<string, unknown>): Record<string, string> {
  const inp = input as {
    kemId: number;
    kdfId: number;
    aead: number;
    mode: number;
    ikmR: string;
    randomness: string;
    info: string;
    msgs: { pt: string; aad: string }[];
    exports: { ctx: string; L: number }[];
    flip: number;
  };
  const params = {
    kemId: inp.kemId,
    kdfId: inp.kdfId,
    aeadId: inp.aead,
    mode: inp.mode,
    info: hexToBytes(inp.info),
  };
  const { publicKey: pkRm, secretKey: skRm } = draftDeriveKeyPair(inp.kemId, hexToBytes(inp.ikmR));
  const sender = draftNewSenderContext(params, pkRm, hexToBytes(inp.randomness));
  const receiver = draftNewReceiverContext(params, sender.enc, skRm);
  const out: Record<string, string> = { pk: bytesToHex(pkRm), sk: bytesToHex(skRm), enc: bytesToHex(sender.enc) };
  const sealedMsgs = inp.msgs.map((m) => sender.context.seal(hexToBytes(m.pt), hexToBytes(m.aad)));
  sealedMsgs.forEach((sealed, i) => {
    out[`msg${i}`] = bytesToHex(concatBytes(sealed.ciphertext, sealed.tag));
  });
  sealedMsgs.forEach((sealed, i) => {
    let tag = sealed.tag;
    const corrupted = inp.flip === i;
    if (corrupted) {
      tag = Uint8Array.from(tag);
      tag[0] = tag[0]! ^ 0x01;
    }
    try {
      const opened = receiver.open(sealed.ciphertext, tag, hexToBytes(inp.msgs[i]!.aad));
      if (corrupted) throw new Error('corrupted message opened on the TS side');
      out[`open${i}`] = bytesToHex(opened);
    } catch (err) {
      if (!corrupted) throw err;
      out[`open${i}`] = 'throws';
    }
  });
  inp.exports.forEach((x, i) => {
    out[`exp${i}`] = bytesToHex(sender.context.exportSecret(hexToBytes(x.ctx), x.L));
    out[`rexp${i}`] = bytesToHex(receiver.exportSecret(hexToBytes(x.ctx), x.L));
  });
  return out;
}

// KEM-DEM box recompute: the deterministic draft artifact and its opens.
function computeBoxCase(algo: string, input: Record<string, unknown>): Record<string, string> {
  const inp = input as { seed: string; randomness: string; pt: string; aad: string };
  const { publicKey: pkRm, secretKey: skRm } = hpkeBoxKeyPair(hexToBytes(inp.seed));
  const det = draftNewSenderContext(
    { kemId: HPKE_BOX_KEM_ID, kdfId: HPKE_BOX_KDF_ID, aeadId: HPKE_BOX_AEAD_ID, mode: HPKE_BOX_MODE, info: new Uint8Array(0) },
    pkRm,
    hexToBytes(inp.randomness),
  );
  const sealed = det.context.seal(hexToBytes(inp.pt), hexToBytes(inp.aad));
  if (algo === 'box-seal') {
    return {
      sk: bytesToHex(skRm),
      pk: bytesToHex(pkRm),
      enc: bytesToHex(det.enc),
      ct: bytesToHex(sealed.ciphertext),
      tag: bytesToHex(sealed.tag),
      open: bytesToHex(hpkeBoxOpen(det.enc, skRm, sealed.ciphertext, sealed.tag, hexToBytes(inp.aad))),
    };
  }
  const blob = hpkeBoxPack({ enc: det.enc, ciphertext: sealed.ciphertext, tag: sealed.tag });
  return {
    blob: bytesToHex(blob),
    unpack: bytesToHex(hpkeBoxUnpack(blob, skRm, hexToBytes(inp.aad))),
  };
}

describe('cross-language golden pins (TS side)', () => {
  it('golden fixture exists', () => {
    expect(goldenExists, 'commit vectors/cross-language/golden-v0.6.0.json (scripts/gen-golden.mjs)').toBe(true);
  });

  it('every case recomputes byte-exact', { timeout: 300_000 }, () => {
    // SLH-DSA chains sign several f-variant signatures: minutes, not seconds.
    for (const c of load()) {
      const got = computeCase(c);
      for (const [field, want] of Object.entries(c.out)) {
        expect(got[field], `${c.name}.${field}`).toBe(want);
      }
    }
  });

  it('canary: a corrupted golden value must be detected', () => {
    const c = load().find((x) => x.name === 'xwing-chain')!;
    const got = computeCase(c);
    // Flip one bit of the expected value: the comparison must diverge.
    const corrupted = bytesToHex(
      Uint8Array.from(hexToBytes(c.out.ss!), (b, i) => (i === 0 ? b ^ 0x01 : b))
    );
    expect(got.ss).not.toBe(corrupted);
  });
});
