// Falcon (round 3) — M3 keygen KATs.
//
// Byte-exact against the official round-3 KATs (100 vectors per parameter
// set) and the PQClean clean-implementation NISTKATs (1 vector per set, which
// also exercise the padded instances — padded keys are identical to compact).
//
// The KAT protocol (vectors/falcon/README.md): each case's 48-byte `seed`
// instantiates the NIST AES256-CTR DRBG from the submission's katrng.c
// (vendored + sha256-pinned); the FIRST 48-byte draw is the keygen seed —
// the .rsp seed field itself is not. Later draws of the same stream feed
// signing randomness (used by the M5 sign KATs). test/drbg.ts is a
// line-for-line port of the vendored katrng.c; its AES tables are
// script-verified against that file and the compiled C was the development
// oracle for the full stream.
//
// Falcon keygen is implementation-specific (the spec under-specifies the
// NTRU solve), so these vectors pin THIS library's keygen — sign/verify
// remain portable across conformant implementations. The 200 byte-exact
// keypairs are the cross-library reference: noble-post-quantum 0.8.0 passes
// the identical loop (its test/falcon.test.ts).

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  __tests,
  falcon1024,
  falcon512,
  falcon512padded,
  falcon1024padded,
} from "../src/falcon.js";
import { shake256 } from "../src/hash.js";
import { sha256 } from "../src/sha2.js";
import { bytesToHex } from "../src/utils.js";
import { aes256CtrDrbg } from "./drbg.js";

const VEC = resolve(import.meta.dirname, "../../../vectors/falcon");

interface KatVector {
  count: number;
  seed: Uint8Array;
  pk: Uint8Array;
  sk: Uint8Array;
  msg: Uint8Array;
  sm: Uint8Array;
}

/** Parse a round-3/PQClean KAT file into structured vectors (hex is case-insensitive). */
function loadKAT(file: string, withSig = false): KatVector[] {
  const src = readFileSync(resolve(VEC, file), "utf8");
  const out: KatVector[] = [];
  for (const block of src.split(/\n\n/)) {
    const field = (k: string): string | undefined =>
      block.match(new RegExp(`^${k} = ([0-9a-fA-F]*)$`, "m"))?.[1];
    const seed = field("seed");
    const pk = field("pk");
    const sk = field("sk");
    const count = block.match(/^count = (\d+)$/m)?.[1];
    if (seed === undefined || pk === undefined || sk === undefined) continue;
    const hexToBytes = (h: string): Uint8Array =>
      Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
    out.push({
      count: parseInt(count ?? "0", 10),
      seed: hexToBytes(seed),
      pk: hexToBytes(pk),
      sk: hexToBytes(sk),
      // Signature fields only exist in the round-3 .rsp files (PQClean NISTKATs
      // are keygen-only); open()/verify() suites load with withSig: true.
      msg: withSig ? hexToBytes(field("msg")!) : new Uint8Array(0),
      sm: withSig ? hexToBytes(field("sm")!) : new Uint8Array(0),
    });
  }
  return out;
}

/**
 * Deterministic keygen comparison for one vector: seed → DRBG → 48B → keys.
 * Yields to the event loop afterwards — a chunk of Falcon-1024 keygens blocks
 * the worker for several seconds, and vitest's worker RPC ("onTaskUpdate")
 * times out if the loop never frees; the yield keeps CI clean without
 * weakening any assertion.
 */
async function checkVector(
  inst: {
    keygen: (seed: Uint8Array) => {
      publicKey: Uint8Array;
      secretKey: Uint8Array;
    };
    getPublicKey: (sk: Uint8Array) => Uint8Array;
  },
  t: KatVector,
): Promise<void> {
  const rng = aes256CtrDrbg(t.seed);
  const realSeed = rng(48);
  const keys = inst.keygen(realSeed);
  await new Promise((r) => setTimeout(r, 0));
  expect(bytesToHex(keys.secretKey)).toBe(bytesToHex(t.sk));
  expect(bytesToHex(keys.publicKey)).toBe(bytesToHex(t.pk));
  // getPublicKey must recover pk from the encoded secret key byte-exactly.
  expect(bytesToHex(inst.getPublicKey(keys.secretKey))).toBe(bytesToHex(t.pk));
}

// Chunk size mirrors noble's test file: each vector costs a full keygen, and
// chunked its keep individual failures localized and timeouts generous.
const CHUNK = 10;

describe("falcon round-3 KAT keygen (byte-exact)", () => {
  it("falcon512: 100 vectors present", () => {
    expect(loadKAT("round3/falcon512-KAT.rsp").length).toBe(100);
  });
  for (let start = 0; start < 100; start += CHUNK) {
    const end = Math.min(start + CHUNK, 100);
    it(`falcon512 KAT [${start}-${end - 1}]`, async () => {
      const vectors = loadKAT("round3/falcon512-KAT.rsp");
      for (const t of vectors.slice(start, end))
        await checkVector(falcon512, t);
    });
  }

  it("falcon1024: 100 vectors present", () => {
    expect(loadKAT("round3/falcon1024-KAT.rsp").length).toBe(100);
  });
  for (let start = 0; start < 100; start += CHUNK) {
    const end = Math.min(start + CHUNK, 100);
    it(`falcon1024 KAT [${start}-${end - 1}]`, async () => {
      const vectors = loadKAT("round3/falcon1024-KAT.rsp");
      for (const t of vectors.slice(start, end))
        await checkVector(falcon1024, t);
    });
  }

  it("pqclean keygen: 512 + 1024 (compact encodings)", async () => {
    for (const [file, inst] of [
      ["pqclean/nistkat_out_falcon-512_clean", falcon512],
      ["pqclean/nistkat_out_falcon-1024_clean", falcon1024],
    ] as const) {
      const vectors = loadKAT(file);
      expect(vectors.length).toBe(1);
      await checkVector(inst, vectors[0]!);
    }
  });

  it("pqclean keygen: padded instances (keys identical to compact)", async () => {
    for (const [file, inst] of [
      ["pqclean/nistkat_out_falcon-padded-512_clean", falcon512padded],
      ["pqclean/nistkat_out_falcon-padded-1024_clean", falcon1024padded],
    ] as const) {
      const vectors = loadKAT(file);
      expect(vectors.length).toBe(1);
      await checkVector(inst, vectors[0]!);
    }
  });
});

// --- M4: verify -------------------------------------------------------------

/**
 * One KAT vector through the whole verify surface:
 * - `attached.open(sm)` must reproduce the embedded message (the official
 *   attached wire format: [2B len][40B nonce][msg][1B type][compressed s₂]);
 * - the detached re-framing ([1B 0x30+logn][nonce][compressed s₂]) must verify;
 * - the same signature under a different public key must fail.
 */
function checkVerify(
  inst: {
    verify: (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array) => boolean;
    attached: { open: (sig: Uint8Array, pk: Uint8Array) => Uint8Array };
  },
  t: KatVector,
  wrongPk: Uint8Array,
): void {
  const logn = Math.log2(inst === falcon512 ? 512 : 1024);
  expect(bytesToHex(inst.attached.open(t.sm, t.pk))).toBe(bytesToHex(t.msg));
  // Detached framing over the same signature: the attached layout is
  // [2B len][40B nonce][msg][1B type][compressed s₂], so the nonce lives at
  // sm[2..42] and the compressed s₂ field runs from after the type byte to
  // the end of sm.
  const nonce = t.sm.slice(2, 2 + 40);
  const s2comp = t.sm.slice(2 + 40 + t.msg.length + 1);
  const detached = Uint8Array.of(0x30 + logn, ...nonce, ...s2comp);
  expect(inst.verify(detached, t.msg, t.pk)).toBe(true);
  expect(inst.verify(detached, t.msg, wrongPk)).toBe(false);
}

const VER_CHUNK = 10;

describe("falcon round-3 KAT verify (200+ / 200-)", () => {
  it("falcon512: 100 signed vectors present", () => {
    expect(loadKAT("round3/falcon512-KAT.rsp", true).length).toBe(100);
  });
  for (let start = 0; start < 100; start += VER_CHUNK) {
    const end = Math.min(start + VER_CHUNK, 100);
    it(`falcon512 verify [${start}-${end - 1}]`, () => {
      const vectors = loadKAT("round3/falcon512-KAT.rsp", true);
      for (let i = start; i < end; i++) {
        const wrongPk = vectors[(i + 1) % 100]!.pk;
        checkVerify(falcon512, vectors[i]!, wrongPk);
      }
    });
  }

  it("falcon1024: 100 signed vectors present", () => {
    expect(loadKAT("round3/falcon1024-KAT.rsp", true).length).toBe(100);
  });
  for (let start = 0; start < 100; start += VER_CHUNK) {
    const end = Math.min(start + VER_CHUNK, 100);
    it(`falcon1024 verify [${start}-${end - 1}]`, () => {
      const vectors = loadKAT("round3/falcon1024-KAT.rsp", true);
      for (let i = start; i < end; i++) {
        const wrongPk = vectors[(i + 1) % 100]!.pk;
        checkVerify(falcon1024, vectors[i]!, wrongPk);
      }
    });
  }

  // Malformed inputs fold into `false` — verify() must never throw for
  // untrusted bytes once argument types and fixed-length key checks pass.
  it("falcon verify adversarial (malformed never throws)", () => {
    const t = loadKAT("round3/falcon512-KAT.rsp", true)[0]!;
    const nonce = t.sm.slice(2, 2 + 40);
    const s2comp = t.sm.slice(2 + 40 + t.msg.length + 1);
    const detached = Uint8Array.of(0x30 + 9, ...nonce, ...s2comp);
    expect(falcon512.verify(detached, t.msg, t.pk)).toBe(true);

    // Flipped bit inside the compressed-s field: either the decode is
    // non-canonical or the norm check fails — both fold into false.
    const flipped = detached.slice();
    flipped[flipped.length - 1] = flipped[flipped.length - 1]! ^ 0x08;
    expect(falcon512.verify(flipped, t.msg, t.pk)).toBe(false);
    // Flipped hash-relevant byte (nonce).
    const flippedNonce = Uint8Array.of(0x30 + 9, ...nonce, ...s2comp);
    flippedNonce[5] = flippedNonce[5]! ^ 0x10;
    expect(falcon512.verify(flippedNonce, t.msg, t.pk)).toBe(false);
    // Truncated and empty containers.
    expect(
      falcon512.verify(detached.slice(0, detached.length - 1), t.msg, t.pk),
    ).toBe(false);
    expect(falcon512.verify(new Uint8Array(0), t.msg, t.pk)).toBe(false);
    // Appended zero byte breaks the canonical unpadded bitlength.
    const appended = new Uint8Array(detached.length + 1);
    appended.set(detached);
    expect(falcon512.verify(appended, t.msg, t.pk)).toBe(false);
    // Wrong tag byte.
    const wrongTag = detached.slice();
    wrongTag[0] = 0x31;
    expect(falcon512.verify(wrongTag, t.msg, t.pk)).toBe(false);
    // Detached signature above the parameter-set maximum.
    const tooLong = new Uint8Array(1 + 40 + 712);
    tooLong[0] = 0x30 + 9;
    expect(falcon512.verify(tooLong, t.msg, t.pk)).toBe(false);
    // Wrong message.
    const wrongMsg = t.msg.slice();
    wrongMsg[0] = wrongMsg[0]! ^ 1;
    expect(falcon512.verify(detached, wrongMsg, t.pk)).toBe(false);
    // Non-canonical public key encoding (flipped coefficient bit) folds into
    // false instead of leaking a codec error.
    const badPk = t.pk.slice();
    badPk[10] = badPk[10]! ^ 0x04;
    expect(falcon512.verify(detached, t.msg, badPk)).toBe(false);
  });
});

// --- M5: sign ---------------------------------------------------------------

/**
 * One KAT vector through the whole sign surface. The DRBG stream continues
 * after the keygen draw (40-byte nonce, then 48-byte sampler seed), so
 * `seal()` must reproduce the official `sm` byte-exactly — including any
 * resampling the reference's compressor forced (its stream position carries).
 */
async function checkSign(
  inst: {
    keygen: (seed: Uint8Array) => {
      publicKey: Uint8Array;
      secretKey: Uint8Array;
    };
    attached: {
      seal: (
        msg: Uint8Array,
        sk: Uint8Array,
        opts: { random: (n: number) => Uint8Array },
      ) => Uint8Array;
      open: (sig: Uint8Array, pk: Uint8Array) => Uint8Array;
    };
  },
  t: KatVector,
): Promise<void> {
  const rng = aes256CtrDrbg(t.seed);
  const realSeed = rng(48);
  const keys = inst.keygen(realSeed);
  await new Promise((r) => setTimeout(r, 0));
  expect(bytesToHex(keys.secretKey)).toBe(bytesToHex(t.sk));
  const sm = inst.attached.seal(t.msg, keys.secretKey, { random: rng });
  expect(bytesToHex(sm)).toBe(bytesToHex(t.sm));
  expect(bytesToHex(inst.attached.open(t.sm, keys.publicKey))).toBe(
    bytesToHex(t.msg),
  );
}

const SIGN_CHUNK = 10; // same cost profile as keygen: a full NTRU solve per vector

describe("falcon round-3 KAT sign (byte-exact sm)", () => {
  it("falcon512: 100 signed vectors present", () => {
    expect(loadKAT("round3/falcon512-KAT.rsp", true).length).toBe(100);
  });
  for (let start = 0; start < 100; start += SIGN_CHUNK) {
    const end = Math.min(start + SIGN_CHUNK, 100);
    it(`falcon512 sign [${start}-${end - 1}]`, async () => {
      const vectors = loadKAT("round3/falcon512-KAT.rsp", true);
      for (const t of vectors.slice(start, end)) await checkSign(falcon512, t);
    });
  }

  it("falcon1024: 100 signed vectors present", () => {
    expect(loadKAT("round3/falcon1024-KAT.rsp", true).length).toBe(100);
  });
  for (let start = 0; start < 100; start += SIGN_CHUNK) {
    const end = Math.min(start + SIGN_CHUNK, 100);
    it(`falcon1024 sign [${start}-${end - 1}]`, async () => {
      const vectors = loadKAT("round3/falcon1024-KAT.rsp", true);
      for (const t of vectors.slice(start, end)) await checkSign(falcon1024, t);
    });
  }

  // One vector per file; the padded ones exercise the padded attached encoder,
  // the padded-1024 vector forces the padded encoder's resampling path.
  it("pqclean sign: 4 vectors (compact + padded attached encoders)", async () => {
    for (const [file, inst] of [
      ["pqclean/nistkat_out_falcon-512_clean", falcon512],
      ["pqclean/nistkat_out_falcon-1024_clean", falcon1024],
      ["pqclean/nistkat_out_falcon-padded-512_clean", falcon512padded],
      ["pqclean/nistkat_out_falcon-padded-1024_clean", falcon1024padded],
    ] as const) {
      const vectors = loadKAT(file, true);
      expect(vectors.length).toBe(1);
      await checkSign(inst, vectors[0]!);
    }
  });

  // Round-3 KAT count=82 has a 1240-byte s2, one more than the padded format
  // holds, so padded signing samples again. The reference re-inits the sampler
  // PRNG per attempt (prng_init ends with prng_refill), discarding the rejected
  // attempt's unread buffer. There is no official padded vector for a retry;
  // the digest comes from a port of the round-3 reference signer.
  it("falcon1024padded: round-3 count=82 forces a padded retry", async () => {
    const t = loadKAT("round3/falcon1024-KAT.rsp", true)[82]!;
    // sm = [2B payloadLen][nonce][msg][hdr][s2]; payloadLen - 1 is the s2 length.
    const s2Len = ((t.sm[0]! << 8) | t.sm[1]!) - 1;
    expect(s2Len).toBe(1240); // one byte over the 1239-byte padded budget
    const rng = aes256CtrDrbg(t.seed);
    rng(48); // keygen seed
    const sm = falcon1024padded.attached.seal(t.msg, t.sk, { random: rng });
    expect(sm.length).toBe(1280 + t.msg.length);
    expect(bytesToHex(sha256(sm))).toBe(
      "1717a4a2fef0a67efea899394a93457eb6c25ae4a3fbce141d3b973278edb448",
    );
    expect(bytesToHex(falcon1024padded.attached.open(sm, t.pk))).toBe(
      bytesToHex(t.msg),
    );
  });
});

// Deterministic Falcon (Lazar-Peikert, github.com/algorand/falcon): the
// unpadded `extraEntropy: false` derivation (fixed FALCON_DET salt +
// SHAKE256(logn || sk || msg) sampler stream) must match the upstream KATs'
// framing exactly: detached signature with the 40-byte salt dropped, header
// MSB set (0x30+logn | 0x80), and a leading salt-version byte 0x00.
describe("falcon deterministic signing (algorand/falcon KATs)", () => {
  it("extraEntropy: false matches Deterministic Falcon KATs (32+16)", () => {
    const enc = new TextEncoder();
    for (const [scheme, n, count] of [
      [falcon512, 512, 32],
      [falcon1024, 1024, 16],
    ] as const) {
      const file = resolve(VEC, `algorand-det/falcon-det${n}-KAT.txt`);
      const kats = readFileSync(file, "utf8").trim().split("\n");
      expect(kats.length).toBe(count);
      const inst = n === 512 ? __tests.falcon512 : __tests.falcon1024;
      for (let i = 0; i < kats.length; i++) {
        const id = String(i).padStart(4, "0");
        const msg = shake256(enc.encode("msg-" + id), { dkLen: i });
        const { secretKey, publicKey } = inst.keygenRaw(
          enc.encode("key-" + id),
        );
        const sig = scheme.sign(msg, secretKey, { extraEntropy: false });
        expect(scheme.verify(sig, msg, publicKey)).toBe(true);
        const det = Uint8Array.of(sig[0]! | 0x80, 0, ...sig.subarray(41));
        expect(bytesToHex(det)).toBe(kats[i]);
      }
    }
  });
});

// The entropy contract: `extraEntropy: false` is reproducible and bound to
// (key, message); supplied entropy is mixed in, not used as the stream; the
// hedged path differs from the deterministic one; all three verify.
describe("falcon signing determinism + entropy binding", () => {
  it("deterministic / hedged / fixed-random semantics", () => {
    const det = { extraEntropy: false } as const;
    const m1 = new Uint8Array([1, 2, 3]);
    const m2 = new Uint8Array([1, 2, 4]);
    const nonce = (sig: Uint8Array) => sig.slice(1, 41);
    const body = (sig: Uint8Array) => sig.slice(41);
    for (const scheme of [falcon512, falcon512padded, falcon1024]) {
      const padded = scheme === falcon512padded;
      const logn = scheme === falcon1024 ? 10 : 9;
      const k1 = scheme.keygen(new Uint8Array(48).fill(1));
      const k2 = scheme.keygen(new Uint8Array(48).fill(2));
      const a = scheme.sign(m1, k1.secretKey, det);
      const b = scheme.sign(m2, k1.secretKey, det);
      const c = scheme.sign(m1, k2.secretKey, det);
      expect(bytesToHex(scheme.sign(m1, k1.secretKey, det))).toBe(
        bytesToHex(a),
      );
      expect(scheme.verify(a, m1, k1.publicKey)).toBe(true);
      expect(scheme.verify(b, m2, k1.publicKey)).toBe(true);
      expect(scheme.verify(c, m1, k2.publicKey)).toBe(true);
      // The sampler stream is bound to the secret key and the message.
      expect(bytesToHex(body(b))).not.toBe(bytesToHex(body(a)));
      expect(bytesToHex(body(c))).not.toBe(bytesToHex(body(a)));
      if (padded) {
        expect(bytesToHex(nonce(b))).not.toBe(bytesToHex(nonce(a)));
        expect(bytesToHex(nonce(c))).not.toBe(bytesToHex(nonce(a)));
      } else {
        // Deterministic Falcon salt: version || logn || "FALCON_DET" || zeros
        const salt = new Uint8Array(40);
        salt.set([0, logn, ...new TextEncoder().encode("FALCON_DET")]);
        expect(bytesToHex(nonce(a))).toBe(bytesToHex(salt));
        expect(bytesToHex(nonce(b))).toBe(bytesToHex(salt));
      }
      // Supplied entropy is mixed in, not used as the stream itself, and is
      // left untouched.
      const entropy = new Uint8Array(48).fill(9);
      const h = scheme.sign(m1, k1.secretKey, { extraEntropy: entropy });
      expect(bytesToHex(entropy)).toBe(bytesToHex(new Uint8Array(48).fill(9)));
      expect(
        bytesToHex(scheme.sign(m1, k1.secretKey, { extraEntropy: entropy })),
      ).toBe(bytesToHex(h));
      expect(scheme.verify(h, m1, k1.publicKey)).toBe(true);
      expect(bytesToHex(nonce(h))).not.toBe(bytesToHex(nonce(a)));
      expect(
        bytesToHex(
          nonce(scheme.sign(m2, k1.secretKey, { extraEntropy: entropy })),
        ),
      ).not.toBe(bytesToHex(nonce(h)));
      // All-zero entropy is not the same input as no entropy.
      expect(
        bytesToHex(
          nonce(
            scheme.sign(m1, k1.secretKey, { extraEntropy: new Uint8Array(48) }),
          ),
        ),
      ).not.toBe(bytesToHex(nonce(a)));
      expect(() =>
        scheme.sign(m1, k1.secretKey, { extraEntropy: new Uint8Array(47) }),
      ).toThrow();
    }
    // One key used in both modes must not sign the same hashed point twice.
    const k = falcon512.keygen(new Uint8Array(48).fill(1));
    expect(bytesToHex(nonce(falcon512.sign(m1, k.secretKey, det)))).not.toBe(
      bytesToHex(nonce(falcon512padded.sign(m1, k.secretKey, det))),
    );
  });

  it("fixed random hook is reproducible", () => {
    const rnd = (len: number) => new Uint8Array(len).fill(7);
    const msg = new Uint8Array([1, 2, 3]);
    for (const scheme of [falcon512, falcon512padded, falcon1024]) {
      const { secretKey, publicKey } = scheme.keygen(
        new Uint8Array(48).fill(1),
      );
      const s1 = scheme.sign(msg, secretKey, { random: rnd });
      const s2 = scheme.sign(msg, secretKey, { random: rnd });
      expect(bytesToHex(s2)).toBe(bytesToHex(s1));
      expect(scheme.verify(s1, msg, publicKey)).toBe(true);
    }
  });
});

// Decode/re-encode idempotence over every official vector signature: the
// compressed-s payload must survive decode→encode byte-exactly (the canonical
// compressed form is a fixed point of the codec). This self-contained decoder
// oracle replaces the dropped differential block over every official vector.
describe("falcon compressed-s decode/re-encode idempotence", () => {
  const hexToBytes = (h: string): Uint8Array =>
    Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));

  it("round-3 KAT sm (200) + PQClean padded (4): encode(decode(s2)) == s2", () => {
    const files: [string, any, boolean][] = [
      ["round3/falcon512-KAT.rsp", __tests.falcon512, false],
      ["round3/falcon1024-KAT.rsp", __tests.falcon1024, false],
      ["pqclean/nistkat_out_falcon-512_clean", __tests.falcon512, false],
      ["pqclean/nistkat_out_falcon-1024_clean", __tests.falcon1024, false],
      [
        "pqclean/nistkat_out_falcon-padded-512_clean",
        __tests.falcon512padded,
        true,
      ],
      [
        "pqclean/nistkat_out_falcon-padded-1024_clean",
        __tests.falcon1024padded,
        true,
      ],
    ];
    let checked = 0;
    for (const [file, inst, padded] of files) {
      for (const t of loadKAT(file, true)) {
        // compact attached sm: [2B payloadLen][40B nonce][msg][1B type][s2comp]
        // padded attached sm: [1B tag][40B nonce][fixed-width s2comp][msg]
        const off = padded ? 1 + 40 : 2 + 40 + t.msg.length + 1;
        const end = padded ? t.sm.length - t.msg.length : t.sm.length;
        const s2comp = t.sm.subarray(off, end);
        expect(s2comp.length, file).toBeGreaterThan(0);
        const s2 = inst.compCoder.decode(s2comp);
        // Compact payloads are canonical, so re-encoding reproduces them
        // byte-exactly. Padded payloads carry an all-zero tail the codec
        // normalizes away — re-encoding must equal the canonical prefix, and
        // every stripped byte must be zero (the same invariant verify() pins).
        let canon = s2comp.length;
        while (canon > 0 && s2comp[canon - 1] === 0) canon--;
        expect(bytesToHex(inst.compCoder.encode(s2)), file).toBe(
          bytesToHex(s2comp.subarray(0, canon)),
        );
        checked++;
      }
    }
    expect(checked).toBe(204);
  });

  it("algorand det lines (32+16): det framing payload idempotent", () => {
    for (const [n, count, coder] of [
      [512, 32, __tests.falcon512.compCoder],
      [1024, 16, __tests.falcon1024.compCoder],
    ] as const) {
      const kats = readFileSync(
        resolve(VEC, `algorand-det/falcon-det${n}-KAT.txt`),
        "utf8",
      )
        .trim()
        .split("\n");
      expect(kats.length).toBe(count);
      for (const line of kats) {
        // det line framing: [0x30+logn|0x80][0x00][compressed s2]
        const s2comp = hexToBytes(line).subarray(2);
        expect(bytesToHex(coder.encode(coder.decode(s2comp)))).toBe(
          line.slice(4),
        );
      }
    }
  });
});
