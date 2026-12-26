// Hash gate: the owned src/hash.ts (SHA-3/SHAKE, FIPS 202) and src/sha2.ts
// (SHA-256/512, HMAC) implementations against the official NIST vectors
// committed at the repo root (vectors/hashes). The same files drive the Dart
// twin's suite, so a green run on both sides proves the vectors agree with
// both implementations. The two twins are additionally pinned to each other
// by the cross-language sweep (scripts/cross-check.mjs) and the golden pins.
//
// Zero-dependency constraint: no differential against third-party
// implementations here — the oracles are the committed CAVP/ACVP files
// (fetch-time sanity recomputes every SHA-2/HMAC case with node:crypto, so a
// corrupted fetch cannot pass) plus structural self-consistency checks.
//
// One-shot APIs accept byte-aligned input only, so bit-level KAT cases are
// exercised by the Dart suite's raw sponge and skipped here.

import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
  turboShake128,
  turboShake256,
} from "../src/hash.js";
import { sha256, sha384, sha512, hmac, Sha256, Sha512 } from "../src/sha2.js";
import { bytesToHex, hexToBytes } from "../src/utils.js";

const VECTORS = resolve(import.meta.dirname, "../../../vectors/hashes");

interface KatCase {
  len: number; // message length in BITS
  msg: Uint8Array;
  expected: Uint8Array;
}

function parseKat(file: string): KatCase[] {
  const body = readFileSync(join(VECTORS, file), "utf8");
  const cases: KatCase[] = [];
  let len = -1;
  let msg: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
  for (const raw of body.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("Len =")) {
      len = parseInt(line.split("=")[1]!.trim(), 10);
    } else if (line.startsWith("Msg =")) {
      msg = hexToBytes(line.split("=")[1]!.trim());
    } else if (line.startsWith("MD =") || line.startsWith("Squeezed =")) {
      cases.push({
        len,
        msg,
        expected: hexToBytes(line.split("=")[1]!.trim()),
      });
    }
  }
  return cases;
}

function runKat(
  file: string,
  hash: (msg: Uint8Array, opts?: { dkLen?: number }) => Uint8Array,
  outLen?: number,
) {
  const all = parseKat(file);
  // Byte-aligned cases only: the one-shot JS APIs have no bit-level entry
  // point. The Dart sponge suite covers the bit-level ones.
  const cases = all.filter((c) => c.len % 8 === 0);
  it(`${file} (${cases.length} byte-aligned of ${all.length} cases)`, () => {
    for (const { len, msg, expected } of cases) {
      const input = msg.subarray(0, len / 8) as Uint8Array<ArrayBuffer>;
      const out =
        outLen === undefined ? hash(input) : hash(input, { dkLen: outLen });
      expect(bytesToHex(out), `Len=${len}`).toBe(bytesToHex(expected));
    }
  });
}

describe("NIST CAVP ShortMsgKATs (owned hash.ts vs vectors)", () => {
  it("vectors present", () => {
    if (!existsSync(VECTORS))
      throw new Error("run scripts/fetch-vectors.mjs first");
  });
  runKat("ShortMsgKAT_SHA3-256.txt", (m) => sha3_256(m));
  runKat("ShortMsgKAT_SHA3-384.txt", (m) => sha3_384(m));
  runKat("ShortMsgKAT_SHA3-512.txt", (m) => sha3_512(m));
  runKat("ShortMsgKAT_SHAKE128.txt", (m, o) => shake128(m, o as { dkLen: number }), 512) // runKat passes dkLen whenever outLen is set
  runKat("ShortMsgKAT_SHAKE256.txt", (m, o) => shake256(m, o as { dkLen: number }), 512);
});

describe("owned hash.ts streaming semantics", () => {
  it("chunked absorb == one-shot across rate boundaries (136/168)", () => {
    const msg = new Uint8Array(700);
    for (let i = 0; i < msg.length; i++) msg[i] = (i * 7 + 3) & 0xff;
    for (const [xof, oneshot, dkLen] of [
      [shake128, shake128, 64],
      [shake256, shake256, 100],
    ] as const) {
      const splits = [
        [],
        [0],
        [1],
        [135, 1],
        [167, 1, 169],
        [136, 136],
        [300, 400],
      ];
      for (const sizes of splits) {
        const h = xof.create({ dkLen });
        let off = 0;
        for (const size of sizes) {
          h.update(msg.subarray(off, off + size));
          off += size;
        }
        h.update(msg.subarray(off));
        expect(bytesToHex(h.digest()), `xof splits ${sizes}`).toBe(
          bytesToHex(oneshot(msg, { dkLen })),
        );
      }
    }
    for (const sha of [sha3_256, sha3_512]) {
      const h = sha.create();
      h.update(msg.subarray(0, 135));
      h.update(msg.subarray(135, 136));
      h.update(msg.subarray(136));
      expect(bytesToHex(h.digest())).toBe(bytesToHex(sha(msg)));
    }
  });

  it("xofInto continues the same output stream", () => {
    const msg = new Uint8Array(50).fill(0xab);
    const stream = shake256.create({});
    stream.update(msg);
    const a = new Uint8Array(64);
    const b = new Uint8Array(64);
    stream.xofInto(a);
    stream.xofInto(b);
    const whole = new Uint8Array(128);
    shake256.create({}).update(msg).xofInto(whole);
    expect(bytesToHex(a)).toBe(bytesToHex(whole.subarray(0, 64)));
    expect(bytesToHex(b)).toBe(bytesToHex(whole.subarray(64)));
    stream.destroy();
  });
});

// ---------------------------------------------------------------------------
// Owned SHA-2 (src/sha2.ts). Oracles: the committed NIST ACVP SHA-2 /
// HMAC-SHA2 AFT vectors below (fetch-time sanity recomputes every case with
// node:crypto, so a corrupted fetch cannot pass), the SLH-DSA ACVP sha2-variant
// vectors that exercise the module end-to-end, and structural
// self-consistency: streaming == one-shot at every chunk split and block
// boundary, clone == uninterrupted, digestInto == digest, hmac streaming ==
// one-shot. The one-shot path itself is pinned by the AFT sets at >=500
// (SHA-256) / >=1000 (SHA-512) / >=150 (HMAC) official cases.

function patternMsg(len: number): Uint8Array {
  const msg = new Uint8Array(len);
  for (let i = 0; i < len; i++) msg[i] = (i * 11 + 5) & 0xff;
  return msg;
}

describe("owned sha2.ts structural self-consistency", () => {
  // Lengths straddle the block boundaries (64 for SHA-256, 128 for SHA-512)
  // where padding flips between one and two compression rounds.
  const lens = [
    0, 1, 8, 31, 32, 55, 56, 57, 63, 64, 65, 100, 111, 112, 119, 120, 127, 128,
    129, 192, 200, 255, 256, 300,
  ];

  it("one-shot == streaming at every boundary length", () => {
    for (const len of lens) {
      const msg = patternMsg(len);
      const h256 = new Sha256();
      h256.update(msg);
      expect(bytesToHex(sha256(msg)), `sha256 len=${len}`).toBe(
        bytesToHex(h256.digest()),
      );
      const h512 = new Sha512();
      h512.update(msg);
      expect(bytesToHex(sha512(msg)), `sha512 len=${len}`).toBe(
        bytesToHex(h512.digest()),
      );
    }
  });

  it("multi-arg one-shot == concatenated single-arg", () => {
    const a = patternMsg(70);
    const b = patternMsg(58);
    const c = patternMsg(200);
    expect(bytesToHex(sha256(a, b, c))).toBe(
      bytesToHex(sha256(concat(a, b, c))),
    );
    expect(bytesToHex(sha512(a, b, c))).toBe(
      bytesToHex(sha512(concat(a, b, c))),
    );
  });

  it("streaming equals one-shot across every chunk split", () => {
    const msg = patternMsg(400);
    const splits = [
      [],
      [0],
      [1],
      [63, 1],
      [64, 64],
      [127, 1],
      [128, 1, 127],
      [300, 100],
    ];
    for (const sizes of splits) {
      const h256 = new Sha256();
      const h512 = new Sha512();
      let off = 0;
      for (const size of sizes) {
        h256.update(msg.subarray(off, off + size));
        h512.update(msg.subarray(off, off + size));
        off += size;
      }
      h256.update(msg.subarray(off));
      h512.update(msg.subarray(off));
      expect(bytesToHex(h256.digest()), `sha256 splits ${sizes}`).toBe(
        bytesToHex(sha256(msg)),
      );
      expect(bytesToHex(h512.digest()), `sha512 splits ${sizes}`).toBe(
        bytesToHex(sha512(msg)),
      );
    }
  });

  it("clone mid-stream == uninterrupted; digestInto == digest", () => {
    const msg = patternMsg(200);
    for (const [ctor, outputLen, oneshot] of [
      [Sha256, 32, sha256],
      [Sha512, 64, sha512],
    ] as const) {
      const a = new ctor();
      a.update(msg.subarray(0, 70));
      const b = a.clone();
      a.update(msg.subarray(70));
      b.update(msg.subarray(70));
      const da = a.digest();
      expect(bytesToHex(da)).toBe(bytesToHex(b.digest()));
      expect(bytesToHex(da)).toBe(bytesToHex(oneshot(msg)));
      const out = new Uint8Array(outputLen);
      new ctor().update(msg).digestInto(out);
      expect(bytesToHex(out)).toBe(bytesToHex(oneshot(msg)));
    }
  });

  it("hmac == naive hash(ipad||key) || hash(opad||inner) at boundary lengths", () => {
    // RFC 2104/4231 reference construction, inlined so the boundary sweep is
    // checked against the definition, not just against itself. Key lengths
    // straddle the block sizes (64/128) to force the long-key hash-first
    // path, plus the empty-key edge.
    const naive = (
      hf: typeof sha256 | typeof sha512,
      key: Uint8Array,
      msg: Uint8Array,
    ): Uint8Array => {
      const blockLen = hf === sha256 ? 64 : 128;
      let k = key;
      if (k.length > blockLen) k = hf(k);
      const padded = new Uint8Array(blockLen);
      padded.set(k);
      const inner = new Uint8Array(blockLen + msg.length);
      const outer = new Uint8Array(blockLen + (hf === sha256 ? 32 : 64));
      outer.set(padded);
      for (let i = 0; i < blockLen; i++) {
        inner[i] = padded[i]! ^ 0x36;
        outer[i] = padded[i]! ^ 0x5c;
      }
      inner.set(msg, blockLen);
      outer.set(hf(inner), blockLen);
      return hf(outer);
    };
    for (const keyLen of [0, 1, 16, 32, 63, 64, 65, 100, 127, 128, 129, 200]) {
      const key = patternMsg(keyLen);
      for (const msgLen of [0, 1, 64, 200]) {
        const msg = patternMsg(msgLen + keyLen);
        expect(
          bytesToHex(hmac(sha256, key, msg)),
          `h256 key=${keyLen} msg=${msgLen}`,
        ).toBe(bytesToHex(naive(sha256, key, msg)));
        expect(
          bytesToHex(hmac(sha512, key, msg)),
          `h512 key=${keyLen} msg=${msgLen}`,
        ).toBe(bytesToHex(naive(sha512, key, msg)));
      }
    }
  });

  it("hmac streaming == one-shot; multi-part == concatenated", () => {
    const key = patternMsg(42);
    const msg = patternMsg(150);
    const st = hmac.create(sha256, key);
    st.update(msg.subarray(0, 60));
    st.update(msg.subarray(60, 130));
    st.update(msg.subarray(130));
    expect(bytesToHex(st.digest())).toBe(bytesToHex(hmac(sha256, key, msg)));
    expect(
      bytesToHex(hmac(sha256, key, msg.subarray(0, 99), msg.subarray(99))),
    ).toBe(bytesToHex(hmac(sha256, key, msg)));
    st.destroy();
  });

  it("single-use enforcement: digest twice throws", () => {
    const h = hmac.create(sha256, patternMsg(16));
    h.update(patternMsg(10));
    h.digest();
    expect(() => h.digest()).toThrow();
    expect(() => h.update(patternMsg(5))).toThrow();
    const one = sha256.create();
    one.update(patternMsg(3));
    one.digest();
    expect(() => one.update(patternMsg(1))).toThrow();
    expect(() => one.digest()).toThrow();
  });
});

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

describe("NIST ACVP SHA-2 / HMAC-SHA2 AFT vectors (owned sha2.ts)", () => {
  const load = (name: string) => {
    const p = resolve(VECTORS, name);
    if (!existsSync(p)) return null;
    return JSON.parse(readFileSync(p, "utf8")) as {
      algorithm: string;
      aft: Record<string, string | number>[];
    };
  };

  it("sha256 vs ACVP SHA2-256 AFT", () => {
    const doc = load("sha2-256.json");
    expect(doc, "run scripts/fetch-vectors.mjs").not.toBeNull();
    expect(doc!.aft.length).toBeGreaterThanOrEqual(500);
    for (const c of doc!.aft) {
      if ((c.len as number) % 8 !== 0) continue;
      const got = bytesToHex(sha256(hexToBytes(c.msg as string)));
      expect(got, `len=${c.len}`).toBe((c.md as string).toLowerCase());
    }
  });

  it("sha512 vs ACVP SHA2-512 AFT", () => {
    const doc = load("sha2-512.json");
    expect(doc, "run scripts/fetch-vectors.mjs").not.toBeNull();
    expect(doc!.aft.length).toBeGreaterThanOrEqual(1000);
    for (const c of doc!.aft) {
      if ((c.len as number) % 8 !== 0) continue;
      const got = bytesToHex(sha512(hexToBytes(c.msg as string)));
      expect(got, `len=${c.len}`).toBe((c.md as string).toLowerCase());
    }
  });

  for (const [file, fn, hf] of [
    ["hmac-sha2-256.json", hmac, sha256],
    ["hmac-sha2-512.json", hmac, sha512],
  ] as const) {
    it(`hmac vs ACVP ${file}`, () => {
      const doc = load(file);
      expect(doc, "run scripts/fetch-vectors.mjs").not.toBeNull();
      expect(doc!.aft.length).toBeGreaterThanOrEqual(150);
      for (const c of doc!.aft) {
        const key = hexToBytes(c.key as string);
        const msg = hexToBytes(c.msg as string);
        const macLenBytes = (c.macLen as number) / 8;
        const full = bytesToHex(fn(hf, key, msg));
        // ACVP truncates MACs from the left.
        expect(
          full.slice(0, macLenBytes * 2),
          `keyLen=${c.keyLen} msgLen=${c.msgLen}`,
        ).toBe((c.mac as string).toLowerCase());
      }
    });
  }

  // SHA-384 (v0.4.1): no ACVP mirror distribution exists upstream, so the
  // fixture is generated (node:crypto oracle at fetch time) and includes the
  // RFC 6234 §8.5 D.1 "abc" known answer as a fixed anchor.
  it("sha384 vs generated SHA2-384 fixture (incl. RFC 6234 abc)", () => {
    const doc = load("sha2-384.json");
    expect(doc, "run scripts/fetch-vectors.mjs").not.toBeNull();
    expect(doc!.aft.length).toBeGreaterThanOrEqual(20);
    for (const c of doc!.aft) {
      const got = bytesToHex(sha384(hexToBytes(c.msg as string)));
      expect(got, `len=${c.len}`).toBe((c.md as string).toLowerCase());
    }
    // Fixed anchor independent of the fixture: RFC 6234 §8.5 D.1 ("abc").
    // Cross-checked against node:crypto when the fixture was generated —
    // if this ever disagrees with the fixture's first case, STOP.
    expect(bytesToHex(sha384(new TextEncoder().encode("abc")))).toBe(
      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    );
    expect(
      bytesToHex(sha384(new TextEncoder().encode("abc"))),
    ).toBe((doc!.aft[0]!.md as string).toLowerCase());
  });

  it("hmac vs generated HMAC-SHA2-384 fixture", () => {
    const doc = load("hmac-sha2-384.json");
    expect(doc, "run scripts/fetch-vectors.mjs").not.toBeNull();
    expect(doc!.aft.length).toBeGreaterThanOrEqual(7);
    for (const c of doc!.aft) {
      const key = hexToBytes(c.key as string);
      const msg = hexToBytes(c.msg as string);
      const macLenBytes = (c.macLen as number) / 8;
      const full = bytesToHex(hmac(sha384, key, msg));
      expect(
        full.slice(0, macLenBytes * 2),
        `keyLen=${c.keyLen} msgLen=${c.msgLen}`,
      ).toBe((c.mac as string).toLowerCase());
    }
  });

  it("sha384 structural: streaming == one-shot at boundary lengths; sha384Hash works", () => {
    for (const len of [0, 1, 63, 64, 65, 127, 128, 129, 256]) {
      const msg = new Uint8Array(len).fill(0x5a);
      const one = bytesToHex(sha384(msg));
      const h = sha384.create();
      const mid = len >> 1;
      h.update(msg.subarray(0, mid));
      h.update(msg.subarray(mid));
      expect(bytesToHex(h.digest()), `len=${len}`).toBe(one);
    }
    expect(sha384.blockLen).toBe(128);
    expect(sha384.outputLen).toBe(48);
  });
});

describe("TurboSHAKE (RFC 9861, owned 12-round KP sponge)", () => {
  interface TsCase {
    size: number;
    msgLen: number;
    domain: number;
    outLen: number;
    msg: string;
    digest?: string;
    last32Digest?: string;
  }
  const loadKat = (): TsCase[] | null => {
    const p = resolve(VECTORS, "turboshake-rfc9861.json");
    if (!existsSync(p)) return null;
    return (JSON.parse(readFileSync(p, "utf8")) as { kat: TsCase[] }).kat;
  };

  it("RFC 9861 §5 KATs (all domains incl. D ≠ 0x1f, multi-block, long squeeze)", () => {
    const kat = loadKat();
    expect(kat, "run scripts/fetch-vectors.mjs").not.toBeNull();
    expect(kat!.length).toBeGreaterThanOrEqual(25);
    for (const c of kat!) {
      const fn = c.size === 128 ? turboShake128 : turboShake256;
      const out = fn(hexToBytes(c.msg), { dkLen: c.outLen, domain: c.domain });
      const want = (c.last32Digest ?? c.digest)!;
      const got = bytesToHex(
        c.last32Digest ? out.subarray(out.length - 32) : out,
      );
      expect(
        got,
        `TS${c.size} msgLen=${c.msgLen} D=${c.domain} outLen=${c.outLen}`,
      ).toBe(want);
    }
  });

  it("domain byte defaults to 0x1f; rejects out-of-range domains per RFC range", () => {
    const msg = new Uint8Array(10).fill(0x11);
    expect(bytesToHex(turboShake128(msg, { dkLen: 16 }))).toBe(
      bytesToHex(turboShake128(msg, { dkLen: 16, domain: 0x1f })),
    );
    expect(bytesToHex(turboShake256(msg, { dkLen: 16 }))).toBe(
      bytesToHex(turboShake256(msg, { dkLen: 16, domain: 0x1f })),
    );
    expect(() => turboShake128(msg, { dkLen: 16, domain: 0x00 })).toThrow();
    expect(() => turboShake128(msg, { dkLen: 16, domain: 0x80 })).toThrow();
  });
});

// FIPS 180-4 §5.1.1 regression: the padding block carries the FULL 64-bit
// message length — a zeroed high word silently corrupts every digest from
// 2^29 bytes (512 MiB) up. Streams past that boundary and checks against the
// node:crypto oracle (the same independent implementation that flagged the
// original defect).
describe("sha2 64-bit length field at and beyond 2^29 bytes", () => {
  const MIB = 1 << 20;
  const stream = (
    mib: number,
    extraLen: number,
    H: new () => { update(data: Uint8Array): unknown; digest(): Uint8Array },
  ) => {
    const h = new H();
    const chunk = new Uint8Array(MIB);
    for (let i = 0; i < mib; i++) h.update(chunk);
    h.update(new Uint8Array(extraLen));
    return bytesToHex(h.digest());
  };

  it(
    "sha256: 512 MiB digest matches node:crypto (high length word nonzero)",
    () => {
      const ref = createHash("sha256");
      ref.update(Buffer.alloc(512 * MIB, 0));
      expect(stream(512, 0, Sha256)).toBe(ref.digest("hex"));
    },
    { timeout: 180_000 },
  );

  it(
    "sha256: 512 MiB + 55 (padding overflow branch) matches node:crypto",
    () => {
      const ref = createHash("sha256");
      ref.update(Buffer.alloc(512 * MIB + 55, 0));
      expect(stream(512, 55, Sha256)).toBe(ref.digest("hex"));
    },
    { timeout: 180_000 },
  );

  it(
    "sha512: 512 MiB digest matches node:crypto (128-bit length stays right)",
    () => {
      const ref = createHash("sha512");
      ref.update(Buffer.alloc(512 * MIB, 0));
      expect(stream(512, 0, Sha512)).toBe(ref.digest("hex"));
    },
    { timeout: 180_000 },
  );
});
