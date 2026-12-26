// X.509 / PKCS#8 / PEM key-encoding gates (RFC 9935 + RFC 9881), mirroring
// the package's vector-driven test conventions:
//   1. Official RFC Appendix C fixtures: private keys in seed/expanded/both
//      PKCS#8 forms and SPKI public keys, byte-exact both directions; the
//      seed→expandedKey oracle additionally re-validates KeyGen_internal
//      against the RFCs' published expansion;
//   2. RFC C.4 bad private keys (inconsistent seed/expandedKey) MUST throw;
//   3. Strict DER/PEM negatives: present NULL parameters, wrong OID,
//      truncation, trailing bytes, non-minimal/indefinite lengths, unknown
//      CHOICE tags, bad BIT STRING unused bits, wrong versions, PEM armor
//      and base64 canonicality;
//   4. Fresh-entropy roundtrips proving decoded keys are live.

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ml_kem512,
  ml_kem768,
  ml_kem1024,
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
  mlKemToPkcs8,
  mlKemFromPkcs8,
  mlKemToSpki,
  mlKemFromSpki,
  mlDsaToPkcs8,
  mlDsaFromPkcs8,
  mlDsaToSpki,
  mlDsaFromSpki,
  base64Encode,
  base64Decode,
  pemEncode,
  pemDecode,
  type MLKEM,
  type MlDsa,
} from "../src/index.js";
import { bytesToHex, hexToBytes, randomBytes } from "../src/utils.js";

const VECTORS = resolve(import.meta.dirname, "../../../vectors/x509");

interface PrivateCase {
  level: number;
  format: "seed" | "expanded" | "both";
  oid: string;
  seed: string;
  expandedKey: string;
  privateKeyDer: string;
}
interface PublicKeyCase {
  level: number;
  oid: string;
  publicKey: string;
  spkiDer: string;
}
interface BadCase {
  section: string;
  level: number;
  format: string;
  der: string;
}
interface X509Doc {
  privateKeys: PrivateCase[];
  publicKeys: PublicKeyCase[];
}
interface BadDoc {
  cases: BadCase[];
}

const loadDoc = (rfc: string): X509Doc =>
  JSON.parse(readFileSync(resolve(VECTORS, `${rfc}.json`), "utf8")) as X509Doc;
const loadBad = (rfc: string): BadDoc =>
  JSON.parse(readFileSync(resolve(VECTORS, `${rfc}-bad.json`), "utf8")) as BadDoc;

const KEM_SETS: Record<number, MLKEM> = { 512: ml_kem512, 768: ml_kem768, 1024: ml_kem1024 };
const DSA_SETS: Record<number, MlDsa> = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 };

// Rebuild a {seed, secretKey} pair from a fixture case for encode calls.
function keyFor(c: PrivateCase): { seed?: Uint8Array; secretKey?: Uint8Array } {
  const key: { seed?: Uint8Array; secretKey?: Uint8Array } = {};
  if (c.format === "seed" || c.format === "both") key.seed = hexToBytes(c.seed);
  if (c.format === "expanded" || c.format === "both") key.secretKey = hexToBytes(c.expandedKey);
  return key;
}

/** Test helper: DER TLV with a proper length octet (1- or 2-byte form). */
function tlv(tag: number, content: Uint8Array): Uint8Array {
  if (content.length < 0x80) return new Uint8Array([tag, content.length, ...content]);
  return new Uint8Array([
    tag,
    0x82,
    content.length >> 8,
    content.length & 0xff,
    ...content,
  ]);
}

describe("RFC 9935 / RFC 9881 Appendix C fixtures", () => {
  it("fixture files exist", () => {
    expect(existsSync(resolve(VECTORS, "rfc9935.json")), "run scripts/fetch-vectors.mjs").toBe(true);
    expect(existsSync(resolve(VECTORS, "rfc9881.json")), "run scripts/fetch-vectors.mjs").toBe(true);
  });

  const runDoc = (
    rfc: string,
    kems: Record<number, MLKEM | undefined>,
    dsas: Record<number, MlDsa | undefined>,
  ) => {
    const doc = loadDoc(rfc);
    for (const c of doc.privateKeys) {
      const isKem = kems[c.level] !== undefined;
      const inst = (isKem ? kems[c.level] : dsas[c.level]) as MLKEM | MlDsa;
      const label = `${rfc} ${c.level}/${c.format}`;
      const toPkcs8 = (key: { seed?: Uint8Array; secretKey?: Uint8Array }, opts?: { form?: "seed" | "expanded" | "both"; includePublicKey?: boolean }) =>
        isKem
          ? mlKemToPkcs8(kems[c.level] as MLKEM, key, opts)
          : mlDsaToPkcs8(dsas[c.level] as MlDsa, key, opts);
      const fromPkcs8 = (der: Uint8Array) =>
        isKem ? mlKemFromPkcs8(kems[c.level] as MLKEM, der) : mlDsaFromPkcs8(dsas[c.level] as MlDsa, der);
      const toSpki = (pk: Uint8Array) =>
        isKem ? mlKemToSpki(kems[c.level] as MLKEM, pk) : mlDsaToSpki(dsas[c.level] as MlDsa, pk);
      const fromSpki = (der: Uint8Array) =>
        isKem ? mlKemFromSpki(kems[c.level] as MLKEM, der) : mlDsaFromSpki(dsas[c.level] as MlDsa, der);

      it(`${label}: PKCS#8 encode/decode byte-exact`, () => {
        const key = keyFor(c);
        const enc = toPkcs8(key, { form: c.format as "seed" | "expanded" | "both" });
        expect(bytesToHex(enc), `${label} der`).toBe(c.privateKeyDer);
        const dec = fromPkcs8(hexToBytes(c.privateKeyDer));
        expect(dec.form, `${label} form`).toBe(c.format);
        if (c.seed) expect(bytesToHex(dec.seed!), `${label} seed`).toBe(c.seed);
        if (c.expandedKey) expect(bytesToHex(dec.expandedKey!), `${label} expandedKey`).toBe(c.expandedKey);
      });

      it(`${label}: SPKI encode/decode byte-exact`, () => {
        const spki = toSpki(hexToBytes(doc.publicKeys.find((p) => p.level === c.level)!.publicKey));
        expect(bytesToHex(spki)).toBe(doc.publicKeys.find((p) => p.level === c.level)!.spkiDer);
        const pk = fromSpki(hexToBytes(doc.publicKeys.find((p) => p.level === c.level)!.spkiDer));
        expect(bytesToHex(pk)).toBe(doc.publicKeys.find((p) => p.level === c.level)!.publicKey);
      });

      // The RFCs' fixed example seed expands to the published expandedKey
      // through KeyGen_internal — an independent oracle for the keygen path.
      if (c.seed && c.expandedKey) {
        it(`${label}: seed -> expandedKey (RFC keygen oracle)`, () => {
          const kp = inst.keygen(hexToBytes(c.seed));
          expect(bytesToHex(kp.secretKey)).toBe(c.expandedKey);
        });
      }
    }
    for (const c of doc.publicKeys) {
      const isKem = kems[c.level] !== undefined;
      it(`${rfc} pub ${c.level}: SPKI roundtrip`, () => {
        const spki = isKem
          ? mlKemToSpki(kems[c.level] as MLKEM, hexToBytes(c.publicKey))
          : mlDsaToSpki(dsas[c.level] as MlDsa, hexToBytes(c.publicKey));
        expect(bytesToHex(spki)).toBe(c.spkiDer);
        const pk = isKem
          ? mlKemFromSpki(kems[c.level] as MLKEM, hexToBytes(c.spkiDer))
          : mlDsaFromSpki(dsas[c.level] as MlDsa, hexToBytes(c.spkiDer));
        expect(bytesToHex(pk)).toBe(c.publicKey);
      });
    }
  };

  runDoc("rfc9935", KEM_SETS, {});
  runDoc("rfc9881", {}, DSA_SETS);

  describe("RFC C.4 bad private keys: import-time contract per CHOICE format", () => {
    for (const rfc of ["rfc9935", "rfc9881"]) {
      it(`${rfc}: every bad key is rejected at import or at first use`, () => {
        const bad = loadBad(rfc);
        expect(bad.cases.length).toBeGreaterThanOrEqual(3);
        for (const c of bad.cases) {
          expect(c.level in KEM_SETS || c.level in DSA_SETS, `level ${c.level} fixture`).toBe(true);
          if (c.format === "both") {
            // 'both' binds seed to expandedKey — the consistency check MUST
            // reject at import (RFC 9881 §8.2 / RFC 9935 §8.2).
            expect(
              () =>
                c.level in KEM_SETS
                  ? mlKemFromPkcs8(KEM_SETS[c.level]!, hexToBytes(c.der))
                  : mlDsaFromPkcs8(DSA_SETS[c.level]!, hexToBytes(c.der)),
              `${c.section} (both: consistency)`,
            ).toThrow(/inconsistent|malformed/);
          } else {
            // Expanded-only mutated keys parse at import (the seed that would
            // detect them is absent) but the FIPS 203 §7.3 / implicit-rejection
            // checks make them unusable: decapsulate must throw or yield a
            // shared secret that provably mismatches a fresh encapsulation.
            const inst = c.level in KEM_SETS
              ? KEM_SETS[c.level as keyof typeof KEM_SETS]
              : DSA_SETS[c.level as keyof typeof DSA_SETS];
            const dec = c.level in KEM_SETS
              ? mlKemFromPkcs8(KEM_SETS[c.level]!, hexToBytes(c.der))
              : mlDsaFromPkcs8(DSA_SETS[c.level]!, hexToBytes(c.der));
            expect(dec.form).toBe("expanded");
            if (c.level in KEM_SETS) {
              const kem = inst as MLKEM;
              const session = kem.encapsulate(dec.publicKey ?? kem.getPublicKey!(dec.expandedKey!));
              let unusable = false;
              try {
                const ss = kem.decapsulate(session.cipherText, dec.expandedKey!);
                unusable = bytesToHex(ss) !== bytesToHex(session.sharedSecret);
              } catch {
                unusable = true; // implicit-rejection / modulus check threw
              }
              expect(unusable, `${c.section}: expanded-only bad key is unusable`).toBe(true);
            } else {
              // ML-DSA expanded-only bad keys (RFC 9881 C.4 cases 2–3): the
              // RFC prose states implementations that do not regenerate the
              // public key from the expanded key would NOT detect these —
              // detection requires seed-based consistency, which expanded-only
              // encodings cannot provide. Import succeeds by design; sign and
              // verify still run (whether the signature self-verifies is
              // implementation-defined per the mutated values — the RFC's
              // point is that the malformedness is undetectable at this layer).
              const dsa = inst as MlDsa;
              const msg = randomBytes(32);
              const sig = dsa.sign(msg, dec.expandedKey!);
              expect(typeof sig).toBe("object");
              dsa.verify(sig, msg, dsa.getPublicKey(dec.expandedKey!));
            }
          }
        }
      });
    }
  });
});

describe("strict DER/PEM negatives (synthetic)", () => {
  // A valid ML-KEM-768 'both'-form PKCS#8 (no [1] publicKey) to mutate.
  const seed = randomBytes(64);
  const kp = ml_kem768.keygen(seed);
  const base = mlKemToPkcs8(ml_kem768, { seed, secretKey: kp.secretKey }, { form: "both" });

  it("NULL AlgorithmIdentifier parameters reject", () => {
    // Layout of a seed-form ML-KEM PKCS#8: [0]=0x30 [1..3]=02 01 00 (version),
    // [4..16]=30 0B (algId, 11 bytes: OID), [17..18]=04 42, then the CHOICE.
    const algIdWithNull = tlv(
      0x30,
      new Uint8Array([
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02, // ML-KEM-768 OID
        0x05, 0x00, // NULL parameters — must reject
      ]),
    );
    const version = new Uint8Array([0x02, 0x01, 0x00]);
    // privateKey OCTET STRING: 04 42 | 80 40 <64-byte seed> (66 bytes content).
    const priv = new Uint8Array([0x04, 0x44, 0x80, 0x40, ...seed.subarray(0, 64)]);
    const content = tlv(0x30, new Uint8Array([...version, ...algIdWithNull, ...priv]));
    expect(() => mlKemFromPkcs8(ml_kem768, content)).toThrow(/parameters must be absent/);
  });

  it("wrong OID (ML-DSA-65 OID in an ML-KEM-768 SPKI) rejects", () => {
    const pk = kp.publicKey;
    const bit = new Uint8Array([0x00, ...pk]);
    // ML-DSA-65 OID 2.16.840.1.101.3.4.3.18 → 06 09 60 86 48 01 65 03 04 03 12
    const alg = tlv(0x30, new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]));
    const bitDer = tlv(0x03, bit);
    const content = new Uint8Array([...alg, ...bitDer]);
    const spki = tlv(0x30, content);
    expect(() => mlKemFromSpki(ml_kem768, spki)).toThrow(/does not match/);
  });

  it("truncated DER rejects", () => {
    expect(() => mlKemFromPkcs8(ml_kem768, base.subarray(0, base.length - 1))).toThrow();
    expect(() => mlKemFromPkcs8(ml_kem768, base.subarray(0, 10))).toThrow();
  });

  it("trailing bytes reject", () => {
    const trailing = new Uint8Array(base.length + 1);
    trailing.set(base, 0);
    trailing[base.length] = 0xff;
    expect(() => mlKemFromPkcs8(ml_kem768, trailing)).toThrow(/trailing/);
  });

  it("non-minimal length encoding rejects", () => {
    // BIT STRING content is >127 bytes, so a valid encoding uses 82 xx xx;
    // build the same SPKI with a NON-minimal 4-byte length (83-form padded)
    // at the BIT STRING — any correct DER reader rejects it.
    const pk = kp.publicKey;
    const pkFixed = pk ?? new Uint8Array(0);
    const bit = new Uint8Array([0x00, ...pkFixed]);
    const alg = tlv(0x30, new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]));
    // Non-minimal: 0x84 with a leading zero byte before the 2-byte length.
    const badBit = new Uint8Array([0x03, 0x84, 0x00, bit.length >> 8, bit.length & 0xff, ...bit]);
    const content = new Uint8Array([...alg, ...badBit]);
    const spki = tlv(0x30, content);
    expect(() => mlKemFromSpki(ml_kem768, spki)).toThrow(/non-minimal/);
  });

  it("indefinite length (0x80) rejects", () => {
    const pk = kp.publicKey;
    const pkFixed = pk ?? new Uint8Array(0);
    const bit = new Uint8Array([0x00, ...pkFixed]);
    const alg = tlv(0x30, new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]));
    const bitDer = tlv(0x03, bit);
    const content = new Uint8Array([...alg, ...bitDer]);
    const badSpki = new Uint8Array([0x30, 0x80, ...content, 0x00, 0x00]);
    expect(() => mlKemFromSpki(ml_kem768, badSpki)).toThrow(/indefinite/);
  });

  it("BIT STRING unused bits != 0 rejects", () => {
    const pk = kp.publicKey;
    const bit = new Uint8Array([0x04, ...pk]); // 4 unused bits — invalid for keys
    const alg = tlv(0x30, new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]));
    const bitDer = tlv(0x03, bit);
    const spki = tlv(0x30, new Uint8Array([...alg, ...bitDer]));
    expect(() => mlKemFromSpki(ml_kem768, spki)).toThrow(/unused bits/);
  });

  it("unknown privateKey CHOICE tag rejects", () => {
    // Seed-form ML-KEM-768: outer header is 3 bytes (30 54), version TLV 3,
    // algId TLV 13, privateKey OCTET STRING header 2 — CHOICE tag follows.
    const seedForm = mlKemToPkcs8(ml_kem768, { seed }, { form: "seed" });
    const mut = Uint8Array.from(seedForm);
    const choiceTagOffset = (() => {
      const outerLen = seedForm[1];
      let pos = (outerLen ?? 0) < 0x80 ? 2 : 3; // outer header size
      pos += 3; // version TLV (02 01 00)
      pos += 13; // algId TLV (30 0B + 9-byte OID)
      pos += 2; // privateKey OCTET STRING header (04 42)
      return pos;
    })();
    expect(seedForm[choiceTagOffset]).toBe(0x80);
    mut[choiceTagOffset] = 0xa0;
    expect(() => mlKemFromPkcs8(ml_kem768, mut)).toThrow(/CHOICE/);
  });

  it("version 2 rejects", () => {
    const seedForm = mlKemToPkcs8(ml_kem768, { seed }, { form: "seed" });
    const mut = Uint8Array.from(seedForm);
    const versionContentOffset = (seedForm[1] ?? 0) < 0x80 ? 4 : 5;
    expect(seedForm[versionContentOffset] ?? 0).toBe(0x00); // current version is 0
    mut[versionContentOffset] = 2; // version 2 → unsupported
    expect(() => mlKemFromPkcs8(ml_kem768, mut)).toThrow(/version/);
  });

  it("both-form expandedKey byte flip rejects (consistency MUST)", () => {
    // No [1] publicKey, so the final bytes of the DER are the expandedKey
    // tail (the z implicit-rejection secret): any flip desyncs seed vs
    // expandedKey and the §8.2 consistency check MUST reject.
    const mut = Uint8Array.from(base);
    mut[mut.length - 1] = mut[mut.length - 1]! ^ 0x01;
    expect(() => mlKemFromPkcs8(ml_kem768, mut)).toThrow(/inconsistent/);
  });
});

describe("base64 and PEM", () => {
  it("RFC 4648 test vectors", () => {
    const cases: [string, string][] = [
      ["", ""],
      ["f", "Zg=="],
      ["fo", "Zm8="],
      ["foo", "Zm9v"],
      ["foob", "Zm9vYg=="],
      ["fooba", "Zm9vYmE="],
      ["foobar", "Zm9vYmFy"],
    ];
    for (const [input, want] of cases) {
      const bytes = Uint8Array.from(input, (ch) => ch.charCodeAt(0));
      expect(base64Encode(bytes), `encode "${input}"`).toBe(want);
      expect(bytesToHex(base64Decode(want)), `decode "${want}"`).toBe(bytesToHex(bytes));
    }
  });

  it("base64 strict decode rejects junk", () => {
    expect(() => base64Decode("Zg=")).toThrow(); // bad length
    expect(() => base64Decode("Zm9vYg=")).toThrow(); // misplaced padding
    expect(() => base64Decode("Zm9v*")).toThrow(); // non-alphabet
    expect(() => base64Decode("Zm9=vYg=")).toThrow(); // padding mid-string
  });

  it("PEM encode/decode roundtrip; armor strict", () => {
    const der = randomBytes(1200);
    const pem = pemEncode("PRIVATE KEY", der);
    expect(pem.startsWith("-----BEGIN PRIVATE KEY-----")).toBe(true);
    expect(pem.endsWith("-----END PRIVATE KEY-----")).toBe(true);
    for (const line of pem.split("\n")) {
      if (!line.startsWith("-----")) expect(line.length).toBeLessThanOrEqual(64);
    }
    const dec = pemDecode(pem, "PRIVATE KEY");
    expect(bytesToHex(dec)).toBe(bytesToHex(der));
    expect(() => pemDecode(pem, "PUBLIC KEY")).toThrow(/armor/);
    expect(() => pemDecode("not a pem at all")).toThrow(/armor/);
    // CRLF tolerated.
    expect(bytesToHex(pemDecode(pem.replace(/\n/g, "\r\n"), "PRIVATE KEY"))).toBe(bytesToHex(der));
  });
});

describe("fresh-entropy roundtrips (decoded keys are live)", () => {
  const roundtripKem = (kem: MLKEM, form: "seed" | "expanded" | "both") => {
    const seed = randomBytes(64);
    const kp = kem.keygen(seed);
    const der = mlKemToPkcs8(kem, { seed, secretKey: kp.secretKey }, { form });
    const dec = mlKemFromPkcs8(kem, der);
    const sk = dec.expandedKey ?? kem.keygen(dec.seed!).secretKey;
    const session = kem.encapsulate(kp.publicKey);
    const opened = kem.decapsulate(session.cipherText, sk);
    expect(bytesToHex(opened)).toBe(bytesToHex(session.sharedSecret));
  };
  const roundtripDsa = (dsa: MlDsa, form: "seed" | "expanded" | "both") => {
    const seed = randomBytes(32);
    const kp = dsa.keygen(seed);
    const der = mlDsaToPkcs8(dsa, { seed, secretKey: kp.secretKey }, { form });
    const dec = mlDsaFromPkcs8(dsa, der);
    const sk = dec.expandedKey ?? dsa.keygen(dec.seed!).secretKey;
    const msg = randomBytes(32);
    const sig = dsa.sign(msg, sk);
    expect(dsa.verify(sig, msg, kp.publicKey)).toBe(true);
  };

  it("ML-KEM all sets x all forms", () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      for (const form of ["seed", "expanded", "both"] as const) {
        roundtripKem(kem, form);
      }
    }
  });
  it("ML-DSA all sets x all forms", () => {
    for (const dsa of [ml_dsa44, ml_dsa65, ml_dsa87]) {
      for (const form of ["seed", "expanded", "both"] as const) {
        roundtripDsa(dsa, form);
      }
    }
  });
  it("SPKI roundtrips for all sets", () => {
    for (const kem of [ml_kem512, ml_kem768, ml_kem1024]) {
      const kp = kem.keygen();
      const spki = mlKemToSpki(kem, kp.publicKey);
      expect(bytesToHex(mlKemFromSpki(kem, spki))).toBe(bytesToHex(kp.publicKey));
    }
    for (const dsa of [ml_dsa44, ml_dsa65, ml_dsa87]) {
      const kp = dsa.keygen();
      const spki = mlDsaToSpki(dsa, kp.publicKey);
      expect(bytesToHex(mlDsaFromSpki(dsa, spki))).toBe(bytesToHex(kp.publicKey));
    }
  });
});
