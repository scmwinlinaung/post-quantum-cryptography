// Unit tests for src/utils.ts helpers — previously exercised only indirectly
// through the algorithm suites (added in the 0.3.1 batch).
import { describe, expect, it } from "vitest";
import {
  abytes,
  bytesEqual,
  bytesToNumberBE,
  bytesToNumberLE,
  concatBytes,
  copyBytes,
  getMask,
  hexToBytes,
  numberToBytesBE,
  splitCoder,
  validateSigOpts,
  vecCoder,
  bytesToHex,
} from "../src/utils.js";

describe("utils", () => {
  it("hexToBytes roundtrip and lenient separators", () => {
    expect(hexToBytes(bytesToHex(new Uint8Array(97).fill(7)))).toEqual(
      new Uint8Array(97).fill(7),
    );
    expect(hexToBytes("ab cd_ef")).toEqual(new Uint8Array([0xab, 0xcd, 0xef]));
    expect(() => hexToBytes("abc")).toThrow();
    expect(() => hexToBytes("zz")).toThrow();
  });

  it("abytes rejects wrong/undefined lengths", () => {
    expect(abytes(new Uint8Array(3), 3, "x")).toBeUndefined();
    expect(() => abytes(new Uint8Array(2), 3, "x")).toThrow();
    expect(() => (abytes as (a: unknown, len: number, name: string) => void)(undefined, 3, "x")).toThrow();
  });

  it("copyBytes detaches", () => {
    const a = new Uint8Array([1, 2, 3]);
    const b = copyBytes(a);
    b[0] = 9;
    expect(a[0]).toBe(1);
  });

  it("bytesEqual: equal, different, different length", () => {
    expect(bytesEqual(new Uint8Array([5]), new Uint8Array([5]))).toBe(true);
    expect(bytesEqual(new Uint8Array([5]), new Uint8Array([6]))).toBe(false);
    expect(bytesEqual(new Uint8Array([5]), new Uint8Array([5, 5]))).toBe(false);
  });

  it("getMask bounds", () => {
    expect(() => getMask(0)).toThrow();
    expect(getMask(4)).toBe(0b1111);
    expect(getMask(32)).toBe(0xffffffff);
    expect(() => getMask(33)).toThrow();
    expect(() => getMask(-1)).toThrow();
  });

  it("bytesToNumberLE/BE and numberToBytesBE", () => {
    const b = new Uint8Array([0x02, 0x01]); // LE -> 0x0102, BE -> 0x0201
    expect(bytesToNumberLE(b)).toBe(0x0102n);
    expect(bytesToNumberLE(b, 1, 2)).toBe(0x01n);
    expect(bytesToNumberBE(b)).toBe(0x0201n);
    expect(numberToBytesBE(0x0a0b0c0d, 4)).toEqual(
      new Uint8Array([0x0a, 0x0b, 0x0c, 0x0d]),
    );
    expect(numberToBytesBE(1, 4)).toEqual(new Uint8Array([0, 0, 0, 1]));
  });

  it("concatBytes variadic", () => {
    expect(
      concatBytes(new Uint8Array([1]), new Uint8Array([]), new Uint8Array([2])),
    ).toEqual(new Uint8Array([1, 2]));
  });

  it("splitCoder/vecCoder reject wrong total length", () => {
    const raw = (n: number) => ({
      bytesLen: n,
      encode: (_: unknown) => new Uint8Array(n),
      decode: (b: Uint8Array) => b.slice(0, n),
    });
    const coder = splitCoder("pair", raw(2), raw(3));
    expect(() => coder.decode(new Uint8Array(4))).toThrow();
    expect(() => vecCoder(raw(3), 2).decode(new Uint8Array(5))).toThrow();
  });

  it("validateSigOpts rejects prototype pollution and unknown keys", () => {
    const bad = JSON.parse('{"__proto__": {"x": 1}}');
    expect(() => validateSigOpts(bad)).toThrow();
    expect(() => validateSigOpts({ bogus: 1 } as never)).toThrow();
    expect(() => validateSigOpts(new (class {})() as never)).toThrow();
    expect(validateSigOpts({})).toEqual({});
  });
});
