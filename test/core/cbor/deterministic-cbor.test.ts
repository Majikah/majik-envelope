import { describe, expect, it } from "vitest";
import {
  decodeDeterministicCbor,
  encodeDeterministicCbor,
} from "../../../src/core/cbor/index.js";
import type {
  CborInteger,
  DeterministicCborValue,
} from "../../../src/core/cbor/index.js";

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

describe("MJKMSG deterministic CBOR", () => {
  it("encodes integer-keyed maps in deterministic ascending key order", () => {
    const encoded = encodeDeterministicCbor(new Map<number, DeterministicCborValue>([
      [1, 1],
      [0, "MJKMSG"],
    ]));
    expect(hex(encoded)).toBe("a200664d4a4b4d53470101");
    expect(decodeDeterministicCbor(encoded)).toEqual(
      new Map<number, DeterministicCborValue>([[0, "MJKMSG"], [1, 1]]),
    );
  });

  it("uses shortest integer and length encodings across width boundaries", () => {
    const encoded = encodeDeterministicCbor(new Map<number, DeterministicCborValue>([
      [0, 24],
      [1, 255],
      [2, 256],
      [3, 65_536],
      [4, 0x1_0000_0000n],
    ]));
    // The decoder uses number for integers within Number.MAX_SAFE_INTEGER
    // and bigint only for values outside JavaScript's safe integer range.
    expect(decodeDeterministicCbor(encoded)).toEqual(
      new Map<number, DeterministicCborValue>([
        [0, 24], [1, 255], [2, 256], [3, 65_536], [4, 0x1_0000_0000],
      ]),
    );
  });

  it("supports only the protocol value model and rejects numeric map-key aliases", () => {
    expect(() => encodeDeterministicCbor(new Map<CborInteger, DeterministicCborValue>([
      [0, 1],
      [0n, 2],
    ]))).toThrow(/duplicate keys/);
    expect(() => encodeDeterministicCbor(-1 as never)).toThrow();
    expect(() => encodeDeterministicCbor(1.5 as never)).toThrow();
    expect(() => encodeDeterministicCbor({ value: 1 } as never)).toThrow(/Unsupported CBOR value type/);
  });

  it.each([
    ["non-shortest integer", [0x18, 0x01]],
    ["duplicate map key", [0xa2, 0x00, 0x01, 0x00, 0x02]],
    ["unordered map keys", [0xa2, 0x01, 0x01, 0x00, 0x02]],
    ["indefinite array", [0x9f, 0xff]],
    ["negative integer", [0x20]],
    ["tag", [0xc0, 0xf6]],
    ["floating-point value", [0xfa, 0x00, 0x00, 0x00, 0x00]],
    ["unsupported simple value", [0xf8, 0x18]],
    ["invalid UTF-8", [0x61, 0xff]],
    ["trailing CBOR item", [0x00, 0x00]],
  ])("rejects %s", (_label, bytes) => {
    expect(() => decodeDeterministicCbor(Uint8Array.from(bytes))).toThrow();
  });

  it("enforces byte, nesting, item, byte-string, and text-string limits", () => {
    expect(() => encodeDeterministicCbor([[[[[null]]]]])).toThrow(/nesting depth/);
    expect(() => encodeDeterministicCbor([0, 1, 2, 3], { maxItems: 3 })).toThrow(/item count|remaining item/);
    expect(() => encodeDeterministicCbor("four", { maxTextStringBytes: 3 })).toThrow(/text string/);
    expect(() => encodeDeterministicCbor(new Uint8Array(4), { maxByteStringBytes: 3 })).toThrow(/byte string/);
    expect(() => encodeDeterministicCbor("x", { maxBytes: 1 })).toThrow(/byte limit/);
    expect(() => decodeDeterministicCbor(new Uint8Array([0x61, 0x61]), { maxBytes: 1 })).toThrow(/byte limit/);
  });

  it("rejects invalid UTF-16 and invalid codec limits", () => {
    expect(() => encodeDeterministicCbor("\ud800")).toThrow(/surrogate/);
    expect(() => encodeDeterministicCbor(null, { maxDepth: 0 })).toThrow(/positive safe integer/);
  });
});
