import { describe, expect, it } from "vitest";
import {
  HASH_ALGORITHM_ID,
  HASH_HANDLER_REGISTRY,
  HashHandlerRegistry,
  HashValidator,
  MajikHash,
  MajikHashHandler,
} from "../../../../src/core/crypto/hash/index.js";
import type { HashHandler } from "../../../../src/core/crypto/hash/handler.js";
import { base64ToBytes, bytesToBase64 } from "../../../../src/core/crypto/hash/legacy.js";

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(hex.match(/.{2}/g)!.map((v) => Number.parseInt(v, 16)));
}

describe("independent MajikHash subsystem", () => {
  it("matches known-answer vectors for all registered algorithms", () => {
    const vectors = [
      [HASH_ALGORITHM_ID.SHA_256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
      [HASH_ALGORITHM_ID.SHA_384, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"],
      [HASH_ALGORITHM_ID.SHA_512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"],
      [HASH_ALGORITHM_ID.SHA3_256, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"],
      [HASH_ALGORITHM_ID.SHA3_512, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"],
    ] as const;
    for (const [algorithm, expected] of vectors) {
      expect(MajikHash.digest("abc", algorithm).toHex()).toBe(expected);
    }
  });

  it("matches one-shot results through incremental updates for every algorithm", () => {
    const bytes = new TextEncoder().encode("incremental hashing preserves chunk order");
    for (const { id } of HASH_HANDLER_REGISTRY.list()) {
      const expected = MajikHash.digest(bytes, id);
      const writer = MajikHash.createWriter(id);
      writer.update(bytes.subarray(0, 7));
      writer.update(new Uint8Array());
      writer.update(bytes.subarray(7, 19));
      writer.update(bytes.subarray(19));
      const actual = writer.digest();
      expect(actual.equals(expected)).toBe(true);
      expect(() => writer.update(bytes)).toThrow(/already finalized/);
      expect(() => writer.digest()).toThrow(/already finalized/);
    }
  });

  it("keeps byte storage private and JSON/CBOR forms canonical", () => {
    const original = new Uint8Array([1, 2, 3, 4]);
    const hash = MajikHash.fromBytes(
      HASH_HANDLER_REGISTRY.get(HASH_ALGORITHM_ID.SHA_256)!.digest(original),
      HASH_ALGORITHM_ID.SHA_256,
    );
    const first = hash.toBytes();
    first.fill(0);
    expect(hash.toBytes()).not.toEqual(first);

    const json = hash.toJSON();
    expect(json).toEqual({ alg: HASH_ALGORITHM_ID.SHA_256, hash: hash.toHex() });
    expect(MajikHash.fromJSON(json).equals(hash)).toBe(true);

    const cbor = hash.toCBOR();
    cbor.hash.fill(0);
    expect(MajikHash.fromCBOR(hash.toCBOR()).equals(hash)).toBe(true);
    expect(hash.toJSONBase64().hash).toBe(hash.toBase64());
    expect(MajikHash.fromBase64(hash.toBase64(), hash.alg).equals(hash)).toBe(true);
    expect(MajikHash.fromHex(hash.toHex().toUpperCase(), hash.alg).equals(hash)).toBe(true);
    expect(hash.algorithm).toBe("SHA-256");
  });

  it("validates algorithm, digest length, exact object shape, and canonical hex", () => {
    const valid = MajikHash.digest("payload").toJSON();
    expect(HashValidator.verify("payload", valid)).toBe(true);
    expect(HashValidator.verify("different", valid)).toBe(false);
    expect(() => HashValidator.parseJSON({ ...valid, extra: true })).toThrow(/unsupported field/);
    expect(() => HashValidator.parseJSON({ ...valid, hash: valid.hash.toUpperCase() })).toThrow(/hexadecimal/);
    expect(() => HashValidator.parseJSON({ alg: "hash:unknown", hash: "00" })).toThrow(/Unsupported hash algorithm/);
    expect(() => MajikHash.fromBytes(new Uint8Array(31), HASH_ALGORITHM_ID.SHA_256)).toThrow(/exactly 32 bytes/);
    expect(() => HashValidator.parseCBOR({ alg: HASH_ALGORITHM_ID.SHA_256, hash: new Uint8Array(31) })).toThrow(/exactly 32 bytes/);
  });

  it("handles canonical Base64 and explicit legacy decoding", () => {
    const raw = new Uint8Array([0, 1, 2, 253, 254, 255]);
    const encoded = bytesToBase64(raw);
    expect(Array.from(base64ToBytes(encoded))).toEqual(Array.from(raw));
    expect(HashValidator.parseBase64(bytesToBase64(MajikHash.digest(raw).toBytes()), HASH_ALGORITHM_ID.SHA_256).bytes)
      .toEqual(MajikHash.digest(raw).toBytes());
    expect(() => base64ToBytes(encoded.slice(0, -1))).toThrow(/Base64/);
    expect(() => HashValidator.parseBase64("not-base64", HASH_ALGORITHM_ID.SHA_256)).toThrow(/Base64/);
  });

  it("rejects duplicate IDs and invalid one-shot/incremental handler outputs", () => {
    const handler = HASH_HANDLER_REGISTRY.get(HASH_ALGORITHM_ID.SHA_256)!;
    expect(() => new HashHandlerRegistry([handler, handler])).toThrow(/Duplicate hash handler/);
    expect(Object.isFrozen(HASH_HANDLER_REGISTRY.list())).toBe(true);

    const invalid = new MajikHashHandler({
      id: "hash:test",
      name: "Test",
      digestLengthBytes: 32,
      digest: () => new Uint8Array(1),
      create: () => ({ update: () => undefined, digest: () => new Uint8Array(1) }),
    });
    expect(() => invalid.digest(new Uint8Array())).toThrow(/invalid digest length/);
    expect(() => invalid.create().digest()).toThrow(/invalid incremental digest length/);

    const malformed = {
      ...handler,
      id: "bad-id",
    } as unknown as HashHandler;
    expect(() => new HashHandlerRegistry([malformed])).toThrow(/hash: namespace/);
  });
});
