import { describe, expect, it } from "vitest";
import {
  COMPRESSION_CODEC_REGISTRY,
  CompressionCodecRegistry,
  V1_MAX_DECOMPRESSED_BYTES,
  ZSTD_CODEC,
  ZSTD_COMPRESSION_ID,
} from "../../../../src/core/crypto/compression/index.js";

describe("MJKMSG compression codec registry", () => {
  it("round-trips Zstandard data with an exact expected output length", async () => {
    const input = new TextEncoder().encode("Majik Envelope V1 bounded compression. ".repeat(512));
    const compressed = await ZSTD_CODEC.compress(input, 3);
    const output = await ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: input.byteLength,
      maxOutputBytes: input.byteLength,
    });
    expect(Array.from(output)).toEqual(Array.from(input));
    expect(COMPRESSION_CODEC_REGISTRY.get(ZSTD_COMPRESSION_ID)).toBe(ZSTD_CODEC);
  });

  it("rejects output that does not match the authenticated expected length", async () => {
    const input = new TextEncoder().encode("expected output length is mandatory");
    const compressed = await ZSTD_CODEC.compress(input);
    await expect(ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: input.byteLength + 1,
      maxOutputBytes: input.byteLength + 2,
    })).rejects.toThrow(/output length mismatch/);

    await expect(ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: input.byteLength - 1,
      maxOutputBytes: input.byteLength,
    })).rejects.toThrow(/exceeds the expected output limit/);
  });

  it("enforces compressed-input, decompressed-output, and expansion-ratio limits", async () => {
    const input = new TextEncoder().encode("compression expansion guard ".repeat(200));
    const compressed = await ZSTD_CODEC.compress(input);
    await expect(ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: input.byteLength,
      maxInputBytes: compressed.byteLength - 1,
    })).rejects.toThrow(/Compressed input exceeds/);

    await expect(ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: input.byteLength,
      maxOutputBytes: input.byteLength - 1,
    })).rejects.toThrow(/expectedOutputBytes/);

    await expect(ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: input.byteLength,
      maxExpansionRatio: 0.5,
    })).rejects.toThrow(/expansion ratio/);

    expect(V1_MAX_DECOMPRESSED_BYTES).toBe(64 * 1024 * 1024);
  });

  it("rejects malformed and truncated compressed data", async () => {
    await expect(ZSTD_CODEC.decompress(new Uint8Array([1, 2, 3]), {
      expectedOutputBytes: 20,
    })).rejects.toThrow();
    const input = new TextEncoder().encode("truncated zstd frame test ".repeat(100));
    const compressed = await ZSTD_CODEC.compress(input);
    await expect(ZSTD_CODEC.decompress(compressed.subarray(0, compressed.length - 2), {
      expectedOutputBytes: input.byteLength,
    })).rejects.toThrow();
  });

  it("rejects invalid compression levels and empty compressed data", async () => {
    await expect(ZSTD_CODEC.compress(new Uint8Array([1]), 23)).rejects.toThrow(/level must be/);
    await expect(ZSTD_CODEC.decompress(new Uint8Array(), {
      expectedOutputBytes: 0,
    })).rejects.toThrow(/must not be empty/);
  });

  it("rejects duplicate and malformed codec registrations", () => {
    expect(() => new CompressionCodecRegistry([ZSTD_CODEC, ZSTD_CODEC]))
      .toThrow(/Duplicate compression handler/);
    expect(() => new CompressionCodecRegistry([{
      ...ZSTD_CODEC,
      alg: "zstd",
    } as unknown as typeof ZSTD_CODEC])).toThrow(/compression: namespace/);
    expect(Object.isFrozen(COMPRESSION_CODEC_REGISTRY.list())).toBe(true);
  });
});
