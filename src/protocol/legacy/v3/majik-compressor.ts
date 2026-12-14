import {
  ContentChecksum,
  compress as zstdCompress,
  createDecompressStream,
} from "@structured-world/structured-zstd";
import { Gunzip, gzipSync } from "fflate";
import { secureFill } from "../../../core/crypto/zeroize.js";

type SupportedInput = string | object | ArrayBuffer | Uint8Array;
/** Historical V3 compression channel names. */
export type MajikCompressorType = "str" | "json" | "blob";
/** Historical V3 compression behavior selection. */
export type CompressionMode = "binary" | "plaintext";

/** Maximum historical compressed input and decompressed output size. */
export const MAX_LEGACY_COMPRESSED_BYTES = 64 * 1024 * 1024;
/** Maximum historical decompressed output size; legacy data has no authenticated length. */
export const MAX_LEGACY_DECOMPRESSED_BYTES = 64 * 1024 * 1024;
const STREAM_CHUNK_BYTES = 64 * 1024;
const MAX_JSON_DEPTH = 32;
const MAX_JSON_ITEMS = 100_000;
// A 9 MiB source text budget leaves ample headroom for worst-case JSON escaping,
// numeric formatting, separators, and object syntax under the 64 MiB serialized cap.
const MAX_JSON_TEXT_BYTES = 9 * 1024 * 1024;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function safeJsonSnapshot(value: unknown): object {
  const active = new WeakSet<object>();
  let items = 0;
  let textBytes = 0;
  const encoder = new TextEncoder();

  const addText = (value: string, label: string): void => {
    const bytes = encoder.encode(value).byteLength;
    textBytes += bytes;
    if (textBytes > MAX_JSON_TEXT_BYTES) {
      throw new RangeError(label + " exceeds the 64 MiB aggregate text budget");
    }
  };

  const visit = (input: unknown, depth: number): unknown => {
    items += 1;
    if (items > MAX_JSON_ITEMS) {
      throw new RangeError("Legacy JSON compression input exceeds the item budget");
    }
    if (depth > MAX_JSON_DEPTH) {
      throw new RangeError("Legacy JSON compression input exceeds the nesting depth limit");
    }
    if (
      input === null ||
      typeof input === "boolean"
    ) return input;
    if (typeof input === "string") {
      addText(input, "Legacy JSON string content");
      return input;
    }
    if (typeof input === "number") {
      if (!Number.isFinite(input)) {
        throw new TypeError("Legacy JSON compression input must contain only finite numbers");
      }
      return input;
    }
    if (typeof input !== "object") {
      throw new TypeError("Legacy JSON compression input contains a non-JSON value");
    }

    if (active.has(input)) {
      throw new TypeError("Legacy JSON compression input must not contain cycles");
    }
    active.add(input);
    try {
      if (Array.isArray(input)) {
        const length = input.length;
        if (!Number.isSafeInteger(length) || length > MAX_JSON_ITEMS) {
          throw new RangeError("Legacy JSON array exceeds the item limit");
        }
        const keys = Reflect.ownKeys(input);
        if (keys.length !== length + 1 || !keys.includes("length")) {
          throw new TypeError("Legacy JSON arrays must be dense and must not have custom properties");
        }
        const output: unknown[] = new Array(length);
        for (let index = 0; index < length; index += 1) {
          const descriptor = Object.getOwnPropertyDescriptor(input, String(index));
          if (
            !descriptor ||
            !descriptor.enumerable ||
            !Object.prototype.hasOwnProperty.call(descriptor, "value")
          ) {
            throw new TypeError("Legacy JSON arrays must not contain accessors or sparse entries");
          }
          output[index] = visit(descriptor.value, depth + 1);
        }
        return output;
      }

      const prototype = Object.getPrototypeOf(input);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError("Legacy JSON objects must use a plain or null prototype");
      }
      const keys = Reflect.ownKeys(input);
      if (keys.length > MAX_JSON_ITEMS) {
        throw new RangeError("Legacy JSON object exceeds the property limit");
      }
      const output: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      for (const key of keys) {
        if (typeof key !== "string") {
          throw new TypeError("Legacy JSON object must not contain symbol keys");
        }
        addText(key, "Legacy JSON property names");
        const descriptor = Object.getOwnPropertyDescriptor(input, key);
        if (
          !descriptor ||
          !descriptor.enumerable ||
          !Object.prototype.hasOwnProperty.call(descriptor, "value")
        ) {
          throw new TypeError("Legacy JSON objects must contain only enumerable own data properties");
        }
        output[key] = visit(descriptor.value, depth + 1);
      }
      return output;
    } finally {
      active.delete(input);
    }
  };

  const snapshot = visit(value, 0);
  if (!snapshot || typeof snapshot !== "object") {
    throw new TypeError("Legacy JSON compression input must be an object or array");
  }
  return snapshot;
}

function copyBytes(value: Uint8Array): Uint8Array {
  if (!(value.buffer instanceof ArrayBuffer)) {
    throw new TypeError("Legacy compression input must not use shared memory");
  }
  const output = new Uint8Array(value.byteLength);
  for (let index = 0; index < value.byteLength; index += 1) output[index] = value[index]!;
  return output;
}

function concatChunks(chunks: readonly Uint8Array[], total: number): Uint8Array {
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function appendBounded(
  chunks: Uint8Array[],
  currentLength: number,
  chunk: Uint8Array,
): number {
  if (!(chunk instanceof Uint8Array)) {
    throw new TypeError("Legacy decompressor returned a non-byte output");
  }
  const next = currentLength + chunk.byteLength;
  if (!Number.isSafeInteger(next) || next > MAX_LEGACY_DECOMPRESSED_BYTES) {
    throw new RangeError("Legacy decompressed output exceeds the 64 MiB compatibility limit");
  }
  if (chunk.byteLength > 0) chunks.push(copyBytes(chunk));
  return next;
}

/** @internal Legacy V3 compression helper; preserves the historical tagged Base64 wrapper. */
export class MajikCompressor {
  private static PREFIX = "mjkcmp";

  /** @internal Convert a legacy input value to a bounded tagged byte representation. */
  private static encodeInput(input: SupportedInput): {
    type: MajikCompressorType;
    data: Uint8Array;
  } {
    if (typeof input === "string") {
      if (input.length > MAX_LEGACY_DECOMPRESSED_BYTES) {
        throw new RangeError("Legacy compression input exceeds the 64 MiB limit");
      }
      const data = new TextEncoder().encode(input);
      if (data.byteLength > MAX_LEGACY_DECOMPRESSED_BYTES) {
        secureFill(data);
        throw new RangeError("Legacy compression input exceeds the 64 MiB limit");
      }
      return { type: "str", data };
    }
    if (input instanceof Uint8Array) {
      if (input.byteLength > MAX_LEGACY_DECOMPRESSED_BYTES) {
        throw new RangeError("Legacy compression input exceeds the 64 MiB limit");
      }
      return { type: "blob", data: copyBytes(input) };
    }
    if (input instanceof ArrayBuffer) {
      if (input.byteLength > MAX_LEGACY_DECOMPRESSED_BYTES) {
        throw new RangeError("Legacy compression input exceeds the 64 MiB limit");
      }
      return { type: "blob", data: new Uint8Array(input.slice(0)) };
    }
    if (input !== null && typeof input === "object") {
      const snapshot = safeJsonSnapshot(input);
      const serialized = JSON.stringify(snapshot);
      if (typeof serialized !== "string") {
        throw new TypeError("Legacy JSON compression input is not serializable");
      }
      const data = new TextEncoder().encode(serialized);
      if (data.byteLength > MAX_LEGACY_DECOMPRESSED_BYTES) {
        secureFill(data);
        throw new RangeError("Legacy compression input exceeds the 64 MiB limit");
      }
      return { type: "json", data };
    }
    throw new TypeError("Unsupported input type for MajikCompressor");
  }

  /** @internal Restore the original historical V3 value type from decompressed bytes. */
  private static decodeOutput(
    type: MajikCompressorType,
    data: Uint8Array,
  ): string | Record<string, unknown> | Uint8Array {
    if (type === "str") return new TextDecoder("utf-8", { fatal: true }).decode(data);
    if (type === "json") {
      const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data));
      if (value === null || typeof value !== "object") {
        throw new TypeError("Decompressed legacy JSON must contain an object or array");
      }
      return value as Record<string, unknown>;
    }
    if (type === "blob") return data;
    throw new TypeError("Unsupported legacy compression content type");
  }

  /** @internal Encode V3 bytes as bounded standard padded Base64. */
  private static uint8ArrayToBase64(bytes: Uint8Array): string {
    if (bytes.byteLength > MAX_LEGACY_COMPRESSED_BYTES) {
      throw new RangeError("Legacy compressed payload exceeds the 64 MiB limit");
    }
    let binary = "";
    for (let offset = 0; offset < bytes.byteLength; offset += STREAM_CHUNK_BYTES) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + STREAM_CHUNK_BYTES));
    }
    return btoa(binary);
  }

  /** @internal Decode canonical Base64 only after bounding its encoded length. */
  private static base64ToUint8Array(value: string): Uint8Array {
    const maximumCharacters = Math.ceil(MAX_LEGACY_COMPRESSED_BYTES / 3) * 4;
    if (typeof value !== "string" || value.length === 0 || value.length > maximumCharacters) {
      throw new RangeError("Legacy compressed Base64 exceeds the configured input limit");
    }
    if (!BASE64_PATTERN.test(value)) {
      throw new TypeError("Legacy compressed payload is not canonical Base64");
    }
    const binary = atob(value);
    if (binary.length > MAX_LEGACY_COMPRESSED_BYTES) {
      throw new RangeError("Legacy compressed input exceeds the 64 MiB limit");
    }
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    if (this.uint8ArrayToBase64Unchecked(bytes) !== value) {
      secureFill(bytes);
      throw new TypeError("Legacy compressed payload is not canonically encoded");
    }
    return bytes;
  }

  /** @internal Canonical comparison helper that does not reapply input bounds. */
  private static uint8ArrayToBase64Unchecked(bytes: Uint8Array): string {
    let binary = "";
    for (let offset = 0; offset < bytes.byteLength; offset += STREAM_CHUNK_BYTES) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + STREAM_CHUNK_BYTES));
    }
    return btoa(binary);
  }

  /** Compress with the historical V3 wrapper; bytes remain standard Zstandard or GZIP. */
  public static async compress(
    mode: CompressionMode,
    input: SupportedInput,
    level = 9,
  ): Promise<string> {
    if (mode !== "binary" && mode !== "plaintext") {
      throw new TypeError("Unsupported legacy compression mode");
    }
    const { type, data } = this.encodeInput(input);
    let compressed: Uint8Array | undefined;
    try {
      if (data.byteLength > MAX_LEGACY_DECOMPRESSED_BYTES) {
        throw new RangeError("Legacy compression input exceeds the 64 MiB limit");
      }
      if (mode === "binary") {
        if (!Number.isSafeInteger(level) || level < 1 || level > 22) {
          throw new RangeError("Zstandard level must be an integer from 1 to 22");
        }
        compressed = await zstdCompress(data, level, true);
      } else {
        compressed = gzipSync(data);
      }
      const encoded = this.uint8ArrayToBase64(compressed);
      return `${this.PREFIX}:${type}:${encoded}`;
    } finally {
      secureFill(data);
      secureFill(compressed);
    }
  }

  /** @internal Decompress a historical V3 wrapper under strict compressed and output bounds. */
  public static async decompress(
    mode: CompressionMode,
    compressedStr: string,
  ): Promise<string | Record<string, unknown> | Uint8Array> {
    if (mode !== "binary" && mode !== "plaintext") {
      throw new TypeError("Unsupported legacy compression mode");
    }
    const maximumCharacters =
      this.PREFIX.length + 7 + Math.ceil(MAX_LEGACY_COMPRESSED_BYTES / 3) * 4;
    if (typeof compressedStr !== "string" || compressedStr.length > maximumCharacters) {
      throw new RangeError("Legacy compression wrapper exceeds the input limit");
    }
    const match = /^mjkcmp:(str|json|blob):([A-Za-z0-9+/]+={0,2})$/.exec(compressedStr);
    if (!match) throw new TypeError("Invalid MajikCompressor wrapper format");
    const type = match[1] as MajikCompressorType;
    const compressedData = this.base64ToUint8Array(match[2]!);
    const outputChunks: Uint8Array[] = [];
    let outputLength = 0;
    let stream: Awaited<ReturnType<typeof createDecompressStream>> | undefined;
    try {
      if (mode === "binary") {
        stream = await createDecompressStream(ContentChecksum.Verify);
        for (let offset = 0; offset < compressedData.byteLength; offset += STREAM_CHUNK_BYTES) {
          const end = Math.min(offset + STREAM_CHUNK_BYTES, compressedData.byteLength);
          outputLength = appendBounded(outputChunks, outputLength, stream.push(compressedData.subarray(offset, end)));
        }
        outputLength = appendBounded(outputChunks, outputLength, stream.finish());
      } else {
        const gunzip = new Gunzip((chunk) => {
          outputLength = appendBounded(outputChunks, outputLength, chunk);
        });
        for (let offset = 0; offset < compressedData.byteLength; offset += STREAM_CHUNK_BYTES) {
          const end = Math.min(offset + STREAM_CHUNK_BYTES, compressedData.byteLength);
          gunzip.push(compressedData.subarray(offset, end), end === compressedData.byteLength);
        }
      }

      const output = concatChunks(outputChunks, outputLength);
      for (const chunk of outputChunks) secureFill(chunk);
      try {
        const decoded = this.decodeOutput(type, output);
        if (!(decoded instanceof Uint8Array)) secureFill(output);
        return decoded;
      } catch (error) {
        secureFill(output);
        throw error;
      }
    } catch (error) {
      for (const chunk of outputChunks) secureFill(chunk);
      throw error;
    } finally {
      stream?.free();
      secureFill(compressedData);
    }
  }

  /** @internal Decompress a legacy V3 JSON payload. */
  public static async decompressJSON(compressedStr: string): Promise<Record<string, unknown>> {
    const result = await this.decompress("binary", compressedStr);
    if (typeof result === "object" && result !== null && !(result instanceof Uint8Array)) {
      return result as Record<string, unknown>;
    }
    throw new TypeError("Decompressed data is not JSON");
  }

  /** @internal Decompress a legacy V3 string payload. */
  public static async decompressString(compressedStr: string): Promise<string> {
    const result = await this.decompress("binary", compressedStr);
    if (typeof result === "string") return result;
    throw new TypeError("Decompressed data is not a string");
  }

  /** @internal Decompress a legacy V3 binary payload. */
  public static async decompressBlob(compressedStr: string): Promise<Uint8Array> {
    const result = await this.decompress("binary", compressedStr);
    if (result instanceof Uint8Array) return result;
    throw new TypeError("Decompressed data is not a blob");
  }
}
