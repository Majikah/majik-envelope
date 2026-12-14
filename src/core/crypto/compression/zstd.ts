import {
  ContentChecksum,
  compress as zstdCompress,
  createDecompressStream,
} from "@structured-world/structured-zstd";
import { assertByteArray } from "../registry-utils.js";
import { secureFill } from "../zeroize.js";
import type {
  CompressionCodec,
  CompressionDecompressionOptions,
} from "./handler.js";

/** Registered suite identifier for the Zstandard compression codec. */
export const ZSTD_COMPRESSION_ID = "compression:zstd" as const;
/** Default Zstandard compression level used by the codec adapter. */
export const ZSTD_DEFAULT_LEVEL = 3;
/** Lowest accepted Zstandard compression level. */
export const ZSTD_MIN_LEVEL = 1;
/** Highest accepted Zstandard compression level. */
export const ZSTD_MAX_LEVEL = 22;
/** Maximum V1 compressed input size enforced before decompression. */
export const V1_MAX_COMPRESSION_INPUT_BYTES = 64 * 1024 * 1024;
/** Maximum V1 decompressed output size. */
export const V1_MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024;
const ZSTD_DECOMPRESSION_INPUT_CHUNK_BYTES = 64 * 1024;

function copyBytes(value: Uint8Array): Uint8Array {
  if (!(value.buffer instanceof ArrayBuffer)) {
    throw new TypeError("Zstandard input must not be backed by shared memory");
  }
  const output = new Uint8Array(value.byteLength);
  for (let index = 0; index < value.byteLength; index += 1) {
    output[index] = value[index]!;
  }
  return output;
}

function assertBoundedInteger(
  value: unknown,
  field: string,
  maximum: number,
): asserts value is number {
  if (
    !Number.isSafeInteger(value) ||
    (value as number) < 0 ||
    (value as number) > maximum
  ) {
    throw new RangeError(
      `${field} must be a non-negative safe integer no greater than ${maximum}`,
    );
  }
}

function validateDecompressionOptions(
  data: Uint8Array,
  options: CompressionDecompressionOptions,
): {
  expected: number;
  maxOutput: number;
  maxInput: number;
  maxRatio?: number;
} {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("Zstandard decompression options must be a plain object");
  }
  const prototype = Object.getPrototypeOf(options);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("Zstandard decompression options must not use a custom prototype");
  }
  const allowed = new Set([
    "expectedOutputBytes",
    "maxOutputBytes",
    "maxInputBytes",
    "maxExpansionRatio",
  ]);
  const ownKeys = Reflect.ownKeys(options);
  if (
    !ownKeys.includes("expectedOutputBytes") ||
    ownKeys.some((key) => typeof key !== "string" || !allowed.has(key))
  ) {
    throw new TypeError("Zstandard decompression options contain missing or unexpected fields");
  }
  const values: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of ownKeys as string[]) {
    const descriptor = Object.getOwnPropertyDescriptor(options, key);
    if (
      !descriptor ||
      !descriptor.enumerable ||
      !Object.prototype.hasOwnProperty.call(descriptor, "value")
    ) {
      throw new TypeError("Zstandard decompression option " + key + " must be an own data property");
    }
    values[key] = descriptor.value;
  }

  const maxOutput = values.maxOutputBytes === undefined
    ? V1_MAX_DECOMPRESSED_BYTES
    : values.maxOutputBytes;
  const maxInput = values.maxInputBytes === undefined
    ? V1_MAX_COMPRESSION_INPUT_BYTES
    : values.maxInputBytes;
  assertBoundedInteger(maxOutput, "maxOutputBytes", V1_MAX_DECOMPRESSED_BYTES);
  assertBoundedInteger(maxInput, "maxInputBytes", V1_MAX_COMPRESSION_INPUT_BYTES);
  assertBoundedInteger(values.expectedOutputBytes, "expectedOutputBytes", maxOutput);
  if (data.byteLength > maxInput) {
    throw new RangeError(
      `Compressed input exceeds the configured maximum of ${maxInput} bytes`,
    );
  }

  let maxRatio: number | undefined;
  if (values.maxExpansionRatio !== undefined) {
    maxRatio = values.maxExpansionRatio as number;
    if (!Number.isFinite(maxRatio) || maxRatio <= 0) {
      throw new RangeError("maxExpansionRatio must be a positive finite number");
    }
    if (
      (values.expectedOutputBytes as number) > 0 &&
      (data.byteLength === 0 ||
        (values.expectedOutputBytes as number) / data.byteLength > maxRatio)
    ) {
      throw new RangeError("Decompressed output exceeds the configured expansion ratio");
    }
  }
  return {
    expected: values.expectedOutputBytes as number,
    maxOutput: maxOutput as number,
    maxInput: maxInput as number,
    ...(maxRatio !== undefined ? { maxRatio } : {}),
  };
}

/**
 * Zstandard adapter backed by structured-world's pure-Rust/WASM implementation.
 * Decompression consumes bounded compressed chunks and writes into a fixed
 * expected-length output buffer, rejecting output beyond the authenticated
 * content descriptor before appending it to the result.
 */
export const ZSTD_CODEC: CompressionCodec<typeof ZSTD_COMPRESSION_ID> =
  Object.freeze({
    alg: ZSTD_COMPRESSION_ID,
    name: "Zstandard",

    async compress(
      data: Uint8Array,
      level = ZSTD_DEFAULT_LEVEL,
    ): Promise<Uint8Array> {
      assertByteArray(data, "Zstandard input");
      if (data.byteLength > V1_MAX_COMPRESSION_INPUT_BYTES) {
        throw new RangeError(
          `Zstandard input exceeds ${V1_MAX_COMPRESSION_INPUT_BYTES} bytes`,
        );
      }
      if (
        !Number.isSafeInteger(level) ||
        level < ZSTD_MIN_LEVEL ||
        level > ZSTD_MAX_LEVEL
      ) {
        throw new RangeError(
          `Zstandard level must be an integer from ${ZSTD_MIN_LEVEL} to ${ZSTD_MAX_LEVEL}`,
        );
      }
      const input = copyBytes(data);
      try {
        const output = await zstdCompress(input, level, true);
        if (
          !(output instanceof Uint8Array) ||
          output.byteLength > V1_MAX_COMPRESSION_INPUT_BYTES
        ) {
          throw new RangeError(
            "Zstandard produced an invalid or oversized compressed output",
          );
        }
        return output;
      } finally {
        secureFill(input);
      }
    },

    async decompress(
      data: Uint8Array,
      options: CompressionDecompressionOptions,
    ): Promise<Uint8Array> {
      assertByteArray(data, "Zstandard compressed input");
      if (data.byteLength === 0) {
        throw new TypeError("Zstandard compressed input must not be empty");
      }
      if (data.byteLength > V1_MAX_COMPRESSION_INPUT_BYTES) {
        throw new RangeError("Zstandard compressed input exceeds the 64 MiB limit");
      }
      const input = copyBytes(data);
      let output: Uint8Array | undefined;
      let offset = 0;
      let stream:
        | Awaited<ReturnType<typeof createDecompressStream>>
        | undefined;

      try {
        const config = validateDecompressionOptions(input, options);
        output = new Uint8Array(config.expected);

        const append = (chunk: Uint8Array): void => {
          if (!(chunk instanceof Uint8Array)) {
            throw new TypeError("Zstandard decoder returned a non-byte output");
          }
          const next = offset + chunk.byteLength;
          if (
            !Number.isSafeInteger(next) ||
            next > config.expected ||
            next > config.maxOutput
          ) {
            throw new RangeError(
              `Zstandard decompression exceeds the expected output limit of ${config.expected} bytes`,
            );
          }
          output!.set(chunk, offset);
          offset = next;
        };

        stream = await createDecompressStream(ContentChecksum.Verify);
        for (
          let start = 0;
          start < input.byteLength;
          start += ZSTD_DECOMPRESSION_INPUT_CHUNK_BYTES
        ) {
          const chunk = input.subarray(
            start,
            Math.min(
              start + ZSTD_DECOMPRESSION_INPUT_CHUNK_BYTES,
              input.byteLength,
            ),
          );
          append(stream.push(chunk));
        }
        append(stream.finish());
        if (offset !== config.expected) {
          throw new RangeError(
            `Zstandard output length mismatch: expected ${config.expected}, received ${offset}`,
          );
        }
        const result = output;
        output = undefined;
        return result;
      } catch (error) {
        secureFill(output);
        throw error;
      } finally {
        stream?.free();
        secureFill(input);
      }
    },
  });
