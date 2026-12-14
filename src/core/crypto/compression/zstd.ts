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
    throw new TypeError("Zstandard decompression options must be an object");
  }
  const maxOutput = options.maxOutputBytes ?? V1_MAX_DECOMPRESSED_BYTES;
  const maxInput = options.maxInputBytes ?? V1_MAX_COMPRESSION_INPUT_BYTES;
  assertBoundedInteger(maxOutput, "maxOutputBytes", V1_MAX_DECOMPRESSED_BYTES);
  assertBoundedInteger(
    maxInput,
    "maxInputBytes",
    V1_MAX_COMPRESSION_INPUT_BYTES,
  );
  assertBoundedInteger(
    options.expectedOutputBytes,
    "expectedOutputBytes",
    maxOutput,
  );
  if (data.byteLength > maxInput) {
    throw new RangeError(
      `Compressed input exceeds the configured maximum of ${maxInput} bytes`,
    );
  }

  let maxRatio: number | undefined;
  if (options.maxExpansionRatio !== undefined) {
    maxRatio = options.maxExpansionRatio;
    if (!Number.isFinite(maxRatio) || maxRatio <= 0) {
      throw new RangeError(
        "maxExpansionRatio must be a positive finite number",
      );
    }
    if (
      options.expectedOutputBytes > 0 &&
      (data.byteLength === 0 ||
        options.expectedOutputBytes / data.byteLength > maxRatio)
    ) {
      throw new RangeError(
        "Decompressed output exceeds the configured expansion ratio",
      );
    }
  }
  return {
    expected: options.expectedOutputBytes,
    maxOutput,
    maxInput,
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
      const output = await zstdCompress(data, level, true);
      if (
        !(output instanceof Uint8Array) ||
        output.byteLength > V1_MAX_COMPRESSION_INPUT_BYTES
      ) {
        throw new RangeError(
          "Zstandard produced an invalid or oversized compressed output",
        );
      }
      return output;
    },

    async decompress(
      data: Uint8Array,
      options: CompressionDecompressionOptions,
    ): Promise<Uint8Array> {
      assertByteArray(data, "Zstandard compressed input");
      if (data.byteLength === 0)
        throw new TypeError("Zstandard compressed input must not be empty");
      const config = validateDecompressionOptions(data, options);
      const output = new Uint8Array(config.expected);
      let offset = 0;
      let stream:
        | Awaited<ReturnType<typeof createDecompressStream>>
        | undefined;

      const append = (chunk: Uint8Array): void => {
        if (!(chunk instanceof Uint8Array))
          throw new TypeError("Zstandard decoder returned a non-byte output");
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
        output.set(chunk, offset);
        offset = next;
      };

      try {
        stream = await createDecompressStream(ContentChecksum.Verify);
        for (
          let start = 0;
          start < data.byteLength;
          start += ZSTD_DECOMPRESSION_INPUT_CHUNK_BYTES
        ) {
          const chunk = data.subarray(
            start,
            Math.min(
              start + ZSTD_DECOMPRESSION_INPUT_CHUNK_BYTES,
              data.byteLength,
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
        return output;
      } catch (error) {
        secureFill(output);
        throw error;
      } finally {
        stream?.free();
      }
    },
  });
