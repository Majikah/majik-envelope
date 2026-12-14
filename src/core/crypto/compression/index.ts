export type {
  CompressionAlgorithmId,
  CompressionCodec,
  CompressionDecompressionOptions,
} from "./handler.js";
export {
  ZSTD_CODEC,
  ZSTD_COMPRESSION_ID,
  ZSTD_DEFAULT_LEVEL,
  ZSTD_MAX_LEVEL,
  ZSTD_MIN_LEVEL,
  V1_MAX_COMPRESSION_INPUT_BYTES,
  V1_MAX_DECOMPRESSED_BYTES,
} from "./zstd.js";
export {
  CompressionCodecRegistry,
  COMPRESSION_CODEC_REGISTRY,
} from "./registry.js";
