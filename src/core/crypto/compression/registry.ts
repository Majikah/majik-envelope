import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import { assertNonEmptyString } from "../registry-utils.js";
import { ZSTD_CODEC } from "./zstd.js";
import type { CompressionCodec } from "./handler.js";

/** Immutable registry of explicitly supported compression codecs. */
/** Immutable registry of approved compression codecs. */
export class CompressionCodecRegistry extends ImmutableHandlerRegistry<CompressionCodec> {
  constructor(codecs: readonly CompressionCodec[]) {
    for (const codec of codecs) {
      if (!codec || typeof codec !== "object") {
        throw new TypeError("Compression registry entries must be codec objects");
      }
      assertNonEmptyString(codec.alg, "Compression codec alg");
      if (!codec.alg.startsWith("compression:")) {
        throw new TypeError(`Compression codec ID must use compression: namespace: ${codec.alg}`);
      }
      assertNonEmptyString(codec.name, `Compression codec ${codec.alg} name`);
      if (typeof codec.compress !== "function" || typeof codec.decompress !== "function") {
        throw new TypeError(`Compression codec ${codec.alg} must implement compress and decompress`);
      }
    }
    super(codecs, (codec) => codec.alg, "compression");
  }
}

/** Built-in compression codec registry. */
export const COMPRESSION_CODEC_REGISTRY = new CompressionCodecRegistry([ZSTD_CODEC]);
