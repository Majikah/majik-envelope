import type { MaybePromise } from "../handler-types.js";

/** Stable namespace for compression codec identifiers. */
export type CompressionAlgorithmId = `compression:${string}`;

export interface CompressionDecompressionOptions {
  /** Exact decompressed length authenticated by the MJKMSG content descriptor. */
  readonly expectedOutputBytes: number;
  /** Upper bound for decompressed bytes. Defaults to the V1 64 MiB limit. */
  readonly maxOutputBytes?: number;
  /** Upper bound for compressed input bytes. Defaults to the V1 64 MiB limit. */
  readonly maxInputBytes?: number;
  /** Optional additional expansion-ratio ceiling. */
  readonly maxExpansionRatio?: number;
}

/** Stateless compression codec contract. */
export interface CompressionCodec<Id extends CompressionAlgorithmId = CompressionAlgorithmId> {
  readonly alg: Id;
  readonly name: string;
  compress(data: Uint8Array, level?: number): MaybePromise<Uint8Array>;
  decompress(data: Uint8Array, options: CompressionDecompressionOptions): MaybePromise<Uint8Array>;
}
