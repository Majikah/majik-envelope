import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256, sha3_512 } from "@noble/hashes/sha3.js";
import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import { assertNonEmptyString, assertPositiveInteger } from "../registry-utils.js";
import { MajikHashHandler } from "./handler.js";
import type { HashHandler } from "./handler.js";

/** Stable public algorithm identifiers supported by the built-in hash registry. */
export const HASH_ALGORITHM_ID = Object.freeze({
  SHA_256: "hash:sha-256",
  SHA_384: "hash:sha-384",
  SHA_512: "hash:sha-512",
  SHA3_256: "hash:sha3-256",
  SHA3_512: "hash:sha3-512",
} as const);
/** Union of hash algorithm IDs included in this package build. */
export type HashAlgorithmId = (typeof HASH_ALGORITHM_ID)[keyof typeof HASH_ALGORITHM_ID];
/** Public, non-secret metadata describing one registered hash algorithm. */
export interface HashAlgorithmInfo {
  readonly id: HashAlgorithmId;
  readonly name: string;
  readonly digestLengthBytes: number;
}
type RegisteredHashHandler = HashHandler<HashAlgorithmId>;

/** Immutable registry that rejects malformed or non-hash handler identifiers. */
export class HashHandlerRegistry extends ImmutableHandlerRegistry<RegisteredHashHandler> {
  /** Validate and freeze the supplied handler set. */
  constructor(handlers: readonly RegisteredHashHandler[]) {
    for (const handler of handlers) {
      if (!handler || typeof handler !== "object") throw new TypeError("Hash registry entries must be handler objects");
      assertNonEmptyString(handler.id, "Hash handler id");
      if (!handler.id.startsWith("hash:")) throw new TypeError(`Hash handler ID must use hash: namespace: ${handler.id}`);
      assertNonEmptyString(handler.name, `Hash handler ${handler.id} name`);
      assertPositiveInteger(handler.digestLengthBytes, `${handler.id}.digestLengthBytes`);
      if (typeof handler.digest !== "function" || typeof handler.create !== "function") {
        throw new TypeError(`Hash handler ${handler.id} must implement digest and create`);
      }
    }
    super(handlers, (handler) => handler.id, "hash");
  }
}

/** Built-in immutable SHA-2 and SHA-3 handler registry. */
export const HASH_HANDLER_REGISTRY = new HashHandlerRegistry([
  new MajikHashHandler<HashAlgorithmId>({
    id: HASH_ALGORITHM_ID.SHA_256, name: "SHA-256", digestLengthBytes: 32,
    digest: (input) => sha256(input), create: () => sha256.create(),
  }),
  new MajikHashHandler<HashAlgorithmId>({
    id: HASH_ALGORITHM_ID.SHA_384, name: "SHA-384", digestLengthBytes: 48,
    digest: (input) => sha384(input), create: () => sha384.create(),
  }),
  new MajikHashHandler<HashAlgorithmId>({
    id: HASH_ALGORITHM_ID.SHA_512, name: "SHA-512", digestLengthBytes: 64,
    digest: (input) => sha512(input), create: () => sha512.create(),
  }),
  new MajikHashHandler<HashAlgorithmId>({
    id: HASH_ALGORITHM_ID.SHA3_256, name: "SHA3-256", digestLengthBytes: 32,
    digest: (input) => sha3_256(input), create: () => sha3_256.create(),
  }),
  new MajikHashHandler<HashAlgorithmId>({
    id: HASH_ALGORITHM_ID.SHA3_512, name: "SHA3-512", digestLengthBytes: 64,
    digest: (input) => sha3_512(input), create: () => sha3_512.create(),
  }),
]);

/** Resolve one explicitly named registered hash algorithm or throw. */
export function resolveHashAlgorithm(alg: unknown): RegisteredHashHandler {
  if (typeof alg !== "string") throw new TypeError("Hash algorithm ID must be a string");
  const handler = HASH_HANDLER_REGISTRY.get(alg as HashAlgorithmId);
  if (!handler) throw new TypeError(`Unsupported hash algorithm: ${alg}`);
  return handler;
}
