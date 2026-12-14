import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import type { KEMHandlerRegistry } from "../kem/registry.js";
import type { EncryptionHandlerRegistry } from "../encryption/registry.js";
import type { KeyDerivationHandlerRegistry } from "../kdf/registry.js";
import type { CompressionCodecRegistry } from "../compression/registry.js";
import type { HashHandlerRegistry } from "../hash/registry.js";
import { KeyId } from "@majikah/majik-key";
import type { CryptoSuiteV1 } from "./types.js";

/**
 * Primitive registries used to verify that every suite handler is available,
 * compatible, and registered before a suite can be accepted.
 */
export interface CryptoSuiteRegistryDependencies {
  readonly kems: KEMHandlerRegistry;
  readonly encryptions: EncryptionHandlerRegistry;
  readonly kdfs: KeyDerivationHandlerRegistry;
  readonly hashes: Pick<HashHandlerRegistry, "has">;
  readonly compressions: CompressionCodecRegistry;
}

/**
 * Immutable registry of reviewed MJKMSG V1 algorithm combinations.
 * Every identifier must resolve through its corresponding primitive registry.
 */
export class CryptoSuiteRegistry extends ImmutableHandlerRegistry<CryptoSuiteV1> {
  /**
   * Validate suite identifiers and ensure every referenced primitive exists.
   * @param suites - Candidate protocol-version-scoped suites.
   * @param dependencies - Immutable registries used to validate suite members.
   */
  constructor(
    suites: readonly CryptoSuiteV1[],
    dependencies: CryptoSuiteRegistryDependencies,
  ) {
    if (!dependencies || typeof dependencies !== "object") {
      throw new TypeError("Crypto suite registry dependencies are required");
    }

    const normalized: CryptoSuiteV1[] = [];
    for (const suite of suites) {
      if (!suite || typeof suite !== "object") {
        throw new TypeError("Crypto suite entries must be objects");
      }
      if (
        typeof suite.id !== "string" ||
        !suite.id.startsWith("suite:") ||
        suite.id.slice("suite:".length).trim().length === 0
      ) {
        throw new TypeError("Crypto suite ID must use the non-empty suite: namespace");
      }
      if (suite.protocolVersion !== 1) {
        throw new TypeError(`Crypto suite ${suite.id} must target protocol version 1`);
      }
      if (suite.keyAgreementKeyId !== KeyId.X25519) {
        throw new TypeError(`Crypto suite ${suite.id} references an unsupported V1 key-agreement algorithm: ${String(suite.keyAgreementKeyId)}`);
      }
      if (!dependencies.kems.has(suite.kemKeyId)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable KEM: ${suite.kemKeyId}`);
      }
      if (!dependencies.kdfs.has(suite.kdf)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable KDF: ${suite.kdf}`);
      }
      if (!dependencies.encryptions.has(suite.encryption)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable AEAD: ${suite.encryption}`);
      }
      if (!dependencies.hashes.has(suite.hash)) {
        throw new TypeError(`Crypto suite ${suite.id} references an unavailable hash: ${suite.hash}`);
      }
      if (!Array.isArray(suite.compressionAlgorithms)) {
        throw new TypeError(`Crypto suite ${suite.id} compressionAlgorithms must be an array`);
      }

      const compressionAlgorithms = [...suite.compressionAlgorithms];
      const seen = new Set<string>();
      for (const algorithm of compressionAlgorithms) {
        if (
          typeof algorithm !== "string" ||
          !algorithm.startsWith("compression:") ||
          algorithm.slice("compression:".length).trim().length === 0
        ) {
          throw new TypeError(`Crypto suite ${suite.id} contains an invalid compression identifier`);
        }
        if (seen.has(algorithm)) {
          throw new TypeError(`Crypto suite ${suite.id} contains duplicate compression algorithm: ${algorithm}`);
        }
        seen.add(algorithm);
        if (!dependencies.compressions.has(algorithm)) {
          throw new TypeError(`Crypto suite ${suite.id} references an unavailable compression codec: ${algorithm}`);
        }
      }

      normalized.push(Object.freeze({
        ...suite,
        compressionAlgorithms: Object.freeze(compressionAlgorithms),
      }));
    }

    super(normalized, (suite) => suite.id, "crypto suite");
  }

  /** Resolve a required suite or throw when the identifier is not approved. */
  require(id: string): CryptoSuiteV1 {
    const suite = this.get(id);
    if (!suite) throw new TypeError(`Unsupported MJKMSG V1 crypto suite: ${id}`);
    return suite;
  }
}
