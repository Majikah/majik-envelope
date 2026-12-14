import type { KeyId } from "@majikah/majik-key";
import type { CompressionAlgorithmId } from "../compression/handler.js";
import type { EncryptionAlgorithmId } from "../encryption/handler.js";
import type { KDFAlgorithmId } from "../kdf/handler.js";
import type { HashAlgorithmId } from "../hash/registry.js";

/** Stable namespace for reviewed V1 cryptographic suite identifiers. */
export type CryptoSuiteId = `suite:${string}`;

/**
 * Protocol-version-scoped reviewed primitive combination.
 * An empty compressionAlgorithms array means compression is not permitted
 * by this suite; compression is always opt-in at the operation level.
 */
export interface CryptoSuiteV1 {
  readonly id: CryptoSuiteId;
  readonly protocolVersion: 1;
  readonly kemKeyId: KeyId;
  /** Static recipient key-agreement algorithm combined with the KEM; V1 currently uses X25519. */
  readonly keyAgreementKeyId: KeyId;
  readonly kdf: KDFAlgorithmId;
  readonly encryption: EncryptionAlgorithmId;
  readonly hash: HashAlgorithmId;
  readonly compressionAlgorithms: readonly CompressionAlgorithmId[];
}
