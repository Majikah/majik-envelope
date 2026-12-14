import type { KeyId } from "@majikah/majik-key";
import type { CompressionAlgorithmId } from "../../core/crypto/compression/handler.js";
import type { EncryptionAlgorithmId } from "../../core/crypto/encryption/handler.js";
import type { CryptoSuiteId } from "../../core/crypto/suites/types.js";

export type MJKMSGV1DistributionMode = "shared" | "per-recipient";
export type MJKMSGV1ContentEncoding = "opaque" | "utf-8";

export interface MJKMSGV1Identity {
  readonly identityFingerprint: string;
  readonly identityPublicKey: string;
}

export interface MJKMSGV1CekWrapper {
  readonly algorithm: EncryptionAlgorithmId;
  readonly nonce: Uint8Array;
  /** Wrapped 32-byte CEK plus the selected AEAD authentication tag. */
  readonly ciphertext: Uint8Array;
}

export interface MJKMSGV1Recipient extends MJKMSGV1Identity {
  readonly kemKeyId: KeyId;
  /** Hash of the actual KEM public key, not the account identity fingerprint. */
  readonly kemKeyFingerprint: Uint8Array;
  readonly encapsulation: Uint8Array;
  readonly wrapping: MJKMSGV1CekWrapper;
}

export interface MJKMSGV1CompressionDescriptor {
  readonly algorithm: CompressionAlgorithmId;
  readonly uncompressedLength: number;
}

export interface MJKMSGV1ContentDescriptor {
  readonly contentType: string;
  readonly contentEncoding: MJKMSGV1ContentEncoding;
  readonly compression: MJKMSGV1CompressionDescriptor | null;
}

export interface MJKMSGV1EncryptedPayload {
  readonly nonce: Uint8Array;
  /** Content ciphertext including the complete AEAD authentication tag. */
  readonly ciphertext: Uint8Array;
}

/**
 * Validated logical MJKMSG V1 envelope. The wire representation uses
 * deterministic CBOR integer-keyed maps; these TypeScript names are not
 * serialized as text keys.
 */
export interface MJKMSGV1Envelope {
  readonly magic: "MJKMSG";
  readonly protocolVersion: 1;
  readonly schemaVersion: 1;
  readonly envelopeId: Uint8Array;
  readonly distributionMode: MJKMSGV1DistributionMode;
  readonly suiteId: CryptoSuiteId;
  readonly sender: MJKMSGV1Identity | null;
  readonly recipients: readonly MJKMSGV1Recipient[];
  readonly content: MJKMSGV1ContentDescriptor;
  readonly encryptedPayload: MJKMSGV1EncryptedPayload;
}
