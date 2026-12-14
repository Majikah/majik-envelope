import type { KeyId } from "@majikah/majik-key";
import type { CompressionAlgorithmId } from "../../core/crypto/compression/handler.js";
import type { EncryptionAlgorithmId } from "../../core/crypto/encryption/handler.js";
import type { CryptoSuiteId } from "../../core/crypto/suites/types.js";

/** V1 content-key distribution model. */
export type MJKMSGV1DistributionMode = "shared" | "per-recipient";

/** Authenticated content interpretation; opaque bytes are not text-decoded. */
export type MJKMSGV1ContentEncoding = "opaque" | "utf-8";

/** Stable, public application identity fields bound into V1 transcripts. */
export interface MJKMSGV1Identity {
  /** Existing stable account fingerprint used for recipient lookup. */
  readonly identityFingerprint: string;
  /** Canonical public identity/address value bound into V1 transcripts. */
  readonly identityPublicKey: string;
}

/** AEAD-wrapped content-encryption key for one recipient. */
export interface MJKMSGV1CekWrapper {
  readonly algorithm: EncryptionAlgorithmId;
  readonly nonce: Uint8Array;
  /** Wrapped 32-byte CEK plus the selected AEAD authentication tag. */
  readonly ciphertext: Uint8Array;
}

/** Recipient identity, hybrid KEM/key-agreement material, and authenticated CEK wrapper. */
export interface MJKMSGV1Recipient extends MJKMSGV1Identity {
  readonly kemKeyId: KeyId;
  /** Hash of the actual KEM public key, not the account identity fingerprint. */
  readonly kemKeyFingerprint: Uint8Array;
  readonly encapsulation: Uint8Array;
  /** Recipient static X25519 public key used by the hybrid key schedule. */
  readonly keyAgreementPublicKey: Uint8Array;
  /** Per-envelope ephemeral X25519 public key. */
  readonly keyAgreementEphemeralPublicKey: Uint8Array;
  readonly wrapping: MJKMSGV1CekWrapper;
}

/** Authenticated declaration of the compression applied to content bytes. */
export interface MJKMSGV1CompressionDescriptor {
  readonly algorithm: CompressionAlgorithmId;
  readonly uncompressedLength: number;
}

/** Authenticated media type, encoding, and optional compression metadata. */
export interface MJKMSGV1ContentDescriptor {
  readonly contentType: string;
  readonly contentEncoding: MJKMSGV1ContentEncoding;
  readonly compression: MJKMSGV1CompressionDescriptor | null;
}

/** Nonce and AEAD ciphertext for the message content. */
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
  /** Fixed format discriminator used by the V1 wire parser. */
  readonly magic: "MJKMSG";
  /** Protocol generation; fixed at 1 for this schema. */
  readonly protocolVersion: 1;
  /** Logical payload schema revision; fixed at 1 for this wire map. */
  readonly schemaVersion: 1;
  /** Fresh 16-byte identifier unique to this envelope. */
  readonly envelopeId: Uint8Array;
  /** Whether recipients share one wrapped CEK or receive isolated envelopes. */
  readonly distributionMode: MJKMSGV1DistributionMode;
  /** Immutable registered cryptographic suite identifier. */
  readonly suiteId: CryptoSuiteId;
  /** Optional sender metadata; this is not a digital signature. */
  readonly sender: MJKMSGV1Identity | null;
  /** Canonically ordered recipient entries. */
  readonly recipients: readonly MJKMSGV1Recipient[];
  /** Authenticated description of the plaintext representation. */
  readonly content: MJKMSGV1ContentDescriptor;
  /** Authenticated content ciphertext and nonce. */
  readonly encryptedPayload: MJKMSGV1EncryptedPayload;
}
