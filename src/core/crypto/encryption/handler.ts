import type { ByteLengthConstraint, MaybePromise } from "../handler-types.js";

/** Namespaced identifier for an authenticated-encryption handler. */
export type EncryptionAlgorithmId = `aead:${string}`;
/** Required key, nonce, and tag sizes for one AEAD implementation. */
export interface EncryptionHandlerSizes {
  readonly key: ByteLengthConstraint;
  readonly nonce: number;
  readonly tag: number;
}
/** Inputs to AEAD encryption; associated data is always required. */
export interface EncryptionInput {
  readonly key: Uint8Array;
  readonly nonce: Uint8Array;
  readonly plaintext: Uint8Array;
  /** AAD is mandatory; use an empty byte array when no transcript is present. */
  readonly associatedData: Uint8Array;
}
/** Inputs to AEAD decryption; ciphertext includes its authentication tag. */
export interface DecryptionInput {
  readonly key: Uint8Array;
  readonly nonce: Uint8Array;
  /** Ciphertext includes the complete authentication tag. */
  readonly ciphertext: Uint8Array;
  readonly associatedData: Uint8Array;
}
/** Stateless AEAD contract; unauthenticated plaintext is never returned. */
export interface EncryptionHandler<Id extends EncryptionAlgorithmId = EncryptionAlgorithmId> {
  readonly id: Id;
  readonly name: string;
  readonly standard: string;
  readonly sizes: EncryptionHandlerSizes;
  /** Encrypt bytes and return ciphertext including the AEAD authentication tag. */
  encrypt(input: EncryptionInput): MaybePromise<Uint8Array>;
  /** Authenticate and decrypt; return null when authentication fails. */
  decrypt(input: DecryptionInput): MaybePromise<Uint8Array | null>;
}
