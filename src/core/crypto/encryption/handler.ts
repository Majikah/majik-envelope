import type { ByteLengthConstraint, MaybePromise } from "../handler-types.js";

export type EncryptionAlgorithmId = `aead:${string}`;
export interface EncryptionHandlerSizes {
  readonly key: ByteLengthConstraint;
  readonly nonce: number;
  readonly tag: number;
}
export interface EncryptionInput {
  readonly key: Uint8Array;
  readonly nonce: Uint8Array;
  readonly plaintext: Uint8Array;
  /** AAD is mandatory; use an empty byte array when no transcript is present. */
  readonly associatedData: Uint8Array;
}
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
  encrypt(input: EncryptionInput): MaybePromise<Uint8Array>;
  decrypt(input: DecryptionInput): MaybePromise<Uint8Array | null>;
}
