import type { KeyId, KeyStatus } from "@majikah/majik-key";
import type { ByteLengthConstraint, MaybePromise } from "../handler-types.js";

/** Public and secret key, encapsulation, and shared-secret sizes. */
export interface KEMHandlerSizes {
  readonly publicKey: ByteLengthConstraint;
  readonly secretKey: ByteLengthConstraint;
  readonly encapsulation: ByteLengthConstraint;
  readonly sharedSecret: ByteLengthConstraint;
}
/** Public-key input for a KEM encapsulation operation. */
export interface KEMEncapsulateInput { readonly publicKey: Uint8Array; }
/** Ciphertext and secret-key input for KEM decapsulation. */
export interface KEMDecapsulateInput {
  readonly encapsulation: Uint8Array;
  readonly secretKey: Uint8Array;
}
/** Encapsulation output; sharedSecret is sensitive and must be cleared by callers. */
export interface KEMEncapsulationResult {
  readonly encapsulation: Uint8Array;
  readonly sharedSecret: Uint8Array;
}
/**
 * Stateless adapter for a Majik Key KEM algorithm. Majik Key is authoritative
 * for identifier, purpose, standard, implementation, and maturity. Shared
 * secrets must be passed through a protocol KDF, never directly to an AEAD.
 */
export interface KEMHandler<Id extends KeyId = KeyId> {
  readonly keyId: Id;
  readonly name: string;
  readonly standard: string;
  readonly status: KeyStatus;
  readonly sizes: KEMHandlerSizes;
  encapsulate(input: KEMEncapsulateInput): MaybePromise<KEMEncapsulationResult>;
  decapsulate(input: KEMDecapsulateInput): MaybePromise<Uint8Array>;
}
