import type { MaybePromise } from "../handler-types.js";
export type KDFAlgorithmId = `kdf:${string}`;
export interface KeyDerivationInput {
  readonly inputKeyMaterial: Uint8Array;
  readonly salt: Uint8Array;
  /** Protocol-specific, domain-separated context. */
  readonly info: Uint8Array;
  readonly length: number;
}
/** Stateless KDF contract. Callers construct protocol-specific info contexts. */
export interface KeyDerivationHandler<Id extends KDFAlgorithmId = KDFAlgorithmId> {
  readonly id: Id;
  readonly name: string;
  readonly standard: string;
  derive(input: KeyDerivationInput): MaybePromise<Uint8Array>;
}
