/**
 * Protocol-neutral public input types for the MJKMSG message-envelope API.
 *
 * These are normalized data contracts. The core does not depend on
 * MajikContact instances or application-specific contact stores.
 */

/** Recipient distribution strategy supported by the MJKMSG V1 facade. */
export type MajikEnvelopeDistributionMode = "shared" | "per-recipient";

/** Encoding declaration for plaintext bytes supplied to the envelope API. */
export type MajikEnvelopeContentEncoding = "binary" | "utf-8";

/** Public account identity fields bound to an encrypted-message recipient. */
export interface MajikEnvelopePublicIdentity {
  /** Existing Majik Key account identity fingerprint. */
  readonly fingerprint: string;
  /** Canonical public identity/address representation. */
  readonly publicKey: string;
}

/** Public identity and KEM key material required to encrypt to one recipient. */
export interface MajikEnvelopeRecipientInput extends MajikEnvelopePublicIdentity {
  /** Namespaced KEM identifier selected by the approved protocol suite. */
  readonly kemKeyId: string;
  /** Raw public KEM key bytes. */
  readonly kemPublicKey: Uint8Array;
}

/** Public identity and private KEM material required to decrypt an envelope. */
export interface MajikEnvelopeDecryptionIdentity extends MajikEnvelopePublicIdentity {
  /** Namespaced KEM identifier available to this identity. */
  readonly kemKeyId: string;
  /** Raw private KEM key bytes. */
  readonly kemSecretKey: Uint8Array;
}

/** Plaintext bytes plus their explicit media type and character encoding. */
export interface MajikEnvelopeContentInput {
  /** Plaintext bytes; string APIs encode UTF-8 before reaching this boundary. */
  readonly bytes: Uint8Array;
  /** Explicit caller-provided content type. */
  readonly contentType: string;
  /** Character/binary encoding declaration authenticated with the envelope. */
  readonly encoding: MajikEnvelopeContentEncoding;
}
