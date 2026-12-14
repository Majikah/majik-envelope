/**
 * Legacy JSON payload types for the pre-MJKMSG V1 Majik Envelope V3 format.
 * These types are isolated from the new protocol-neutral core types.
 */

export type MajikKeyFingerprint = string;

/** Historical single-recipient V3 encrypted payload structure. */
export interface SinglePayload {
  iv: string;
  ciphertext: string;
  mlKemCipherText: string;
}

/** Historical V3 recipient encapsulation and XOR-wrapped CEK record. */
export interface GroupKey {
  fingerprint: MajikKeyFingerprint;
  mlKemCipherText: string;
  encryptedAesKey: string;
}

/** Historical V3 shared ciphertext plus per-recipient wrapped-key entries. */
export interface GroupPayload {
  iv: string;
  ciphertext: string;
  keys: GroupKey[];
}

/** Union of the historical V3 single-recipient and group payload shapes. */
export type EnvelopePayload = SinglePayload | GroupPayload;

/** Type guard for the historical V3 single-recipient payload shape. */
export function isSinglePayload(payload: EnvelopePayload): payload is SinglePayload {
  return "mlKemCipherText" in payload && !("keys" in payload);
}

/** Type guard for the historical V3 multi-recipient payload shape. */
export function isGroupPayload(payload: EnvelopePayload): payload is GroupPayload {
  return "keys" in payload && Array.isArray((payload as GroupPayload).keys);
}

/** Historical JSON cache shape; plaintext is a deprecated untrusted cache field. */
export interface MajikEnvelopeJSON {
  version: 3;
  fingerprint: MajikKeyFingerprint;
  payload: EnvelopePayload;
  /** Legacy cache field; never carried into the new V1 CBOR representation. */
  plaintext?: string;
}
