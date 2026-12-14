/**
 * Legacy JSON payload types for the pre-MJKMSG V1 Majik Envelope V3 format.
 * These types are isolated from the new protocol-neutral core types.
 */

export type MajikKeyFingerprint = string;

export interface SinglePayload {
  iv: string;
  ciphertext: string;
  mlKemCipherText: string;
}

export interface GroupKey {
  fingerprint: MajikKeyFingerprint;
  mlKemCipherText: string;
  encryptedAesKey: string;
}

export interface GroupPayload {
  iv: string;
  ciphertext: string;
  keys: GroupKey[];
}

export type EnvelopePayload = SinglePayload | GroupPayload;

export function isSinglePayload(payload: EnvelopePayload): payload is SinglePayload {
  return "mlKemCipherText" in payload && !("keys" in payload);
}

export function isGroupPayload(payload: EnvelopePayload): payload is GroupPayload {
  return "keys" in payload && Array.isArray((payload as GroupPayload).keys);
}

export interface MajikEnvelopeJSON {
  version: 3;
  fingerprint: MajikKeyFingerprint;
  payload: EnvelopePayload;
  /** Legacy cache field; never carried into the new V1 CBOR representation. */
  plaintext?: string;
}
