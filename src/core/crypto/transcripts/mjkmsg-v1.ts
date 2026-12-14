import type { KeyId } from "@majikah/majik-key";
import {
  encodeDeterministicCbor,
} from "../../cbor/index.js";
import type { CborInteger, DeterministicCborValue } from "../../cbor/index.js";
import { KEM_HANDLER_REGISTRY } from "../kem/registry.js";
import { matchesByteLengthConstraint } from "../registry-utils.js";
import { resolveHashAlgorithm } from "../hash/registry.js";
import {
  MJKMSG_V1_DEFAULT_SUITE,
  MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
} from "../suites/index.js";
import type { CryptoSuiteRegistry } from "../suites/registry.js";
import {
  toMJKMSGV1ContentCBORValue,
  toMJKMSGV1IdentityCBORValue,
  toMJKMSGV1RecipientCBORValue,
  validateMJKMSGV1Envelope,
} from "../../../protocol/v1/wire.js";
import type { MJKMSGV1Envelope, MJKMSGV1Recipient } from "../../../protocol/v1/types.js";
import type { MJKMSGV1WireOptions } from "../../../protocol/v1/wire.js";

/** Domain-separation labels used by the MJKMSG V1 transcript encoders. */
export const MJKMSG_V1_TRANSCRIPT_DOMAIN = Object.freeze({
  KEM_PUBLIC_KEY_FINGERPRINT: "MajikEnvelope/MJKMSG/V1/kem-public-key-fingerprint",
  RECIPIENT_WRAP_KEY: "MajikEnvelope/MJKMSG/V1/recipient-wrap-key",
  RECIPIENT_WRAP_AAD: "MajikEnvelope/MJKMSG/V1/recipient-wrap-aad",
  CONTENT_AAD: "MajikEnvelope/MJKMSG/V1/content-aad",
} as const);

/** Suite registry context for deriving a recipient KEM public-key fingerprint. */
export interface MJKMSGV1KemFingerprintOptions {
  readonly publicKey: Uint8Array;
  readonly keyId: KeyId;
  readonly suiteId?: string;
  readonly suites?: CryptoSuiteRegistry;
}

/** Suite-registry options for constructing or verifying a V1 transcript. */
export interface MJKMSGV1TranscriptOptions extends MJKMSGV1WireOptions {}

const TRANSCRIPT_LIMITS = Object.freeze({
  maxBytes: 1_048_576,
  maxDepth: 4,
  maxItems: 4_096,
  maxByteStringBytes: 67_108_880,
  maxTextStringBytes: 256,
});

function map(
  entries: readonly (readonly [number, DeterministicCborValue])[],
): ReadonlyMap<CborInteger, DeterministicCborValue> {
  return new Map<number, DeterministicCborValue>(entries);
}

function encodeTranscript(value: DeterministicCborValue): Uint8Array {
  return encodeDeterministicCbor(value, TRANSCRIPT_LIMITS);
}

function getEnvelope(
  input: unknown,
  options: MJKMSGV1TranscriptOptions,
): MJKMSGV1Envelope {
  return validateMJKMSGV1Envelope(input, options);
}

function findRecipient(
  envelope: MJKMSGV1Envelope,
  identityFingerprint: string,
): MJKMSGV1Recipient {
  if (typeof identityFingerprint !== "string" || identityFingerprint.length === 0) {
    throw new TypeError("Recipient identityFingerprint must be a non-empty string");
  }
  const recipient = envelope.recipients.find(
    (entry) => entry.identityFingerprint === identityFingerprint,
  );
  if (!recipient) {
    throw new TypeError("Recipient is not present in the validated MJKMSG V1 envelope");
  }
  return recipient;
}

/**
 * Encode the domain-separated input whose digest is the recipient's KEM
 * public-key fingerprint. Public-key bytes are validated by the selected
 * Majik Key KEM handler before hashing.
 */
export function encodeMJKMSGV1KemPublicKeyFingerprintInput(
  publicKey: Uint8Array,
  keyId: KeyId,
): Uint8Array {
  if (!(publicKey instanceof Uint8Array)) {
    throw new TypeError("KEM public key must be a Uint8Array");
  }
  const kem = KEM_HANDLER_REGISTRY.get(keyId);
  if (!kem) throw new TypeError("Unsupported MJKMSG V1 KEM KeyId: " + String(keyId));
  if (!matchesByteLengthConstraint(publicKey.byteLength, kem.sizes.publicKey)) {
    throw new TypeError("KEM public key has an invalid length for " + keyId);
  }
  return encodeTranscript(map([
    [0, MJKMSG_V1_TRANSCRIPT_DOMAIN.KEM_PUBLIC_KEY_FINGERPRINT],
    [1, keyId],
    [2, Uint8Array.from(publicKey)],
  ]));
}

/** Compute a suite-hash fingerprint of the exact KEM public key. */
export function computeMJKMSGV1KemPublicKeyFingerprint(
  options: MJKMSGV1KemFingerprintOptions,
): Uint8Array {
  if (!options || typeof options !== "object") {
    throw new TypeError("KEM fingerprint options are required");
  }
  const suites = options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY;
  const suite = suites.require(options.suiteId ?? MJKMSG_V1_DEFAULT_SUITE.id);
  if (options.keyId !== suite.kemKeyId) {
    throw new TypeError("KEM KeyId does not match the selected MJKMSG V1 suite");
  }
  const input = encodeMJKMSGV1KemPublicKeyFingerprintInput(
    options.publicKey,
    options.keyId,
  );
  return resolveHashAlgorithm(suite.hash).digest(input);
}

/** Deterministic CBOR HKDF info for one recipient CEK wrapping key. */
export function encodeMJKMSGV1RecipientWrapKeyInfo(
  input: unknown,
  recipientIdentityFingerprint: string,
  options: MJKMSGV1TranscriptOptions = {},
): Uint8Array {
  const envelope = getEnvelope(input, options);
  const recipient = findRecipient(envelope, recipientIdentityFingerprint);
  const suite = (options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY).require(envelope.suiteId);
  return encodeTranscript(map([
    [0, MJKMSG_V1_TRANSCRIPT_DOMAIN.RECIPIENT_WRAP_KEY],
    [1, 1],
    [2, envelope.suiteId],
    [3, envelope.envelopeId],
    [4, recipient.identityFingerprint],
    [5, recipient.kemKeyId],
    [6, recipient.kemKeyFingerprint],
    [7, recipient.encapsulation],
    [8, suite.keyAgreementKeyId],
    [9, recipient.keyAgreementPublicKey],
    [10, recipient.keyAgreementEphemeralPublicKey],
  ]));
}

/** Deterministic CBOR AAD for a single recipient CEK wrapper. */
export function encodeMJKMSGV1RecipientWrapAAD(
  input: unknown,
  recipientIdentityFingerprint: string,
  options: MJKMSGV1TranscriptOptions = {},
): Uint8Array {
  const envelope = getEnvelope(input, options);
  const recipient = findRecipient(envelope, recipientIdentityFingerprint);
  const suite = (options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY).require(envelope.suiteId);
  return encodeTranscript(map([
    [0, MJKMSG_V1_TRANSCRIPT_DOMAIN.RECIPIENT_WRAP_AAD],
    [1, envelope.magic],
    [2, envelope.protocolVersion],
    [3, envelope.schemaVersion],
    [4, envelope.envelopeId],
    [5, envelope.distributionMode === "shared" ? 0 : 1],
    [6, envelope.suiteId],
    [7, toMJKMSGV1IdentityCBORValue(envelope.sender)],
    [8, toMJKMSGV1ContentCBORValue(envelope.content)],
    [9, recipient.identityFingerprint],
    [10, recipient.identityPublicKey],
    [11, recipient.kemKeyId],
    [12, recipient.kemKeyFingerprint],
    [13, recipient.encapsulation],
    [14, suite.keyAgreementKeyId],
    [15, recipient.keyAgreementPublicKey],
    [16, recipient.keyAgreementEphemeralPublicKey],
  ]));
}

/** Deterministic CBOR AAD binding the content to the complete recipient set. */
export function encodeMJKMSGV1ContentAAD(
  input: unknown,
  options: MJKMSGV1TranscriptOptions = {},
): Uint8Array {
  const envelope = getEnvelope(input, options);
  return encodeTranscript(map([
    [0, MJKMSG_V1_TRANSCRIPT_DOMAIN.CONTENT_AAD],
    [1, envelope.magic],
    [2, envelope.protocolVersion],
    [3, envelope.schemaVersion],
    [4, envelope.envelopeId],
    [5, envelope.distributionMode === "shared" ? 0 : 1],
    [6, envelope.suiteId],
    [7, toMJKMSGV1IdentityCBORValue(envelope.sender)],
    [8, envelope.recipients.map(toMJKMSGV1RecipientCBORValue)],
    [9, toMJKMSGV1ContentCBORValue(envelope.content)],
  ]));
}
