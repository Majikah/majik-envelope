import {
  DEFAULT_CBOR_MAX_DEPTH,
  decodeDeterministicCbor,
  encodeDeterministicCbor,
} from "../../core/cbor/index.js";
import type {
  CborInteger,
  DeterministicCborLimits,
  DeterministicCborValue,
} from "../../core/cbor/index.js";
import { KeyId } from "@majikah/majik-key";
import { MajikEnvelopeError } from "../../core/error.js";
import { ENCRYPTION_HANDLER_REGISTRY } from "../../core/crypto/encryption/registry.js";
import { resolveHashAlgorithm } from "../../core/crypto/hash/registry.js";
import { KEM_HANDLER_REGISTRY } from "../../core/crypto/kem/registry.js";
import { matchesByteLengthConstraint } from "../../core/crypto/registry-utils.js";
import { MJKMSG_V1_CRYPTO_SUITE_REGISTRY } from "../../core/crypto/suites/default.js";
import type { CryptoSuiteRegistry } from "../../core/crypto/suites/registry.js";
import type {
  MJKMSGV1CompressionDescriptor,
  MJKMSGV1ContentDescriptor,
  MJKMSGV1ContentEncoding,
  MJKMSGV1DistributionMode,
  MJKMSGV1Envelope,
  MJKMSGV1EncryptedPayload,
  MJKMSGV1Identity,
  MJKMSGV1Recipient,
} from "./types.js";

/** Fixed text discriminator encoded as the V1 top-level map's magic field. */
export const MJKMSG_MAGIC = "MJKMSG" as const;
/** Protocol generation value assigned to MJKMSG V1. */
export const MJKMSG_V1_PROTOCOL_VERSION = 1 as const;
/** Logical envelope schema revision assigned to the MJKMSG V1 map. */
export const MJKMSG_V1_SCHEMA_VERSION = 1 as const;
/** Maximum number of recipient entries allowed in one V1 envelope. */
export const MJKMSG_V1_MAX_RECIPIENTS = 128;
/** Maximum encoded metadata budget excluding raw encrypted content bytes. */
export const MJKMSG_V1_MAX_METADATA_BYTES = 1_048_576;
/** Maximum plaintext byte length before optional compression. */
export const MJKMSG_V1_MAX_PLAINTEXT_BYTES = 64 * 1_048_576;
/** Maximum UTF-8 byte length for each identity string field. */
export const MJKMSG_V1_MAX_IDENTITY_TEXT_BYTES = 256;
/** Maximum UTF-8 byte length of the content-type field. */
export const MJKMSG_V1_MAX_CONTENT_TYPE_BYTES = 255;
/** Maximum UTF-8 byte length for suite and algorithm identifiers. */
export const MJKMSG_V1_MAX_ALGORITHM_ID_BYTES = 128;
/** Maximum aggregate CBOR container items accepted by the V1 wire parser. */
export const MJKMSG_V1_MAX_CBOR_ITEMS = 4_096;
/** Maximum content ciphertext length, including the initial-suite AEAD tag. */
export const MJKMSG_V1_MAX_CIPHERTEXT_BYTES = MJKMSG_V1_MAX_PLAINTEXT_BYTES + 16;
/** Maximum complete deterministic-CBOR envelope size in bytes. */
export const MJKMSG_V1_MAX_ENVELOPE_BYTES =
  MJKMSG_V1_MAX_METADATA_BYTES + MJKMSG_V1_MAX_CIPHERTEXT_BYTES;

const CBOR_LIMITS: DeterministicCborLimits = Object.freeze({
  maxBytes: MJKMSG_V1_MAX_ENVELOPE_BYTES,
  maxDepth: DEFAULT_CBOR_MAX_DEPTH,
  maxItems: MJKMSG_V1_MAX_CBOR_ITEMS,
  maxByteStringBytes: MJKMSG_V1_MAX_CIPHERTEXT_BYTES,
  maxTextStringBytes: MJKMSG_V1_MAX_IDENTITY_TEXT_BYTES,
});

const utf8 = new TextEncoder();
const ENVELOPE_KEYS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] as const;
const IDENTITY_KEYS = [0, 1] as const;
const RECIPIENT_KEYS = [0, 1, 2, 3, 4, 5, 6, 7] as const;
const WRAPPER_KEYS = [0, 1, 2] as const;
const CONTENT_KEYS = [0, 1, 2] as const;
const COMPRESSION_KEYS = [0, 1] as const;
const ENCRYPTED_PAYLOAD_KEYS = [0, 1] as const;

/** Validation/encoding context for selecting the immutable protocol suite registry. */
export interface MJKMSGV1WireOptions {
  /** Suite registry used to resolve and validate the envelope's suite identifier. */
  readonly suites?: CryptoSuiteRegistry;
}

type NumericMap = ReadonlyMap<CborInteger, DeterministicCborValue>;

function fail(message: string): never {
  throw new MajikEnvelopeError(message);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertExactObjectKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
  label: string,
): void {
  const actual = Reflect.ownKeys(value);
  if (
    actual.length !== expected.length ||
    actual.some((key) => typeof key !== "string" || !expected.includes(key))
  ) {
    fail(label + " must contain exactly these fields: " + expected.join(", "));
  }

  // Never read a schema property through ordinary property access until its
  // own descriptor has been proven to be a plain data property. This prevents
  // attacker-controlled getters from running during validation.
  for (const key of expected) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      fail(label + "." + key + " must be an enumerable own data property");
    }
  }
}

function assertWellFormedText(value: string, label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        fail(label + " contains an unpaired high surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      fail(label + " contains an unpaired low surrogate");
    }
  }
}

function expectText(
  value: unknown,
  label: string,
  maximumBytes: number,
  options: { readonly nonEmpty?: boolean; readonly noOuterWhitespace?: boolean } = {},
): string {
  if (typeof value !== "string") fail(label + " must be a text string");
  assertWellFormedText(value, label);
  if (options.nonEmpty && value.length === 0) fail(label + " must not be empty");
  if (options.noOuterWhitespace && value.trim() !== value) {
    fail(label + " must not have leading or trailing whitespace");
  }
  if (options.nonEmpty && value.trim().length === 0) fail(label + " must not be blank");
  if (utf8.encode(value).byteLength > maximumBytes) {
    fail(label + " exceeds " + maximumBytes + " UTF-8 bytes");
  }
  return value;
}

function expectBytes(value: unknown, label: string): Uint8Array {
  if (!(value instanceof Uint8Array)) fail(label + " must be a Uint8Array");
  if (!(value.buffer instanceof ArrayBuffer)) {
    fail(label + " must not be backed by shared memory");
  }
  const copy = new Uint8Array(value.byteLength);
  for (let index = 0; index < value.byteLength; index += 1) {
    copy[index] = value[index]!;
  }
  return copy;
}

function expectExactBytes(value: unknown, length: number, label: string): Uint8Array {
  const bytes = expectBytes(value, label);
  if (bytes.byteLength !== length) fail(label + " must be exactly " + length + " bytes");
  return bytes;
}

function expectUnsignedNumber(value: unknown, label: string, maximum: number): number {
  let numeric: number;
  if (typeof value === "bigint") {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
      fail(label + " must be a non-negative safe integer");
    }
    numeric = Number(value);
  } else if (typeof value === "number") {
    numeric = value;
  } else {
    return fail(label + " must be an unsigned integer");
  }
  if (!Number.isSafeInteger(numeric) || numeric < 0 || numeric > maximum) {
    fail(label + " must be an unsigned integer no greater than " + maximum);
  }
  return numeric;
}

function expectRecord(value: unknown, label: string, keys: readonly string[]): Record<string, unknown> {
  if (!isPlainRecord(value)) fail(label + " must be a plain object");
  assertExactObjectKeys(value, keys, label);
  return value;
}

function expectMap(value: unknown, keys: readonly number[], label: string): NumericMap {
  if (!(value instanceof Map) || value.size !== keys.length) {
    fail(label + " must be a CBOR map with exactly " + keys.length + " entries");
  }
  for (const key of keys) {
    if (!value.has(key)) fail(label + " is missing CBOR map key " + key);
  }
  return value as NumericMap;
}

function mapValue(map: NumericMap, key: number): DeterministicCborValue {
  if (!map.has(key)) fail("Required CBOR map key is missing: " + key);
  return map.get(key)!;
}

function expectArray(value: unknown, label: string): readonly unknown[] {
  if (!Array.isArray(value)) fail(label + " must be an array");
  const length = value.length;
  if (!Number.isSafeInteger(length) || length < 1 || length > MJKMSG_V1_MAX_RECIPIENTS) {
    fail(
      label + " must contain between 1 and " + MJKMSG_V1_MAX_RECIPIENTS + " entries",
    );
  }

  const keys = Reflect.ownKeys(value);
  if (keys.length !== length + 1 || !keys.includes("length")) {
    fail(label + " must be a dense array without custom properties");
  }

  const snapshot: unknown[] = new Array(length);
  for (let index = 0; index < length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      fail(label + " must not contain sparse or accessor-backed entries");
    }
    snapshot[index] = descriptor.value;
  }
  return snapshot;
}

function compareUtf8(left: string, right: string): number {
  const a = utf8.encode(left);
  const b = utf8.encode(right);
  const length = Math.min(a.byteLength, b.byteLength);
  for (let index = 0; index < length; index += 1) {
    if (a[index] !== b[index]) return a[index]! < b[index]! ? -1 : 1;
  }
  return a.byteLength < b.byteLength ? -1 : a.byteLength > b.byteLength ? 1 : 0;
}

function normalizeIdentity(value: unknown, label: string): MJKMSGV1Identity {
  const input = expectRecord(value, label, ["identityFingerprint", "identityPublicKey"]);
  return Object.freeze({
    identityFingerprint: expectText(
      input.identityFingerprint,
      label + ".identityFingerprint",
      MJKMSG_V1_MAX_IDENTITY_TEXT_BYTES,
      { nonEmpty: true, noOuterWhitespace: true },
    ),
    identityPublicKey: expectText(
      input.identityPublicKey,
      label + ".identityPublicKey",
      MJKMSG_V1_MAX_IDENTITY_TEXT_BYTES,
      { nonEmpty: true, noOuterWhitespace: true },
    ),
  });
}

function normalizeCompression(
  value: unknown,
  suite: ReturnType<CryptoSuiteRegistry["require"]>,
): MJKMSGV1CompressionDescriptor | null {
  if (value === null) return null;
  const input = expectRecord(value, "content.compression", ["algorithm", "uncompressedLength"]);
  const algorithm = expectText(
    input.algorithm,
    "content.compression.algorithm",
    MJKMSG_V1_MAX_ALGORITHM_ID_BYTES,
    { nonEmpty: true, noOuterWhitespace: true },
  );
  if (!suite.compressionAlgorithms.includes(algorithm as never)) {
    fail("Compression algorithm is not permitted by the selected suite: " + algorithm);
  }
  const uncompressedLength = expectUnsignedNumber(
    input.uncompressedLength,
    "content.compression.uncompressedLength",
    MJKMSG_V1_MAX_PLAINTEXT_BYTES,
  );
  return Object.freeze({
    algorithm: algorithm as MJKMSGV1CompressionDescriptor["algorithm"],
    uncompressedLength,
  });
}

function normalizeContent(
  value: unknown,
  suite: ReturnType<CryptoSuiteRegistry["require"]>,
): MJKMSGV1ContentDescriptor {
  const input = expectRecord(value, "content", ["contentType", "contentEncoding", "compression"]);
  const contentType = expectText(
    input.contentType,
    "content.contentType",
    MJKMSG_V1_MAX_CONTENT_TYPE_BYTES,
    { nonEmpty: true, noOuterWhitespace: true },
  );
  const encoding = input.contentEncoding;
  if (encoding !== "opaque" && encoding !== "utf-8") {
    fail("content.contentEncoding must be opaque or utf-8");
  }
  return Object.freeze({
    contentType,
    contentEncoding: encoding as MJKMSGV1ContentEncoding,
    compression: normalizeCompression(input.compression, suite),
  });
}

function normalizeRecipient(
  value: unknown,
  suite: ReturnType<CryptoSuiteRegistry["require"]>,
): MJKMSGV1Recipient {
  const input = expectRecord(value, "recipient", [
    "identityFingerprint",
    "identityPublicKey",
    "kemKeyId",
    "kemKeyFingerprint",
    "encapsulation",
    "wrapping",
    "keyAgreementPublicKey",
    "keyAgreementEphemeralPublicKey",
  ]);
  const identity = normalizeIdentity({
    identityFingerprint: input.identityFingerprint,
    identityPublicKey: input.identityPublicKey,
  }, "recipient");
  if (input.kemKeyId !== suite.kemKeyId) {
    fail("Recipient KEM KeyId does not match the selected suite");
  }
  const kem = KEM_HANDLER_REGISTRY.get(suite.kemKeyId);
  if (!kem) fail("Selected suite KEM handler is unavailable");
  const hash = resolveHashAlgorithm(suite.hash);
  const kemKeyFingerprint = expectExactBytes(
    input.kemKeyFingerprint,
    hash.digestLengthBytes,
    "recipient.kemKeyFingerprint",
  );
  const encapsulation = expectBytes(input.encapsulation, "recipient.encapsulation");
  if (!matchesByteLengthConstraint(encapsulation.byteLength, kem.sizes.encapsulation)) {
    fail("recipient.encapsulation has an invalid length for " + suite.kemKeyId);
  }

  if (suite.keyAgreementKeyId !== KeyId.X25519) {
    fail("Selected suite key-agreement algorithm is unsupported");
  }
  const keyAgreementPublicKey = expectExactBytes(
    input.keyAgreementPublicKey,
    32,
    "recipient.keyAgreementPublicKey",
  );
  const keyAgreementEphemeralPublicKey = expectExactBytes(
    input.keyAgreementEphemeralPublicKey,
    32,
    "recipient.keyAgreementEphemeralPublicKey",
  );

  const wrapper = expectRecord(input.wrapping, "recipient.wrapping", [
    "algorithm",
    "nonce",
    "ciphertext",
  ]);
  if (wrapper.algorithm !== suite.encryption) {
    fail("Recipient wrapping AEAD does not match the selected suite");
  }
  const aead = ENCRYPTION_HANDLER_REGISTRY.get(suite.encryption);
  if (!aead) fail("Selected suite AEAD handler is unavailable");
  const nonce = expectExactBytes(wrapper.nonce, aead.sizes.nonce, "recipient.wrapping.nonce");
  if (typeof aead.sizes.key !== "number") {
    fail("Selected suite AEAD must expose an exact CEK size");
  }
  const wrappedCek = expectBytes(wrapper.ciphertext, "recipient.wrapping.ciphertext");
  if (wrappedCek.byteLength !== aead.sizes.key + aead.sizes.tag) {
    fail("recipient.wrapping.ciphertext must contain exactly one CEK and one authentication tag");
  }

  return Object.freeze({
    ...identity,
    kemKeyId: suite.kemKeyId,
    kemKeyFingerprint,
    encapsulation,
    keyAgreementPublicKey,
    keyAgreementEphemeralPublicKey,
    wrapping: Object.freeze({
      algorithm: suite.encryption,
      nonce,
      ciphertext: wrappedCek,
    }),
  });
}

function normalizeEncryptedPayload(
  value: unknown,
  suite: ReturnType<CryptoSuiteRegistry["require"]>,
): MJKMSGV1EncryptedPayload {
  const input = expectRecord(value, "encryptedPayload", ["nonce", "ciphertext"]);
  const aead = ENCRYPTION_HANDLER_REGISTRY.get(suite.encryption);
  if (!aead) fail("Selected suite AEAD handler is unavailable");
  const nonce = expectExactBytes(input.nonce, aead.sizes.nonce, "encryptedPayload.nonce");
  const ciphertext = expectBytes(input.ciphertext, "encryptedPayload.ciphertext");
  if (ciphertext.byteLength < aead.sizes.tag) {
    fail("encryptedPayload.ciphertext must include the complete AEAD authentication tag");
  }
  if (ciphertext.byteLength > MJKMSG_V1_MAX_PLAINTEXT_BYTES + aead.sizes.tag) {
    fail("encryptedPayload.ciphertext exceeds the V1 content limit");
  }
  if (ciphertext.byteLength - aead.sizes.tag > MJKMSG_V1_MAX_PLAINTEXT_BYTES) {
    fail("encryptedPayload plaintext exceeds the V1 content limit");
  }
  return Object.freeze({ nonce, ciphertext });
}

function normalizeEnvelope(
  value: unknown,
  options: { readonly sortRecipients: boolean; readonly suites: CryptoSuiteRegistry },
): MJKMSGV1Envelope {
  const input = expectRecord(value, "MJKMSG V1 envelope", [
    "magic",
    "protocolVersion",
    "schemaVersion",
    "envelopeId",
    "distributionMode",
    "suiteId",
    "sender",
    "recipients",
    "content",
    "encryptedPayload",
  ]);
  if (input.magic !== MJKMSG_MAGIC) fail("Invalid MJKMSG magic value");
  if (input.protocolVersion !== MJKMSG_V1_PROTOCOL_VERSION) {
    fail("Unsupported MJKMSG protocol version");
  }
  if (input.schemaVersion !== MJKMSG_V1_SCHEMA_VERSION) {
    fail("Unsupported MJKMSG V1 schema version");
  }
  const envelopeId = expectExactBytes(input.envelopeId, 16, "envelopeId");
  const distributionMode = input.distributionMode;
  if (distributionMode !== "shared" && distributionMode !== "per-recipient") {
    fail("distributionMode must be shared or per-recipient");
  }
  const suiteId = expectText(
    input.suiteId,
    "suiteId",
    MJKMSG_V1_MAX_ALGORITHM_ID_BYTES,
    { nonEmpty: true, noOuterWhitespace: true },
  );
  const suite = options.suites.require(suiteId);
  if (suite.protocolVersion !== MJKMSG_V1_PROTOCOL_VERSION) {
    fail("The selected suite is not approved for MJKMSG V1");
  }
  const sender = input.sender === null ? null : normalizeIdentity(input.sender, "sender");
  const rawRecipients = expectArray(input.recipients, "recipients");
  if (rawRecipients.length === 0 || rawRecipients.length > MJKMSG_V1_MAX_RECIPIENTS) {
    fail("recipients must contain between 1 and " + MJKMSG_V1_MAX_RECIPIENTS + " entries");
  }
  const recipients = rawRecipients.map((recipient) => normalizeRecipient(recipient, suite));
  const seen = new Set<string>();
  for (const recipient of recipients) {
    if (seen.has(recipient.identityFingerprint)) {
      fail("Duplicate recipient identity fingerprint");
    }
    seen.add(recipient.identityFingerprint);
  }
  if (options.sortRecipients) {
    recipients.sort((left, right) =>
      compareUtf8(left.identityFingerprint, right.identityFingerprint),
    );
  } else {
    for (let index = 1; index < recipients.length; index += 1) {
      if (compareUtf8(recipients[index - 1]!.identityFingerprint, recipients[index]!.identityFingerprint) >= 0) {
        fail("Recipient entries must be unique and sorted by UTF-8 identityFingerprint bytes");
      }
    }
  }
  if (distributionMode === "per-recipient" && recipients.length !== 1) {
    fail("per-recipient distribution envelopes must contain exactly one recipient");
  }

  const content = normalizeContent(input.content, suite);
  const encryptedPayload = normalizeEncryptedPayload(input.encryptedPayload, suite);
  return Object.freeze({
    magic: MJKMSG_MAGIC,
    protocolVersion: MJKMSG_V1_PROTOCOL_VERSION,
    schemaVersion: MJKMSG_V1_SCHEMA_VERSION,
    envelopeId,
    distributionMode: distributionMode as MJKMSGV1DistributionMode,
    suiteId: suite.id,
    sender,
    recipients: Object.freeze(recipients),
    content,
    encryptedPayload,
  });
}

function cborMap(
  entries: readonly (readonly [number, DeterministicCborValue])[],
): ReadonlyMap<CborInteger, DeterministicCborValue> {
  return new Map<number, DeterministicCborValue>(entries);
}

/** Convert a normalized identity to its closed integer-keyed CBOR map. */
export function toMJKMSGV1IdentityCBORValue(
  identity: MJKMSGV1Identity | null,
): DeterministicCborValue {
  if (identity === null) return null;
  return cborMap([
    [0, identity.identityFingerprint],
    [1, identity.identityPublicKey],
  ]);
}

/** Convert a validated recipient and wrapper into its closed CBOR map. */
export function toMJKMSGV1RecipientCBORValue(
  recipient: MJKMSGV1Recipient,
): DeterministicCborValue {
  return cborMap([
    [0, recipient.identityFingerprint],
    [1, recipient.identityPublicKey],
    [2, recipient.kemKeyId],
    [3, recipient.kemKeyFingerprint],
    [4, recipient.encapsulation],
    [5, cborMap([
      [0, recipient.wrapping.algorithm],
      [1, recipient.wrapping.nonce],
      [2, recipient.wrapping.ciphertext],
    ])],
    [6, recipient.keyAgreementPublicKey],
    [7, recipient.keyAgreementEphemeralPublicKey],
  ]);
}

/** Convert the authenticated content descriptor into its V1 CBOR map. */
export function toMJKMSGV1ContentCBORValue(
  content: MJKMSGV1ContentDescriptor,
): DeterministicCborValue {
  return cborMap([
    [0, content.contentType],
    [1, content.contentEncoding === "opaque" ? 0 : 1],
    [2, content.compression === null
      ? null
      : cborMap([
          [0, content.compression.algorithm],
          [1, content.compression.uncompressedLength],
        ])],
  ]);
}

function toEncryptedPayloadCBORValue(payload: MJKMSGV1EncryptedPayload): DeterministicCborValue {
  return cborMap([
    [0, payload.nonce],
    [1, payload.ciphertext],
  ]);
}

function toEnvelopeCBORValue(envelope: MJKMSGV1Envelope): DeterministicCborValue {
  return cborMap([
    [0, envelope.magic],
    [1, envelope.protocolVersion],
    [2, envelope.schemaVersion],
    [3, envelope.envelopeId],
    [4, envelope.distributionMode === "shared" ? 0 : 1],
    [5, envelope.suiteId],
    [6, toMJKMSGV1IdentityCBORValue(envelope.sender)],
    [7, envelope.recipients.map(toMJKMSGV1RecipientCBORValue)],
    [8, toMJKMSGV1ContentCBORValue(envelope.content)],
    [9, toEncryptedPayloadCBORValue(envelope.encryptedPayload)],
  ]);
}

function decodeIdentityMap(value: unknown, label: string): MJKMSGV1Identity {
  const map = expectMap(value, IDENTITY_KEYS, label);
  return {
    identityFingerprint: mapValue(map, 0) as string,
    identityPublicKey: mapValue(map, 1) as string,
  };
}

function decodeRecipientMap(value: unknown): Record<string, unknown> {
  const map = expectMap(value, RECIPIENT_KEYS, "recipient");
  const wrapping = expectMap(mapValue(map, 5), WRAPPER_KEYS, "recipient.wrapping");
  return {
    identityFingerprint: mapValue(map, 0),
    identityPublicKey: mapValue(map, 1),
    kemKeyId: mapValue(map, 2),
    kemKeyFingerprint: mapValue(map, 3),
    encapsulation: mapValue(map, 4),
    wrapping: {
      algorithm: mapValue(wrapping, 0),
      nonce: mapValue(wrapping, 1),
      ciphertext: mapValue(wrapping, 2),
    },
    keyAgreementPublicKey: mapValue(map, 6),
    keyAgreementEphemeralPublicKey: mapValue(map, 7),
  };
}

function decodeContentMap(value: unknown): Record<string, unknown> {
  const map = expectMap(value, CONTENT_KEYS, "content");
  const encoding = expectUnsignedNumber(mapValue(map, 1), "content.contentEncoding", 1);
  let compression: Record<string, unknown> | null = null;
  const rawCompression = mapValue(map, 2);
  if (rawCompression !== null) {
    const parsed = expectMap(rawCompression, COMPRESSION_KEYS, "content.compression");
    compression = {
      algorithm: mapValue(parsed, 0),
      uncompressedLength: mapValue(parsed, 1),
    };
  }
  return {
    contentType: mapValue(map, 0),
    contentEncoding: encoding === 0 ? "opaque" : "utf-8",
    compression,
  };
}

function decodeEncryptedPayloadMap(value: unknown): Record<string, unknown> {
  const map = expectMap(value, ENCRYPTED_PAYLOAD_KEYS, "encryptedPayload");
  return {
    nonce: mapValue(map, 0),
    ciphertext: mapValue(map, 1),
  };
}

function decodeEnvelopeMap(value: unknown): Record<string, unknown> {
  const map = expectMap(value, ENVELOPE_KEYS, "MJKMSG V1 envelope");
  const mode = expectUnsignedNumber(mapValue(map, 4), "distributionMode", 1);
  const rawSender = mapValue(map, 6);
  const sender = rawSender === null
    ? null
    : decodeIdentityMap(rawSender, "sender");
  const recipientsValue = expectArray(mapValue(map, 7), "recipients");
  if (recipientsValue.length === 0 || recipientsValue.length > MJKMSG_V1_MAX_RECIPIENTS) {
    fail("recipients must contain between 1 and " + MJKMSG_V1_MAX_RECIPIENTS + " entries");
  }
  const recipients = recipientsValue.map(decodeRecipientMap);
  return {
    magic: mapValue(map, 0),
    protocolVersion: mapValue(map, 1),
    schemaVersion: mapValue(map, 2),
    envelopeId: mapValue(map, 3),
    distributionMode: mode === 0 ? "shared" : "per-recipient",
    suiteId: mapValue(map, 5),
    sender,
    recipients,
    content: decodeContentMap(mapValue(map, 8)),
    encryptedPayload: decodeEncryptedPayloadMap(mapValue(map, 9)),
  };
}

function assertMetadataLimit(encodedLength: number, ciphertextLength: number): void {
  const metadataBytes = encodedLength - ciphertextLength;
  if (metadataBytes < 0 || metadataBytes > MJKMSG_V1_MAX_METADATA_BYTES) {
    fail("MJKMSG V1 encoded metadata exceeds the 1 MiB limit");
  }
}

/** Validate and defensively copy an in-memory logical MJKMSG V1 envelope. */
export function validateMJKMSGV1Envelope(
  input: unknown,
  options: MJKMSGV1WireOptions = {},
): MJKMSGV1Envelope {
  return normalizeEnvelope(input, {
    sortRecipients: false,
    suites: options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
  });
}

/** Encode one validated MJKMSG V1 envelope as its canonical deterministic-CBOR bytes. */
export function encodeMJKMSGV1Envelope(
  input: unknown,
  options: MJKMSGV1WireOptions = {},
): Uint8Array {
  const envelope = normalizeEnvelope(input, {
    sortRecipients: true,
    suites: options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
  });
  const encoded = encodeDeterministicCbor(toEnvelopeCBORValue(envelope), CBOR_LIMITS);
  assertMetadataLimit(encoded.byteLength, envelope.encryptedPayload.ciphertext.byteLength);
  return encoded;
}

/** Decode exactly one closed-schema MJKMSG V1 deterministic-CBOR envelope. */
export function decodeMJKMSGV1Envelope(
  bytes: Uint8Array,
  options: MJKMSGV1WireOptions = {},
): MJKMSGV1Envelope {
  if (!(bytes instanceof Uint8Array)) fail("MJKMSG V1 input must be a Uint8Array");
  const value = decodeDeterministicCbor(bytes, CBOR_LIMITS);

  // Check the top-level size budget while decoded byte strings are still
  // views into the caller's input. This avoids cloning a large ciphertext
  // before validating the metadata ceiling.
  const top = expectMap(value, ENVELOPE_KEYS, "MJKMSG V1 envelope");
  const payload = expectMap(mapValue(top, 9), ENCRYPTED_PAYLOAD_KEYS, "encryptedPayload");
  const rawCiphertext = mapValue(payload, 1);
  if (!(rawCiphertext instanceof Uint8Array)) {
    fail("encryptedPayload.ciphertext must be a CBOR byte string");
  }
  assertMetadataLimit(bytes.byteLength, rawCiphertext.byteLength);

  const envelope = normalizeEnvelope(decodeEnvelopeMap(value), {
    sortRecipients: false,
    suites: options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
  });
  return envelope;
}
