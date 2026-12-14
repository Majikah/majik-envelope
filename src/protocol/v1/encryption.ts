import {
  generateEd25519Keypair,
  generateRandomBytes,
  KeyId,
  x25519SharedSecret,
} from "@majikah/majik-key";
import { MajikEnvelopeError } from "../../core/error.js";
import { COMPRESSION_CODEC_REGISTRY } from "../../core/crypto/compression/registry.js";
import type { CompressionAlgorithmId } from "../../core/crypto/compression/handler.js";
import { ENCRYPTION_HANDLER_REGISTRY } from "../../core/crypto/encryption/registry.js";
import type { EncryptionHandler } from "../../core/crypto/encryption/handler.js";
import { KEY_DERIVATION_HANDLER_REGISTRY } from "../../core/crypto/kdf/registry.js";
import type { KeyDerivationHandler } from "../../core/crypto/kdf/handler.js";
import { KEM_HANDLER_REGISTRY } from "../../core/crypto/kem/registry.js";
import type { KEMHandler } from "../../core/crypto/kem/handler.js";
import { secureFillMany } from "../../core/crypto/zeroize.js";
import { matchesByteLengthConstraint } from "../../core/crypto/registry-utils.js";
import {
  MJKMSG_V1_DEFAULT_SUITE,
  MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
  getMJKMSGV1SuiteForKem,
} from "../../core/crypto/suites/index.js";
import type { CryptoSuiteRegistry } from "../../core/crypto/suites/registry.js";
import {
  computeMJKMSGV1KemPublicKeyFingerprint,
  encodeMJKMSGV1ContentAAD,
  encodeMJKMSGV1RecipientWrapAAD,
  encodeMJKMSGV1RecipientWrapKeyInfo,
} from "../../core/crypto/transcripts/index.js";
import {
  decodeMJKMSGV1Envelope,
  encodeMJKMSGV1Envelope,
  MJKMSG_MAGIC,
  MJKMSG_V1_MAX_PLAINTEXT_BYTES,
  MJKMSG_V1_MAX_ENVELOPE_BYTES,
  validateMJKMSGV1Envelope,
} from "./wire.js";
import type {
  MJKMSGV1ContentDescriptor,
  MJKMSGV1ContentEncoding,
  MJKMSGV1DistributionMode,
  MJKMSGV1Envelope,
  MJKMSGV1Identity,
  MJKMSGV1Recipient,
} from "./types.js";

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

/** Public identity, selected KEM key, and X25519 key accepted for V1 encryption. */
export interface MJKMSGV1RecipientPublicKey extends MJKMSGV1Identity {
  /** Raw public key bytes for the selected ML-KEM algorithm. */
  readonly kemPublicKey: Uint8Array;
  /** Raw X25519 account public key; V1 combines it with the selected ML-KEM secret. */
  readonly keyAgreementPublicKey: Uint8Array;
}

/**
 * Public recipient fields plus matching local KEM and X25519 secret material.
 * All secret key bytes must come from the same unlocked Majik Key account.
 */
export interface MJKMSGV1RecipientPrivateKey extends MJKMSGV1RecipientPublicKey {
  /** Raw private key bytes for the selected KEM. */
  readonly kemSecretKey: Uint8Array;
  /** Raw X25519 private key bytes; supplied only from an unlocked local account. */
  readonly keyAgreementSecretKey: Uint8Array;
}

/** Explicit suite-authorized compression settings for V1 encryption. */
export interface MJKMSGV1CompressionOptions {
  /** Suite-authorized codec identifier; defaults to the registered Zstandard codec. */
  readonly algorithm?: CompressionAlgorithmId;
  /** Optional codec-specific compression level. */
  readonly level?: number;
}

/** Complete input contract for shared or per-recipient MJKMSG V1 encryption. */
export interface MJKMSGV1EncryptOptions {
  /** One to 128 distinct recipient identities, each with its matching KEM public key. */
  readonly recipients: readonly MJKMSGV1RecipientPublicKey[];
  /** Plaintext bytes; the V1 hard maximum is 64 MiB before compression. */
  readonly plaintext: Uint8Array;
  /** Optional sender identity metadata; not a signature and not implicitly a recipient. */
  readonly sender?: MJKMSGV1Identity | null;
  /** Explicit media type; defaults to application/octet-stream. */
  readonly contentType?: string;
  /** Explicit interpretation of plaintext bytes; defaults to opaque. */
  readonly contentEncoding?: MJKMSGV1ContentEncoding;
  /** Compression is opt-in. It is kept only when it reduces payload size. */
  readonly compression?: false | MJKMSGV1CompressionOptions;
  /** Optional Majik Key KEM ID; defaults to ML-KEM-768. Selects the matching approved V1 profile. */
  readonly kemKeyId?: KeyId;
  /** Optional immutable V1 suite identifier for advanced callers; must agree with kemKeyId when both are set. */
  readonly suiteId?: string;
  /** Optional immutable registry for controlled testing or application profiles. */
  /** Optional immutable suite registry; defaults to the built-in approved V1 registry. */
  readonly suites?: CryptoSuiteRegistry;
}

/** Input contract for authenticated MJKMSG V1 recipient decryption. */
export interface MJKMSGV1DecryptOptions {
  /** Parsed logical envelope or canonical native V1 bytes. */
  readonly envelope: MJKMSGV1Envelope | Uint8Array;
  /** Matching recipient identity and local secret KEM key material. */
  readonly recipient: MJKMSGV1RecipientPrivateKey;
  readonly suites?: CryptoSuiteRegistry;
}

interface PreparedContent {
  readonly bytes: Uint8Array;
  readonly descriptor: MJKMSGV1ContentDescriptor;
  readonly ownedCompressedBytes: boolean;
}

interface NormalizedRecipient extends MJKMSGV1RecipientPublicKey {
  readonly kemKeyFingerprint: Uint8Array;
}

interface EncapsulatedRecipient extends NormalizedRecipient {
  readonly encapsulation: Uint8Array;
  readonly sharedSecret: Uint8Array;
  readonly keyAgreementEphemeralPublicKey: Uint8Array;
  readonly keyAgreementSharedSecret: Uint8Array;
}

function fail(message: string, cause?: unknown): never {
  throw new MajikEnvelopeError(message, cause);
}

function assertWellFormedText(value: string, label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new TypeError(label + " contains an unpaired high surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new TypeError(label + " contains an unpaired low surrogate");
    }
  }
}

function normalizeText(
  value: unknown,
  label: string,
  maxBytes: number,
  nonEmpty = true,
): string {
  if (typeof value !== "string") throw new TypeError(label + " must be a string");
  if (value.length > maxBytes) {
    throw new RangeError(label + " exceeds " + maxBytes + " UTF-8 bytes");
  }
  assertWellFormedText(value, label);
  if (nonEmpty && value.trim().length === 0) throw new TypeError(label + " must not be blank");
  if (value.trim() !== value) throw new TypeError(label + " must not have leading or trailing whitespace");
  if (UTF8_ENCODER.encode(value).byteLength > maxBytes) {
    throw new RangeError(label + " exceeds " + maxBytes + " UTF-8 bytes");
  }
  return value;
}

function snapshotDataRecord(
  value: unknown,
  label: string,
  requiredKeys: readonly string[],
  optionalKeys: readonly string[] = [],
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(label + " must be a plain object");
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(label + " must not use a custom prototype");
  }

  const allowed = new Set([...requiredKeys, ...optionalKeys]);
  const ownKeys = Reflect.ownKeys(value);
  if (
    ownKeys.length < requiredKeys.length ||
    ownKeys.some((key) => typeof key !== "string" || !allowed.has(key))
  ) {
    throw new TypeError(label + " contains missing or unexpected fields");
  }

  const snapshot: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of ownKeys as string[]) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      throw new TypeError(label + "." + key + " must be an enumerable own data property");
    }
    snapshot[key] = descriptor.value;
  }
  for (const key of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(snapshot, key)) {
      throw new TypeError(label + " is missing required field " + key);
    }
  }
  return snapshot;
}

function snapshotDenseArray(value: unknown, label: string, maximumLength: number): unknown[] {
  if (!Array.isArray(value)) throw new TypeError(label + " must be an array");
  const length = value.length;
  if (!Number.isSafeInteger(length) || length < 1 || length > maximumLength) {
    throw new RangeError(label + " must contain between 1 and " + maximumLength + " entries");
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== length + 1 || !keys.includes("length")) {
    throw new TypeError(label + " must be dense and must not have custom properties");
  }
  const snapshot: unknown[] = new Array(length);
  for (let index = 0; index < length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      throw new TypeError(label + " must not contain sparse or accessor-backed entries");
    }
    snapshot[index] = descriptor.value;
  }
  return snapshot;
}

function snapshotBytes(value: unknown, label: string, maximumBytes: number): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError(label + " must be a Uint8Array");
  if (!(value.buffer instanceof ArrayBuffer)) {
    throw new TypeError(label + " must not be backed by shared memory");
  }
  const length = value.byteLength;
  if (!Number.isSafeInteger(length) || length > maximumBytes) {
    throw new RangeError(label + " exceeds the configured byte limit");
  }
  const copy = new Uint8Array(length);
  for (let index = 0; index < length; index += 1) copy[index] = value[index]!;
  return copy;
}

function snapshotEncryptOptions(value: unknown): MJKMSGV1EncryptOptions {
  const record = snapshotDataRecord(
    value,
    "encryption options",
    ["recipients", "plaintext"],
    ["sender", "contentType", "contentEncoding", "compression", "kemKeyId", "suiteId", "suites"],
  );
  const recipients = snapshotDenseArray(record.recipients, "recipients", 128);
  let compression = record.compression;
  if (compression !== undefined && compression !== false) {
    compression = snapshotDataRecord(
      compression,
      "compression options",
      [],
      ["algorithm", "level"],
    );
  }
  const plaintext = snapshotBytes(
    record.plaintext,
    "plaintext",
    MJKMSG_V1_MAX_PLAINTEXT_BYTES,
  );
  return Object.freeze({
    ...record,
    recipients,
    plaintext,
    ...(compression !== undefined ? { compression } : {}),
  }) as unknown as MJKMSGV1EncryptOptions;
}

function snapshotDecryptOptions(value: unknown): {
  envelope: MJKMSGV1Envelope | Uint8Array;
  recipient: MJKMSGV1RecipientPrivateKey;
  suites?: CryptoSuiteRegistry;
  ownedPublicKey: Uint8Array;
  ownedSecretKey: Uint8Array;
  ownedKeyAgreementPublicKey: Uint8Array;
  ownedKeyAgreementSecretKey: Uint8Array;
} {
  const record = snapshotDataRecord(value, "decryption options", ["envelope", "recipient"], ["suites"]);
  const envelope = record.envelope instanceof Uint8Array
    ? snapshotBytes(record.envelope, "envelope", MJKMSG_V1_MAX_ENVELOPE_BYTES)
    : record.envelope;
  let ownedPublicKey: Uint8Array | undefined;
  let ownedSecretKey: Uint8Array | undefined;
  let ownedKeyAgreementPublicKey: Uint8Array | undefined;
  let ownedKeyAgreementSecretKey: Uint8Array | undefined;
  try {
    const recipient = snapshotDataRecord(
      record.recipient,
      "recipient key material",
      ["identityFingerprint", "identityPublicKey", "kemPublicKey", "kemSecretKey", "keyAgreementPublicKey", "keyAgreementSecretKey"],
    );
    ownedPublicKey = snapshotBytes(recipient.kemPublicKey, "recipient.kemPublicKey", 4096);
    ownedSecretKey = snapshotBytes(recipient.kemSecretKey, "recipient.kemSecretKey", 8192);
    ownedKeyAgreementPublicKey = snapshotBytes(recipient.keyAgreementPublicKey, "recipient.keyAgreementPublicKey", 32);
    ownedKeyAgreementSecretKey = snapshotBytes(recipient.keyAgreementSecretKey, "recipient.keyAgreementSecretKey", 32);
    return {
      envelope: envelope as MJKMSGV1Envelope | Uint8Array,
      recipient: {
        identityFingerprint: recipient.identityFingerprint as string,
        identityPublicKey: recipient.identityPublicKey as string,
        kemPublicKey: ownedPublicKey,
        kemSecretKey: ownedSecretKey,
        keyAgreementPublicKey: ownedKeyAgreementPublicKey,
        keyAgreementSecretKey: ownedKeyAgreementSecretKey,
      },
      ...(record.suites !== undefined ? { suites: record.suites as CryptoSuiteRegistry } : {}),
      ownedPublicKey,
      ownedSecretKey,
      ownedKeyAgreementPublicKey,
      ownedKeyAgreementSecretKey,
    };
  } catch (error) {
    secureFillMany(envelope instanceof Uint8Array ? envelope : undefined, ownedPublicKey, ownedSecretKey, ownedKeyAgreementPublicKey, ownedKeyAgreementSecretKey);
    throw error;
  }
}

function normalizeIdentity(value: unknown, label: string): MJKMSGV1Identity {
  const record = snapshotDataRecord(
    value,
    label,
    ["identityFingerprint", "identityPublicKey"],
  );
  return Object.freeze({
    identityFingerprint: normalizeText(record.identityFingerprint, label + ".identityFingerprint", 256),
    identityPublicKey: normalizeText(record.identityPublicKey, label + ".identityPublicKey", 256),
  });
}

function normalizeRecipientInputs(
  recipients: readonly MJKMSGV1RecipientPublicKey[],
  suiteId: string,
  suites: CryptoSuiteRegistry,
): readonly NormalizedRecipient[] {
  const inputs = snapshotDenseArray(recipients, "recipients", 128);
  const suite = suites.require(suiteId);
  const kem = KEM_HANDLER_REGISTRY.get(suite.kemKeyId);
  if (!kem) fail("The selected MJKMSG V1 KEM handler is unavailable");
  const seen = new Set<string>();
  const normalized: NormalizedRecipient[] = [];
  try {
    for (let index = 0; index < inputs.length; index += 1) {
      const record = snapshotDataRecord(
        inputs[index],
        "recipients[" + index + "]",
        ["identityFingerprint", "identityPublicKey", "kemPublicKey", "keyAgreementPublicKey"],
      );
      const identity = normalizeIdentity({
        identityFingerprint: record.identityFingerprint,
        identityPublicKey: record.identityPublicKey,
      }, "recipients[" + index + "]");
      if (seen.has(identity.identityFingerprint)) {
        throw new TypeError("Duplicate recipient identity fingerprint");
      }
      seen.add(identity.identityFingerprint);
      const kemPublicKey = snapshotBytes(
        record.kemPublicKey,
        "recipients[" + index + "].kemPublicKey",
        4096,
      );
      let keyAgreementPublicKey: Uint8Array;
      try {
        keyAgreementPublicKey = snapshotBytes(
          record.keyAgreementPublicKey,
          "recipients[" + index + "].keyAgreementPublicKey",
          32,
        );
      } catch (error) {
        secureFillMany(kemPublicKey);
        throw error;
      }
      if (!matchesByteLengthConstraint(kemPublicKey.byteLength, kem.sizes.publicKey)) {
        secureFillMany(kemPublicKey, keyAgreementPublicKey);
        throw new TypeError("Recipient KEM public key has an invalid length");
      }
      if (suite.keyAgreementKeyId !== KeyId.X25519 || keyAgreementPublicKey.byteLength !== 32) {
        secureFillMany(kemPublicKey, keyAgreementPublicKey);
        throw new TypeError("Recipient X25519 public key has an invalid length or unsupported key-agreement profile");
      }
      try {
        const kemKeyFingerprint = computeMJKMSGV1KemPublicKeyFingerprint({
          publicKey: kemPublicKey,
          keyId: suite.kemKeyId,
          suiteId,
          suites,
        });
        normalized.push({
          ...identity,
          kemPublicKey,
          kemKeyFingerprint,
          keyAgreementPublicKey,
        });
      } catch (error) {
        secureFillMany(kemPublicKey, keyAgreementPublicKey);
        throw error;
      }
    }
  } catch (error) {
    for (const recipient of normalized) {
      secureFillMany(recipient.kemPublicKey, recipient.kemKeyFingerprint, recipient.keyAgreementPublicKey);
    }
    throw error;
  }

  normalized.sort((left, right) => {
    const a = UTF8_ENCODER.encode(left.identityFingerprint);
    const b = UTF8_ENCODER.encode(right.identityFingerprint);
    const length = Math.min(a.byteLength, b.byteLength);
    for (let index = 0; index < length; index += 1) {
      if (a[index] !== b[index]) return a[index]! < b[index]! ? -1 : 1;
    }
    return a.byteLength < b.byteLength ? -1 : a.byteLength > b.byteLength ? 1 : 0;
  });
  return Object.freeze(normalized);
}

function normalizeSender(sender: MJKMSGV1Identity | null | undefined): MJKMSGV1Identity | null {
  return sender === undefined || sender === null ? null : normalizeIdentity(sender, "sender");
}

function validateUtf8(bytes: Uint8Array, label: string): void {
  try {
    UTF8_DECODER.decode(bytes);
  } catch (error) {
    throw new TypeError(label + " must contain well-formed UTF-8 bytes", { cause: error });
  }
}

async function prepareContent(
  options: MJKMSGV1EncryptOptions,
  suiteId: string,
  suites: CryptoSuiteRegistry,
): Promise<PreparedContent> {
  if (!(options.plaintext instanceof Uint8Array)) {
    throw new TypeError("plaintext must be a Uint8Array");
  }
  if (options.plaintext.byteLength > MJKMSG_V1_MAX_PLAINTEXT_BYTES) {
    throw new RangeError("plaintext exceeds the MJKMSG V1 64 MiB limit");
  }
  const contentType = normalizeText(options.contentType ?? "application/octet-stream", "contentType", 255);
  const contentEncoding = options.contentEncoding ?? "opaque";
  if (contentEncoding !== "opaque" && contentEncoding !== "utf-8") {
    throw new TypeError("contentEncoding must be opaque or utf-8");
  }
  if (contentEncoding === "utf-8") validateUtf8(options.plaintext, "plaintext");

  const noCompression: MJKMSGV1ContentDescriptor = Object.freeze({
    contentType,
    contentEncoding,
    compression: null,
  });
  if (!options.compression) {
    return {
      bytes: options.plaintext,
      descriptor: noCompression,
      ownedCompressedBytes: false,
    };
  }

  const suite = suites.require(suiteId);
  const algorithm = normalizeText(
    options.compression.algorithm ?? "compression:zstd",
    "compression.algorithm",
    128,
  ) as CompressionAlgorithmId;
  if (!suite.compressionAlgorithms.includes(algorithm)) {
    throw new TypeError("Compression algorithm is not permitted by the selected MJKMSG V1 suite");
  }
  const codec = COMPRESSION_CODEC_REGISTRY.get(algorithm);
  if (!codec) throw new TypeError("Compression codec is unavailable: " + algorithm);
  const compressed = await codec.compress(options.plaintext, options.compression.level);
  if (compressed.byteLength >= options.plaintext.byteLength) {
    secureFillMany(compressed);
    return {
      bytes: options.plaintext,
      descriptor: noCompression,
      ownedCompressedBytes: false,
    };
  }
  return {
    bytes: compressed,
    descriptor: Object.freeze({
      contentType,
      contentEncoding,
      compression: Object.freeze({
        algorithm,
        uncompressedLength: options.plaintext.byteLength,
      }),
    }),
    ownedCompressedBytes: true,
  };
}

function getSuiteHandlers(suiteId: string, suites: CryptoSuiteRegistry): {
  readonly kem: KEMHandler;
  readonly aead: EncryptionHandler;
  readonly kdf: KeyDerivationHandler;
} {
  const suite = suites.require(suiteId);
  const kem = KEM_HANDLER_REGISTRY.get(suite.kemKeyId);
  const aead = ENCRYPTION_HANDLER_REGISTRY.get(suite.encryption);
  const kdf = KEY_DERIVATION_HANDLER_REGISTRY.get(suite.kdf);
  if (!kem || !aead || !kdf) fail("The selected MJKMSG V1 suite is missing a required handler");
  if (typeof aead.sizes.key !== "number") {
    fail("The selected MJKMSG V1 AEAD must declare an exact key length");
  }
  return { kem, aead, kdf };
}

async function createEnvelope(
  recipients: readonly NormalizedRecipient[],
  sender: MJKMSGV1Identity | null,
  prepared: PreparedContent,
  distributionMode: MJKMSGV1DistributionMode,
  suiteId: string,
  suites: CryptoSuiteRegistry,
): Promise<MJKMSGV1Envelope> {
  const suite = suites.require(suiteId);
  const { kem, aead, kdf } = getSuiteHandlers(suiteId, suites);
  const envelopeId = generateRandomBytes(16);
  const encapsulated: EncapsulatedRecipient[] = [];
  const wrapKeys: Uint8Array[] = [];
  const wrappers: MJKMSGV1Recipient[] = [];
  let cek: Uint8Array | undefined;
  let contentNonce: Uint8Array | undefined;
  let contentCiphertext: Uint8Array | undefined;

  try {
    // Put CEK generation inside the cleanup scope so a later RNG failure
    // cannot leave an allocated key outside the finally block.
    cek = generateRandomBytes(aead.sizes.key as number);
    contentNonce = generateRandomBytes(aead.sizes.nonce);
    for (const recipient of recipients) {
      const result = await kem.encapsulate({ publicKey: recipient.kemPublicKey });
      if (
        !(result.encapsulation instanceof Uint8Array) ||
        !(result.sharedSecret instanceof Uint8Array) ||
        !matchesByteLengthConstraint(result.encapsulation.byteLength, kem.sizes.encapsulation) ||
        !matchesByteLengthConstraint(result.sharedSecret.byteLength, kem.sizes.sharedSecret)
      ) {
        secureFillMany(result.sharedSecret);
        fail("KEM handler returned invalid encapsulation output");
      }

      let ephemeralPair: ReturnType<typeof generateEd25519Keypair> | undefined;
      let keyAgreementSharedSecret: Uint8Array | undefined;
      let transferKemSecret = false;
      try {
        ephemeralPair = generateEd25519Keypair();
        if (!ephemeralPair.xPublic || !ephemeralPair.xSecret) {
          fail("Unable to generate an ephemeral X25519 keypair");
        }
        keyAgreementSharedSecret = x25519SharedSecret(
          ephemeralPair.xSecret,
          recipient.keyAgreementPublicKey,
        );
        if (keyAgreementSharedSecret.byteLength !== 32) {
          fail("X25519 returned an invalid shared-secret length");
        }
        encapsulated.push({
          ...recipient,
          encapsulation: Uint8Array.from(result.encapsulation),
          sharedSecret: result.sharedSecret,
          keyAgreementEphemeralPublicKey: Uint8Array.from(ephemeralPair.xPublic),
          keyAgreementSharedSecret,
        });
        transferKemSecret = true;
        keyAgreementSharedSecret = undefined;
      } finally {
        secureFillMany(
          transferKemSecret ? undefined : result.sharedSecret,
          keyAgreementSharedSecret,
          ephemeralPair?.edSecret,
          ephemeralPair?.xSecret,
        );
      }
    }

    const placeholders: MJKMSGV1Recipient[] = encapsulated.map((recipient) => ({
      identityFingerprint: recipient.identityFingerprint,
      identityPublicKey: recipient.identityPublicKey,
      kemKeyId: suite.kemKeyId,
      kemKeyFingerprint: Uint8Array.from(recipient.kemKeyFingerprint),
      encapsulation: Uint8Array.from(recipient.encapsulation),
      keyAgreementPublicKey: Uint8Array.from(recipient.keyAgreementPublicKey),
      keyAgreementEphemeralPublicKey: Uint8Array.from(recipient.keyAgreementEphemeralPublicKey),
      wrapping: {
        algorithm: suite.encryption,
        nonce: new Uint8Array(aead.sizes.nonce),
        ciphertext: new Uint8Array(aead.sizes.key as number + aead.sizes.tag),
      },
    }));

    const draft: MJKMSGV1Envelope = {
      magic: MJKMSG_MAGIC,
      protocolVersion: 1,
      schemaVersion: 1,
      envelopeId,
      distributionMode,
      suiteId: suite.id,
      sender,
      recipients: placeholders,
      content: prepared.descriptor,
      encryptedPayload: {
        nonce: contentNonce,
        // A valid-length, temporary tag-only ciphertext is sufficient while
        // computing wrapper transcripts; content AAD is built after wrappers.
        ciphertext: new Uint8Array(aead.sizes.tag),
      },
    };

    for (const recipient of encapsulated) {
      const info = encodeMJKMSGV1RecipientWrapKeyInfo(
        draft,
        recipient.identityFingerprint,
        { suites },
      );
      const associatedData = encodeMJKMSGV1RecipientWrapAAD(
        draft,
        recipient.identityFingerprint,
        { suites },
      );
      const combinedSecret = new Uint8Array(
        recipient.sharedSecret.byteLength + recipient.keyAgreementSharedSecret.byteLength,
      );
      combinedSecret.set(recipient.sharedSecret, 0);
      combinedSecret.set(recipient.keyAgreementSharedSecret, recipient.sharedSecret.byteLength);
      let wrappingKey: Uint8Array;
      try {
        wrappingKey = await kdf.derive({
          inputKeyMaterial: combinedSecret,
          salt: envelopeId,
          info,
          length: aead.sizes.key as number,
        });
      } finally {
        secureFillMany(combinedSecret);
      }
      wrapKeys.push(wrappingKey);
      const nonce = generateRandomBytes(aead.sizes.nonce);
      const ciphertext = await aead.encrypt({
        key: wrappingKey,
        nonce,
        plaintext: cek,
        associatedData,
      });
      wrappers.push({
        identityFingerprint: recipient.identityFingerprint,
        identityPublicKey: recipient.identityPublicKey,
        kemKeyId: suite.kemKeyId,
        kemKeyFingerprint: Uint8Array.from(recipient.kemKeyFingerprint),
        encapsulation: Uint8Array.from(recipient.encapsulation),
        keyAgreementPublicKey: Uint8Array.from(recipient.keyAgreementPublicKey),
        keyAgreementEphemeralPublicKey: Uint8Array.from(recipient.keyAgreementEphemeralPublicKey),
        wrapping: {
          algorithm: suite.encryption,
          nonce,
          ciphertext,
        },
      });
    }

    const wrappedEnvelope: MJKMSGV1Envelope = {
      ...draft,
      recipients: wrappers,
    };
    const contentAAD = encodeMJKMSGV1ContentAAD(wrappedEnvelope, { suites });
    contentCiphertext = await aead.encrypt({
      key: cek,
      nonce: contentNonce,
      plaintext: prepared.bytes,
      associatedData: contentAAD,
    });
    return validateMJKMSGV1Envelope({
      ...wrappedEnvelope,
      encryptedPayload: {
        nonce: contentNonce,
        ciphertext: contentCiphertext,
      },
    }, { suites });
  } finally {
    for (const recipient of encapsulated) {
      secureFillMany(recipient.sharedSecret, recipient.keyAgreementSharedSecret);
    }
    for (const key of wrapKeys) secureFillMany(key);
    secureFillMany(cek);
    // KEM public keys and public transcript values are not secret. The
    // returned envelope owns its ciphertext/nonce/encapsulation buffers.
  }
}

/** Encrypt one shared-mode MJKMSG V1 envelope for 1–128 recipients. */
export async function encryptMJKMSGV1Shared(
  options: MJKMSGV1EncryptOptions,
): Promise<MJKMSGV1Envelope> {
  const input = snapshotEncryptOptions(options);
  let recipients: readonly NormalizedRecipient[] = [];
  let prepared: PreparedContent | undefined;
  try {
    const suites = input.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY;
    const selectedDefaultSuite = input.kemKeyId
      ? getMJKMSGV1SuiteForKem(input.kemKeyId)
      : MJKMSG_V1_DEFAULT_SUITE;
    const suiteId = normalizeText(
      input.suiteId ?? selectedDefaultSuite.id,
      "suiteId",
      128,
    );
    const suite = suites.require(suiteId);
    if (suite.protocolVersion !== 1) fail("The selected suite is not approved for MJKMSG V1");
    if (input.kemKeyId !== undefined && suite.kemKeyId !== input.kemKeyId) {
      fail("The requested KEM KeyId does not match the selected MJKMSG V1 suite");
    }
    const sender = normalizeSender(input.sender);
    recipients = normalizeRecipientInputs(input.recipients, suiteId, suites);
    prepared = await prepareContent(input, suiteId, suites);
    return await createEnvelope(recipients, sender, prepared, "shared", suiteId, suites);
  } finally {
    if (prepared?.ownedCompressedBytes) secureFillMany(prepared.bytes);
    secureFillMany(input.plaintext);
    for (const recipient of recipients) {
      secureFillMany(recipient.kemPublicKey, recipient.kemKeyFingerprint, recipient.keyAgreementPublicKey);
    }
  }
}

/** Encrypt an independent one-recipient envelope for each supplied recipient. */
export async function encryptMJKMSGV1PerRecipient(
  options: MJKMSGV1EncryptOptions,
): Promise<readonly MJKMSGV1Envelope[]> {
  const input = snapshotEncryptOptions(options);
  let recipients: readonly NormalizedRecipient[] = [];
  let prepared: PreparedContent | undefined;
  const envelopes: MJKMSGV1Envelope[] = [];
  try {
    const suites = input.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY;
    const selectedDefaultSuite = input.kemKeyId
      ? getMJKMSGV1SuiteForKem(input.kemKeyId)
      : MJKMSG_V1_DEFAULT_SUITE;
    const suiteId = normalizeText(
      input.suiteId ?? selectedDefaultSuite.id,
      "suiteId",
      128,
    );
    const suite = suites.require(suiteId);
    if (suite.protocolVersion !== 1) fail("The selected suite is not approved for MJKMSG V1");
    if (input.kemKeyId !== undefined && suite.kemKeyId !== input.kemKeyId) {
      fail("The requested KEM KeyId does not match the selected MJKMSG V1 suite");
    }
    const sender = normalizeSender(input.sender);
    recipients = normalizeRecipientInputs(input.recipients, suiteId, suites);
    prepared = await prepareContent(input, suiteId, suites);
    for (const recipient of recipients) {
      envelopes.push(await createEnvelope([recipient], sender, prepared, "per-recipient", suiteId, suites));
    }
    return Object.freeze(envelopes);
  } catch (error) {
    // Never return a partial distribution if an individual envelope fails.
    envelopes.length = 0;
    throw error;
  } finally {
    if (prepared?.ownedCompressedBytes) secureFillMany(prepared.bytes);
    secureFillMany(input.plaintext);
    for (const recipient of recipients) {
      secureFillMany(
        recipient.kemPublicKey,
        recipient.kemKeyFingerprint,
        recipient.keyAgreementPublicKey,
      );
    }
  }
}

/** Encrypt and return the canonical .mjkmsg bytes. */
export async function encryptMJKMSGV1SharedToMJKMSG(
  options: MJKMSGV1EncryptOptions,
): Promise<Uint8Array> {
  const envelope = await encryptMJKMSGV1Shared(options);
  return encodeMJKMSGV1Envelope(envelope, { suites: options.suites });
}

/** Decrypt one MJKMSG V1 envelope for the matching local recipient. */
export async function decryptMJKMSGV1(
  options: MJKMSGV1DecryptOptions,
): Promise<Uint8Array> {
  const snapshot = snapshotDecryptOptions(options);
  const recipientInput = snapshot.recipient;
  try {
    const suites = snapshot.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY;
    const envelope = snapshot.envelope instanceof Uint8Array
      ? decodeMJKMSGV1Envelope(snapshot.envelope, { suites })
      : validateMJKMSGV1Envelope(snapshot.envelope, { suites });
    const suite = suites.require(envelope.suiteId);
    const { kem, aead, kdf } = getSuiteHandlers(envelope.suiteId, suites);
    if (
      !matchesByteLengthConstraint(recipientInput.kemPublicKey.byteLength, kem.sizes.publicKey) ||
      !matchesByteLengthConstraint(recipientInput.kemSecretKey.byteLength, kem.sizes.secretKey) ||
      recipientInput.keyAgreementPublicKey.byteLength !== 32 ||
      recipientInput.keyAgreementSecretKey.byteLength !== 32 ||
      suite.keyAgreementKeyId !== KeyId.X25519
    ) {
      fail("MJKMSG V1 decryption failed");
    }
    const identity = normalizeIdentity({
      identityFingerprint: recipientInput.identityFingerprint,
      identityPublicKey: recipientInput.identityPublicKey,
    }, "recipient");
    const selected = envelope.recipients.find(
      (entry) => entry.identityFingerprint === identity.identityFingerprint,
    );
    if (
      !selected ||
      selected.identityPublicKey !== identity.identityPublicKey ||
      !constantTimeEqual(selected.keyAgreementPublicKey, recipientInput.keyAgreementPublicKey)
    ) {
      fail("MJKMSG V1 decryption failed");
    }

    const computedFingerprint = computeMJKMSGV1KemPublicKeyFingerprint({
      publicKey: recipientInput.kemPublicKey,
      keyId: suite.kemKeyId,
      suiteId: suite.id,
      suites,
    });
    const fingerprintMatches = constantTimeEqual(computedFingerprint, selected.kemKeyFingerprint);
    secureFillMany(computedFingerprint);
    if (!fingerprintMatches) fail("MJKMSG V1 decryption failed");

    let sharedSecret: Uint8Array | undefined;
    let keyAgreementSharedSecret: Uint8Array | undefined;
    let combinedSecret: Uint8Array | undefined;
    let wrappingKey: Uint8Array | undefined;
    let cek: Uint8Array | undefined;
    let authenticatedPayload: Uint8Array | undefined;
    let plaintext: Uint8Array | undefined;
    try {
      sharedSecret = await kem.decapsulate({
        encapsulation: selected.encapsulation,
        secretKey: recipientInput.kemSecretKey,
      });
      keyAgreementSharedSecret = x25519SharedSecret(
        recipientInput.keyAgreementSecretKey,
        selected.keyAgreementEphemeralPublicKey,
      );
      if (keyAgreementSharedSecret.byteLength !== 32) {
        fail("MJKMSG V1 decryption failed");
      }
      combinedSecret = new Uint8Array(sharedSecret.byteLength + keyAgreementSharedSecret.byteLength);
      combinedSecret.set(sharedSecret, 0);
      combinedSecret.set(keyAgreementSharedSecret, sharedSecret.byteLength);
      const info = encodeMJKMSGV1RecipientWrapKeyInfo(
        envelope,
        selected.identityFingerprint,
        { suites },
      );
      const wrapAAD = encodeMJKMSGV1RecipientWrapAAD(
        envelope,
        selected.identityFingerprint,
        { suites },
      );
      wrappingKey = await kdf.derive({
        inputKeyMaterial: combinedSecret,
        salt: envelope.envelopeId,
        info,
        length: aead.sizes.key as number,
      });
      cek = await aead.decrypt({
        key: wrappingKey,
        nonce: selected.wrapping.nonce,
        ciphertext: selected.wrapping.ciphertext,
        associatedData: wrapAAD,
      }) ?? undefined;
      if (!cek || cek.byteLength !== aead.sizes.key) {
        fail("MJKMSG V1 decryption failed");
      }

      const contentAAD = encodeMJKMSGV1ContentAAD(envelope, { suites });
      authenticatedPayload = await aead.decrypt({
        key: cek,
        nonce: envelope.encryptedPayload.nonce,
        ciphertext: envelope.encryptedPayload.ciphertext,
        associatedData: contentAAD,
      }) ?? undefined;
      if (!authenticatedPayload) fail("MJKMSG V1 decryption failed");

      if (envelope.content.compression) {
        const { algorithm, uncompressedLength } = envelope.content.compression;
        if (!suite.compressionAlgorithms.includes(algorithm)) {
          fail("MJKMSG V1 decryption failed");
        }
        const codec = COMPRESSION_CODEC_REGISTRY.get(algorithm);
        if (!codec) fail("MJKMSG V1 decryption failed");
        plaintext = await codec.decompress(authenticatedPayload, {
          expectedOutputBytes: uncompressedLength,
          maxInputBytes: MJKMSG_V1_MAX_PLAINTEXT_BYTES,
          maxOutputBytes: MJKMSG_V1_MAX_PLAINTEXT_BYTES,
        });
        secureFillMany(authenticatedPayload);
        authenticatedPayload = undefined;
      } else {
        plaintext = authenticatedPayload;
        authenticatedPayload = undefined;
      }

      if (plaintext.byteLength > MJKMSG_V1_MAX_PLAINTEXT_BYTES) {
        fail("MJKMSG V1 plaintext exceeds the 64 MiB limit");
      }
      if (envelope.content.contentEncoding === "utf-8") {
        validateUtf8(plaintext, "decrypted content");
      }
      const result = plaintext;
      plaintext = undefined;
      return result;
    } catch (error) {
      if (error instanceof MajikEnvelopeError && error.message === "MJKMSG V1 decryption failed") {
        throw error;
      }
      throw new MajikEnvelopeError("MJKMSG V1 decryption failed", error);
    } finally {
      secureFillMany(sharedSecret, keyAgreementSharedSecret, combinedSecret, wrappingKey, cek, authenticatedPayload, plaintext);
    }
  } finally {
    secureFillMany(
      snapshot.ownedPublicKey,
      snapshot.ownedSecretKey,
      snapshot.ownedKeyAgreementPublicKey,
      snapshot.ownedKeyAgreementSecretKey,
    );
  }
}

/** Constant-time equality for short, public-length-checked protocol digests. */
function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}

/** Encode a completed V1 envelope to its canonical deterministic-CBOR bytes. */
export function serializeMJKMSGV1Envelope(envelope: MJKMSGV1Envelope): Uint8Array {
  return encodeMJKMSGV1Envelope(envelope);
}

/** Parse a canonical deterministic-CBOR envelope without selecting a recipient. */
export function parseMJKMSGV1Envelope(bytes: Uint8Array): MJKMSGV1Envelope {
  return decodeMJKMSGV1Envelope(bytes);
}

/** Default Majik Key KEM identifier for new MJKMSG V1 envelopes. */
export const MJKMSG_V1_DEFAULT_KEM_KEY_ID = KeyId.ML_KEM_768;

/** @deprecated Use MJKMSG_V1_DEFAULT_KEM_KEY_ID. */
export const MJKMSG_V1_KEM_KEY_ID = MJKMSG_V1_DEFAULT_KEM_KEY_ID;
