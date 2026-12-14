import {
  generateRandomBytes,
  KeyId,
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
import {
  MJKMSG_V1_DEFAULT_SUITE,
  MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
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

/** Public identity and ML-KEM public key accepted for V1 encryption. */
export interface MJKMSGV1RecipientPublicKey extends MJKMSGV1Identity {
  /** Raw KEM public key bytes for the suite-selected algorithm. */
  readonly kemPublicKey: Uint8Array;
}

/**
 * Public recipient fields plus matching local ML-KEM secret key material.
 * The public key is required to check the wire fingerprint before decapsulation.
 */
export interface MJKMSGV1RecipientPrivateKey extends MJKMSGV1RecipientPublicKey {
  /** Raw private KEM key bytes; supplied only from an unlocked local account. */
  readonly kemSecretKey: Uint8Array;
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
  /** Immutable V1 suite identifier; defaults to the approved V1 suite. */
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
  assertWellFormedText(value, label);
  if (nonEmpty && value.trim().length === 0) throw new TypeError(label + " must not be blank");
  if (value.trim() !== value) throw new TypeError(label + " must not have leading or trailing whitespace");
  if (UTF8_ENCODER.encode(value).byteLength > maxBytes) {
    throw new RangeError(label + " exceeds " + maxBytes + " UTF-8 bytes");
  }
  return value;
}

function normalizeIdentity(value: unknown, label: string): MJKMSGV1Identity {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(label + " must be an identity object");
  }
  const record = value as Record<string, unknown>;
  const keys = Reflect.ownKeys(record);
  if (
    keys.length !== 2 ||
    !keys.includes("identityFingerprint") ||
    !keys.includes("identityPublicKey")
  ) {
    throw new TypeError(label + " must contain exactly identityFingerprint and identityPublicKey");
  }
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
  if (!Array.isArray(recipients) || recipients.length === 0 || recipients.length > 128) {
    throw new RangeError("recipients must contain between 1 and 128 entries");
  }
  const suite = suites.require(suiteId);
  const kem = KEM_HANDLER_REGISTRY.get(suite.kemKeyId);
  if (!kem) fail("The selected MJKMSG V1 KEM handler is unavailable");
  const seen = new Set<string>();
  const normalized = recipients.map((input, index) => {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new TypeError("recipients[" + index + "] must be an object");
    }
    const record = input as Record<string, unknown>;
    const keys = Reflect.ownKeys(record);
    if (
      keys.length !== 3 ||
      !keys.includes("identityFingerprint") ||
      !keys.includes("identityPublicKey") ||
      !keys.includes("kemPublicKey")
    ) {
      throw new TypeError(
        "recipients[" + index + "] must contain exactly identityFingerprint, identityPublicKey, and kemPublicKey",
      );
    }
    const identity = normalizeIdentity({
      identityFingerprint: record.identityFingerprint,
      identityPublicKey: record.identityPublicKey,
    }, "recipients[" + index + "]");
    if (seen.has(identity.identityFingerprint)) {
      throw new TypeError("Duplicate recipient identity fingerprint");
    }
    seen.add(identity.identityFingerprint);
    if (!(record.kemPublicKey instanceof Uint8Array)) {
      throw new TypeError("recipients[" + index + "].kemPublicKey must be a Uint8Array");
    }
    const kemPublicKey = Uint8Array.from(record.kemPublicKey);
    if (typeof kem.sizes.publicKey === "number" && kemPublicKey.byteLength !== kem.sizes.publicKey) {
      secureFillMany(kemPublicKey);
      throw new TypeError("Recipient KEM public key has an invalid length");
    }
    const kemKeyFingerprint = computeMJKMSGV1KemPublicKeyFingerprint({
      publicKey: kemPublicKey,
      keyId: suite.kemKeyId,
      suiteId,
      suites,
    });
    return {
      ...identity,
      kemPublicKey,
      kemKeyFingerprint,
    };
  });
  const encoder = UTF8_ENCODER;
  normalized.sort((left, right) => {
    const a = encoder.encode(left.identityFingerprint);
    const b = encoder.encode(right.identityFingerprint);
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
  const algorithm = options.compression.algorithm ?? "compression:zstd";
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
        !(result.sharedSecret instanceof Uint8Array)
      ) {
        secureFillMany(result.sharedSecret);
        fail("KEM handler returned an invalid encapsulation result");
      }
      encapsulated.push({
        ...recipient,
        encapsulation: Uint8Array.from(result.encapsulation),
        sharedSecret: result.sharedSecret,
      });
    }

    const placeholders: MJKMSGV1Recipient[] = encapsulated.map((recipient) => ({
      identityFingerprint: recipient.identityFingerprint,
      identityPublicKey: recipient.identityPublicKey,
      kemKeyId: suite.kemKeyId,
      kemKeyFingerprint: Uint8Array.from(recipient.kemKeyFingerprint),
      encapsulation: Uint8Array.from(recipient.encapsulation),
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
      const wrappingKey = await kdf.derive({
        inputKeyMaterial: recipient.sharedSecret,
        salt: envelopeId,
        info,
        length: aead.sizes.key as number,
      });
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
    for (const recipient of encapsulated) secureFillMany(recipient.sharedSecret);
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
  const suites = options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY;
  const suiteId = options.suiteId ?? MJKMSG_V1_DEFAULT_SUITE.id;
  const suite = suites.require(suiteId);
  if (suite.protocolVersion !== 1) fail("The selected suite is not approved for MJKMSG V1");
  const sender = normalizeSender(options.sender);
  const recipients = normalizeRecipientInputs(options.recipients, suiteId, suites);
  const prepared = await prepareContent(options, suiteId, suites);
  try {
    return await createEnvelope(recipients, sender, prepared, "shared", suiteId, suites);
  } finally {
    if (prepared.ownedCompressedBytes) secureFillMany(prepared.bytes);
    for (const recipient of recipients) secureFillMany(recipient.kemPublicKey);
  }
}

/** Encrypt an independent one-recipient envelope for each supplied recipient. */
export async function encryptMJKMSGV1PerRecipient(
  options: MJKMSGV1EncryptOptions,
): Promise<readonly MJKMSGV1Envelope[]> {
  const suites = options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY;
  const suiteId = options.suiteId ?? MJKMSG_V1_DEFAULT_SUITE.id;
  const suite = suites.require(suiteId);
  if (suite.protocolVersion !== 1) fail("The selected suite is not approved for MJKMSG V1");
  const sender = normalizeSender(options.sender);
  const recipients = normalizeRecipientInputs(options.recipients, suiteId, suites);
  const prepared = await prepareContent(options, suiteId, suites);
  const envelopes: MJKMSGV1Envelope[] = [];
  try {
    for (const recipient of recipients) {
      envelopes.push(await createEnvelope([recipient], sender, prepared, "per-recipient", suiteId, suites));
    }
    return Object.freeze(envelopes);
  } catch (error) {
    // Never return a partial distribution if an individual envelope fails.
    envelopes.length = 0;
    throw error;
  } finally {
    if (prepared.ownedCompressedBytes) secureFillMany(prepared.bytes);
    for (const recipient of recipients) secureFillMany(recipient.kemPublicKey);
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
  const suites = options.suites ?? MJKMSG_V1_CRYPTO_SUITE_REGISTRY;
  const envelope = options.envelope instanceof Uint8Array
    ? decodeMJKMSGV1Envelope(options.envelope, { suites })
    : validateMJKMSGV1Envelope(options.envelope, { suites });
  const suite = suites.require(envelope.suiteId);
  const { kem, aead, kdf } = getSuiteHandlers(envelope.suiteId, suites);
  const recipientInput = options.recipient;
  if (!recipientInput || typeof recipientInput !== "object") {
    throw new TypeError("recipient key material is required");
  }
  const identity = normalizeIdentity({
    identityFingerprint: recipientInput.identityFingerprint,
    identityPublicKey: recipientInput.identityPublicKey,
  }, "recipient");
  if (!(recipientInput.kemPublicKey instanceof Uint8Array) ||
      !(recipientInput.kemSecretKey instanceof Uint8Array)) {
    throw new TypeError("recipient KEM public and secret keys must be Uint8Array values");
  }
  const selected = envelope.recipients.find(
    (entry) => entry.identityFingerprint === identity.identityFingerprint,
  );
  if (!selected || selected.identityPublicKey !== identity.identityPublicKey) {
    fail("MJKMSG V1 decryption failed");
  }

  const computedFingerprint = computeMJKMSGV1KemPublicKeyFingerprint({
    publicKey: recipientInput.kemPublicKey,
    keyId: suite.kemKeyId,
    suiteId: suite.id,
    suites,
  });
  if (!constantTimeEqual(computedFingerprint, selected.kemKeyFingerprint)) {
    secureFillMany(computedFingerprint);
    fail("MJKMSG V1 decryption failed");
  }
  secureFillMany(computedFingerprint);

  let sharedSecret: Uint8Array | undefined;
  let wrappingKey: Uint8Array | undefined;
  let cek: Uint8Array | undefined;
  let authenticatedPayload: Uint8Array | undefined;
  let plaintext: Uint8Array | undefined;
  try {
    sharedSecret = await kem.decapsulate({
      encapsulation: selected.encapsulation,
      secretKey: recipientInput.kemSecretKey,
    });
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
      inputKeyMaterial: sharedSecret,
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
    secureFillMany(sharedSecret, wrappingKey, cek, authenticatedPayload, plaintext);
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

/** Expose the selected V1 suite KeyId to callers preparing normalized key inputs. */
export const MJKMSG_V1_KEM_KEY_ID = KeyId.ML_KEM_768;
