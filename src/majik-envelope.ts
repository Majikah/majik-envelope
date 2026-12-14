import { MajikEnvelopeError } from "./core/error.js";
import { MJKMSG_V1_CRYPTO_SUITE_REGISTRY } from "./core/crypto/suites/index.js";
import {
  decryptMJKMSGV1,
  encryptMJKMSGV1PerRecipient,
  encryptMJKMSGV1Shared,
} from "./protocol/v1/encryption.js";
import {
  decodeMJKMSGV1Envelope,
  encodeMJKMSGV1Envelope,
  MJKMSG_V1_MAX_ENVELOPE_BYTES,
  validateMJKMSGV1Envelope,
} from "./protocol/v1/wire.js";
import type {
  MJKMSGV1DecryptOptions,
  MJKMSGV1EncryptOptions,
  MJKMSGV1RecipientPrivateKey,
} from "./protocol/v1/encryption.js";
import type { MJKMSGV1Envelope } from "./protocol/v1/types.js";

/** Canonical scanner transport prefix for native MJKMSG envelope bytes. */
export const MJKMSG_SCANNER_PREFIX = "~*$MJKMSG:" as const;
const MAX_SCANNER_STRING_CHARS =
  MJKMSG_SCANNER_PREFIX.length + Math.ceil(MJKMSG_V1_MAX_ENVELOPE_BYTES / 3) * 4;

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function decodeBase64(value: string, maximumBytes: number): Uint8Array {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new MajikEnvelopeError("MJKMSG scanner payload is not canonical padded Base64");
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch (error) {
    throw new MajikEnvelopeError("MJKMSG scanner payload failed Base64 decoding", error);
  }
  if (binary.length === 0 || binary.length > maximumBytes) {
    throw new MajikEnvelopeError("MJKMSG scanner payload is empty or exceeds the size limit");
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  if (encodeBase64(bytes) !== value) {
    bytes.fill(0);
    throw new MajikEnvelopeError("MJKMSG scanner payload is not canonically encoded");
  }
  return bytes;
}

function scannerBytes(value: unknown): Uint8Array {
  if (typeof value !== "string") {
    throw new MajikEnvelopeError("MJKMSG scanner input must be a string");
  }
  const input = value.trim();
  if (input.length > MAX_SCANNER_STRING_CHARS) {
    throw new MajikEnvelopeError("MJKMSG scanner string exceeds the V1 size limit");
  }
  if (!input.startsWith(MJKMSG_SCANNER_PREFIX)) {
    throw new MajikEnvelopeError("Invalid MJKMSG scanner prefix");
  }
  return decodeBase64(
    input.slice(MJKMSG_SCANNER_PREFIX.length),
    MJKMSG_V1_MAX_ENVELOPE_BYTES,
  );
}

/**
 * Public MJKMSG V1 facade.
 *
 * The stored logical envelope contains only public metadata and encrypted
 * bytes. Plaintext and private key material are never cached on this object.
 */
export class MajikEnvelope {
  /** Validated logical V1 payload; callers receive defensive copies through data. */
  readonly #envelope: MJKMSGV1Envelope;

  /** @internal Instances are created only by validated encryption and parsing factories. */
  private constructor(envelope: MJKMSGV1Envelope) {
    this.#envelope = validateMJKMSGV1Envelope(envelope);
  }

  /** Protocol generation represented by this facade instance. */
  get version(): 1 {
    return 1;
  }

  /** MJKMSG protocol version, currently fixed at 1. */
  get protocolVersion(): 1 {
    return this.#envelope.protocolVersion;
  }

  /** MJKMSG logical schema revision, currently fixed at 1. */
  get schemaVersion(): 1 {
    return this.#envelope.schemaVersion;
  }

  /** Immutable cryptographic suite selected for this envelope. */
  get suiteId(): string {
    return this.#envelope.suiteId;
  }

  /** KEM algorithm selected by this envelope's immutable V1 suite. */
  get kemKeyId(): MJKMSGV1Envelope["recipients"][number]["kemKeyId"] {
    return this.#envelope.recipients[0]!.kemKeyId;
  }

  /** Key-agreement algorithm selected by this envelope's immutable V1 suite. */
  get keyAgreementKeyId(): string {
    return MJKMSG_V1_CRYPTO_SUITE_REGISTRY.require(this.#envelope.suiteId).keyAgreementKeyId;
  }

  /** Shared or per-recipient content-key distribution mode. */
  get distributionMode(): MJKMSGV1Envelope["distributionMode"] {
    return this.#envelope.distributionMode;
  }

  /** Number of recipients represented by this envelope. */
  get recipientCount(): number {
    return this.#envelope.recipients.length;
  }

  /** A defensive copy of the 16-byte envelope identifier. */
  get envelopeId(): Uint8Array {
    return Uint8Array.from(this.#envelope.envelopeId);
  }

  /** Return a deep defensive copy of the validated public envelope data. */
  get data(): MJKMSGV1Envelope {
    return validateMJKMSGV1Envelope(this.#envelope);
  }

  /** Encrypt one shared-mode envelope (the default V1 distribution mode). */
  static async encrypt(options: MJKMSGV1EncryptOptions): Promise<MajikEnvelope> {
    return new MajikEnvelope(await encryptMJKMSGV1Shared(options));
  }

  /**
   * Explicit alias for MajikEnvelope.encrypt; always writes shared mode.
   * @param options - Normalized recipient keys, plaintext bytes, and optional metadata.
   * @returns A validated shared-mode envelope.
   */
  static async encryptShared(options: MJKMSGV1EncryptOptions): Promise<MajikEnvelope> {
    return MajikEnvelope.encrypt(options);
  }

  /** Create independent one-recipient envelopes for each recipient. */
  static async encryptPerRecipient(
    options: MJKMSGV1EncryptOptions,
  ): Promise<readonly MajikEnvelope[]> {
    const envelopes = await encryptMJKMSGV1PerRecipient(options);
    return Object.freeze(envelopes.map((envelope) => new MajikEnvelope(envelope)));
  }

  /**
   * Authenticate and decrypt the content for the matching local recipient.
   * @param recipient - Identity fields and private KEM key from the same validated account.
   * @returns Authenticated plaintext bytes; the caller owns and should clear the buffer.
   * @throws {MajikEnvelopeError} If identity binding, recipient selection, or AEAD authentication fails.
   */
  async decrypt(recipient: MJKMSGV1RecipientPrivateKey): Promise<Uint8Array> {
    const options: MJKMSGV1DecryptOptions = {
      envelope: this.#envelope,
      recipient,
    };
    return decryptMJKMSGV1(options);
  }

  /**
   * Authenticate, decrypt, and strictly decode UTF-8 content.
   * @param recipient - Identity fields and private KEM key from the same validated account.
   * @returns The authenticated UTF-8 plaintext.
   * @throws {MajikEnvelopeError} If the content is not declared UTF-8 or authentication fails.
   */
  async decryptText(recipient: MJKMSGV1RecipientPrivateKey): Promise<string> {
    if (this.#envelope.content.contentEncoding !== "utf-8") {
      throw new MajikEnvelopeError(
        "This MJKMSG envelope contains opaque bytes; use decrypt() instead of decryptText()",
      );
    }
    const plaintext = await this.decrypt(recipient);
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
    } finally {
      plaintext.fill(0);
    }
  }

  /** Serialize as the canonical .mjkmsg deterministic-CBOR byte sequence. */
  toMJKMSG(): Uint8Array {
    return encodeMJKMSGV1Envelope(this.#envelope);
  }

  /**
   * Encode the exact native MJKMSG bytes as the canonical scanner representation.
   * @returns The MJKMSG prefix followed by standard padded Base64.
   */
  toMJKMSGString(): string {
    return MJKMSG_SCANNER_PREFIX + encodeBase64(this.toMJKMSG());
  }

  /** Parse exactly one canonical MJKMSG V1 binary envelope. */
  static fromMJKMSG(input: Uint8Array | ArrayBuffer): MajikEnvelope {
    if (input instanceof Uint8Array && !(input.buffer instanceof ArrayBuffer)) {
      throw new MajikEnvelopeError("MJKMSG input must not be backed by shared memory");
    }
    const inputLength = input instanceof Uint8Array
      ? input.byteLength
      : input instanceof ArrayBuffer
        ? input.byteLength
        : -1;
    if (inputLength < 0 || inputLength > MJKMSG_V1_MAX_ENVELOPE_BYTES) {
      throw new MajikEnvelopeError("MJKMSG input exceeds the V1 envelope size limit");
    }
    const bytes = input instanceof Uint8Array
      ? (() => {
          const copy = new Uint8Array(input.byteLength);
          for (let index = 0; index < input.byteLength; index += 1) copy[index] = input[index]!;
          return copy;
        })()
      : input instanceof ArrayBuffer
        ? new Uint8Array(input.slice(0))
        : undefined;
    if (!bytes) throw new MajikEnvelopeError("MJKMSG input must be Uint8Array or ArrayBuffer");
    return new MajikEnvelope(decodeMJKMSGV1Envelope(bytes));
  }

  /**
   * Parse a V1 scanner representation into a validated envelope.
   * @param input - A canonical MJKMSG scanner string containing V1 bytes.
   * @returns A validated MJKMSG V1 envelope.
   * @throws {MajikEnvelopeError} If the input is malformed or contains another generation.
   */
  static fromMJKMSGString(input: string): MajikEnvelope {
    const bytes = scannerBytes(input);
    try {
      return MajikEnvelope.fromMJKMSG(bytes);
    } finally {
      bytes.fill(0);
    }
  }

  /**
   * Return public structural metadata without authenticating ciphertext.
   * The returned summary deliberately reports authenticated=false.
   */
  inspect(): Readonly<Record<string, unknown>> {
    return Object.freeze({
      format: "MJKMSG",
      version: 1,
      schemaVersion: this.#envelope.schemaVersion,
      envelopeId: encodeBase64(this.#envelope.envelopeId),
      suiteId: this.#envelope.suiteId,
      distributionMode: this.#envelope.distributionMode,
      recipientCount: this.#envelope.recipients.length,
      recipients: this.#envelope.recipients.map((recipient) => ({
        identityFingerprint: recipient.identityFingerprint,
        identityPublicKey: recipient.identityPublicKey,
        kemKeyId: recipient.kemKeyId,
        keyAgreementKeyId: this.keyAgreementKeyId,
        keyAgreementPublicKey: encodeBase64(recipient.keyAgreementPublicKey),
        keyAgreementEphemeralPublicKey: encodeBase64(recipient.keyAgreementEphemeralPublicKey),
      })),
      content: {
        contentType: this.#envelope.content.contentType,
        contentEncoding: this.#envelope.content.contentEncoding,
        compression: this.#envelope.content.compression?.algorithm ?? null,
        uncompressedLength: this.#envelope.content.compression?.uncompressedLength ?? null,
      },
      encryptedBytes: this.#envelope.encryptedPayload.ciphertext.byteLength,
      authenticated: false,
    });
  }
}

export type {
  MJKMSGV1DecryptOptions,
  MJKMSGV1EncryptOptions,
  MJKMSGV1RecipientPrivateKey,
  MJKMSGV1RecipientPublicKey,
  MJKMSGV1CompressionOptions,
} from "./protocol/v1/encryption.js";
