/**
 * MessageEnvelope.ts
 *
 * LEGACY binary envelope parser.
 *
 * This class is now a thin wrapper around raw binary envelope blobs.
 * It extracts version bytes, fingerprints, and JSON payloads but does NOT
 * perform encryption or decryption — that's MajikEnvelope's job.
 *
 * Kept for backward compatibility with existing scanner infrastructure.
 * New code should use MajikEnvelope directly.
 */

import { MessageEnvelopeError } from "../../core/error.js";
import type {
  EnvelopePayload,
  SinglePayload,
  GroupKey,
  MajikKeyFingerprint,
} from "./v3/types.js";
import { base64ToArrayBuffer, arrayBufferToBase64 } from "./v3/utils.js";

/* -------------------------------
 * Constants
 * ------------------------------- */

const ENVELOPE_PREFIX = "~*$MJKMSG";
const ENVELOPE_REGEX = /^~\*\$MJKMSG:([A-Za-z0-9+/=]+)$/;

const MAX_ENVELOPE_LENGTH = 16_384; // raw string
const MAX_PAYLOAD_BYTES = 12_288; // decoded binary

/* -------------------------------
 * Error Types
 * ------------------------------- */

/* -------------------------------
 * MessageEnvelope
 * ------------------------------- */

/**
 * @deprecated Low-level legacy binary inspection wrapper. Use parseMJKMSG(),
 * parseMJKMSGString(), and the returned version-specific envelope adapter.
 */
export class MessageEnvelope {
  /** Raw decoded legacy envelope bytes. This wrapper does not authenticate them. */
  readonly encryptedBlob: ArrayBuffer;

  /** Historical scanner prefix without the trailing colon. */
  static readonly PREFIX = ENVELOPE_PREFIX;
  /** Fixed byte length of the SHA-256 identity fingerprint in legacy V3 headers. */
  static readonly DEFAULT_FINGERPRINT_LENGTH = 32;

  /** Wrap an existing legacy binary blob without parsing or authenticating it. */
  constructor(blob: ArrayBuffer) {
    this.encryptedBlob = blob;
  }

  /** Return the original binary buffer wrapped by this deprecated adapter. */
  get raw(): ArrayBuffer {
    return this.encryptedBlob;
  }

  /** Parse a legacy scanner candidate without throwing to the caller. */
  static tryFromString(raw: unknown): {
    envelope?: MessageEnvelope;
    error?: MessageEnvelopeError;
  } {
    try {
      return { envelope: MessageEnvelope.fromMatchedString(raw) };
    } catch (err) {
      return { error: err as MessageEnvelopeError };
    }
  }

  /** Return whether a string has the historical scanner prefix and bounded shape. */
  static isEnvelopeCandidate(input: unknown): boolean {
    return (
      typeof input === "string" &&
      input.length <= MAX_ENVELOPE_LENGTH &&
      ENVELOPE_REGEX.test(input.trim())
    );
  }

  /**
   * Read the historical envelope version byte.
   * @returns The first byte of the wrapped legacy binary representation.
   * @throws {MessageEnvelopeError} If the wrapped buffer is empty.
   */
  getVersion(): number {
    const view = new Uint8Array(this.encryptedBlob);
    if (view.length < 1) {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Encrypted blob too short to contain version byte",
      );
    }
    return view[0];
  }

  /* -------------------------------
   * Factory
   * ------------------------------- */

  /** Decode a historical scanner string into a raw binary wrapper. */
  static fromMatchedString(raw: unknown): MessageEnvelope {
    if (typeof raw !== "string") {
      throw new MessageEnvelopeError(
        "INVALID_INPUT",
        "Envelope input must be a string",
      );
    }

    const trimmed = raw.trim();

    if (trimmed.length > MAX_ENVELOPE_LENGTH) {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Envelope exceeds maximum allowed length",
        raw,
      );
    }

    const match = ENVELOPE_REGEX.exec(trimmed);
    if (!match) {
      throw new MessageEnvelopeError(
        "FORMAT_ERROR",
        `Invalid envelope format. Expected ${ENVELOPE_PREFIX}:<base64>`,
        raw,
      );
    }

    let decoded: ArrayBuffer;
    try {
      decoded = base64ToArrayBuffer(match[1]);
    } catch {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Base64 payload failed to decode",
        raw,
      );
    }

    if (decoded.byteLength === 0) {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Decoded payload is empty",
        raw,
      );
    }

    if (decoded.byteLength > MAX_PAYLOAD_BYTES) {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Decoded payload exceeds size limit",
        raw,
      );
    }

    return new MessageEnvelope(decoded);
  }

  /* -------------------------------
   * Extract Fingerprint
   * ------------------------------- */

  /** Extract the fixed-length Base64 fingerprint from a legacy V3 binary header. */
  extractFingerprint(
    fingerprintLength = MessageEnvelope.DEFAULT_FINGERPRINT_LENGTH,
  ): string {
    const view = new Uint8Array(this.encryptedBlob);
    if (view.length < 1 + fingerprintLength) {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Encrypted blob too short to contain fingerprint",
      );
    }

    const fingerprintBytes = view.slice(1, 1 + fingerprintLength);
    const ab = fingerprintBytes.buffer.slice(
      fingerprintBytes.byteOffset,
      fingerprintBytes.byteOffset + fingerprintBytes.length,
    );

    return arrayBufferToBase64(ab);
  }

  /* -------------------------------
   * Extract Encrypted Payload
   * ------------------------------- */

  /**
   * Extract and parse the historical V3 JSON payload from the binary blob.
   * This is a structural inspection helper, not an authentication operation.
   * The returned payload must still be decrypted by the V3 compatibility reader.
   * @returns Parsed legacy payload fields.
   * @throws {MessageEnvelopeError} If the header or JSON payload is malformed.
   */
  extractEncryptedPayload(): EnvelopePayload {
    const view = new Uint8Array(this.encryptedBlob);
    const versionLength = 1;
    const fingerprintLength = MessageEnvelope.DEFAULT_FINGERPRINT_LENGTH;

    if (view.length < versionLength + fingerprintLength + 1) {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Encrypted blob too short to contain payload",
      );
    }

    const payloadBytes = view.slice(versionLength + fingerprintLength);
    const payloadText = new TextDecoder().decode(payloadBytes);

    let parsed: EnvelopePayload;
    try {
      parsed = JSON.parse(payloadText);
    } catch {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Failed to parse encrypted payload JSON",
      );
    }

    // Basic validation: ensure it looks like an envelope payload
    if (!parsed.iv || !parsed.ciphertext) {
      throw new MessageEnvelopeError(
        "VALIDATION_ERROR",
        "Payload missing required fields (iv, ciphertext)",
      );
    }

    // Note: We do NOT validate v3-specific fields here (mlKemCiphertext, etc.)
    // because this class is format-agnostic. Type discrimination happens
    // upstream in MajikEnvelope or the caller.

    return parsed;
  }

  /* -------------------------------
   * Multi-Recipient Helpers
   * ------------------------------- */

  /**
   * Return the historical V3 key wrapper associated with a recipient fingerprint.
   * @param fingerprint - Base64 identity fingerprint to locate in the group payload.
   * @returns The matching wrapper, or undefined for single-recipient or unmatched payloads.
   */
  getRecipientKey(fingerprint: string): GroupKey | undefined {
    const payload = this.extractEncryptedPayload();

    if ("keys" in payload) {
      return payload.keys.find((k) => k.fingerprint === fingerprint);
    }

    return undefined;
  }

  /** Return the single-recipient V3 payload, or undefined for a group envelope. */
  getSingleRecipientPayload(): SinglePayload | undefined {
    const payload = this.extractEncryptedPayload();
    return "keys" in payload ? undefined : (payload as SinglePayload);
  }

  /** Return whether the historical group payload contains a recipient key for fingerprint. */
  
  hasRecipient(fingerprint: MajikKeyFingerprint): boolean {
    return !!this.getRecipientKey(fingerprint);
  }

  /** Return whether the wrapped legacy payload is a multi-recipient group. */
  isGroup(): boolean {
    const payload = this.extractEncryptedPayload();
    return "keys" in payload;
  }

  /** Return whether the wrapped legacy payload has one recipient. */
  isSingle(): boolean {
    return !this.isGroup();
  }

  /**
   * Check if this is a v3 (post-quantum ML-KEM) envelope.
   */
  isPostQuantum(): boolean {
    return this.getVersion() === 3;
  }
}
