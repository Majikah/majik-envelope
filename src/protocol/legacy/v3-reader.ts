import { MajikEnvelopeError } from "../../core/error.js";
import {
  normalizeLegacyV3Fingerprint,
  snapshotLegacyV3Record,
} from "./v3/validation.js";
import { MajikEnvelope as LegacyV3Envelope } from "./v3/majik-envelope.js";
import type { MajikIdentity } from "./v3/majik-envelope.js";
import type { MajikEnvelopeJSON } from "./v3/types.js";
import { MJKMSG_SCANNER_PREFIX } from "../../majik-envelope.js";

/** Historical V3 JSON cache shape. Its optional plaintext field is ignored. */
export type MajikEnvelopeV3JSON = MajikEnvelopeJSON;

const MAX_LEGACY_V3_BYTES = 128 * 1024 * 1024;
const PREFIX = MJKMSG_SCANNER_PREFIX;

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function decodeBase64(value: string): Uint8Array {
  const maximumCharacters = Math.ceil(MAX_LEGACY_V3_BYTES / 3) * 4;
  const minimumCharacters = Math.ceil(34 / 3) * 4;
  if (typeof value !== "string" || value.length < minimumCharacters || value.length > maximumCharacters) {
    throw new MajikEnvelopeError("Legacy MJKMSG V3 scanner payload exceeds the encoded size bounds");
  }
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new MajikEnvelopeError("Legacy MJKMSG V3 scanner payload is not canonical Base64");
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch (error) {
    throw new MajikEnvelopeError("Legacy MJKMSG V3 scanner payload failed Base64 decoding", error);
  }
  if (binary.length < 34 || binary.length > MAX_LEGACY_V3_BYTES) {
    throw new MajikEnvelopeError("Legacy MJKMSG V3 scanner payload has an invalid size");
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  if (encodeBase64(bytes) !== value) {
    bytes.fill(0);
    throw new MajikEnvelopeError("Legacy MJKMSG V3 scanner payload is not canonical Base64");
  }
  return bytes;
}

/**
 * Read-only compatibility view of the historical V3 envelope.
 *
 * It intentionally exposes decryption and metadata only. The legacy V3 writer
 * remains an internal implementation detail and is not re-exported at package
 * root after the V1 facade cutover.
 */
export class MajikEnvelopeV3 {
  /** Internal V3 implementation used only for parsing and decryption. */
  readonly #legacy: LegacyV3Envelope;
  /** Exact historical bytes retained for byte-preserving serialization. */
  readonly #binary: Uint8Array;

  /** @internal Construct only after the strict V3 reader accepts the payload. */
  private constructor(legacy: LegacyV3Envelope, binary: Uint8Array) {
    this.#legacy = legacy;
    this.#binary = Uint8Array.from(binary);
  }

  /** Historical protocol version represented by this adapter. */
  get version(): 3 {
    return 3;
  }

  /** Base64 account fingerprint stored in the legacy V3 header. */
  get fingerprint(): string {
    return this.#legacy.fingerprint;
  }

  /** Whether the V3 payload contains multiple recipient key wrappers. */
  get isGroup(): boolean {
    return this.#legacy.isGroup;
  }

  /** Whether the V3 payload is for a single recipient. */
  get isSingle(): boolean {
    return this.#legacy.isSingle;
  }

  /** Return a fresh copy of the original V3 bytes without changing the format. */
  toMJKMSG(): Uint8Array {
    return Uint8Array.from(this.#binary);
  }

  /** Return the original V3 bytes in the canonical historical scanner wrapper. */
  toMJKMSGString(): string {
    return PREFIX + encodeBase64(this.#binary);
  }

  /**
   * Decrypt a historical V3 envelope using the recipient's ML-KEM secret key.
   * @param identity - Matching account fingerprint and unlocked ML-KEM secret key.
   * @returns Legacy plaintext decoded as UTF-8 after authenticated decryption.
   * @throws {MajikEnvelopeError} If the identity is not a recipient or decryption fails.
   */
  async decrypt(identity: MajikIdentity): Promise<string> {
    return this.#legacy.decrypt(identity);
  }

  /**
   * Return legacy structural metadata without claiming ciphertext authenticity.
   * Authentication is established only when decrypt succeeds.
   */
  inspect(): Readonly<Record<string, unknown>> {
    return Object.freeze({
      format: "MJKMSG",
      version: 3,
      fingerprint: this.#legacy.fingerprint,
      distributionMode: this.#legacy.isGroup ? "shared-legacy" : "single-legacy",
      authenticated: false,
      legacy: true,
    });
  }

  /** Parse exactly the legacy V3 binary representation; no fallback is attempted. */
  static fromMJKMSG(input: Uint8Array | ArrayBuffer): MajikEnvelopeV3 {
    // Enforce the size ceiling before allocating a defensive copy.
    const inputLength = input instanceof Uint8Array
      ? input.byteLength
      : input instanceof ArrayBuffer
        ? input.byteLength
        : -1;
    if (inputLength < 34 || inputLength > MAX_LEGACY_V3_BYTES) {
      throw new MajikEnvelopeError("Legacy MJKMSG V3 binary input has an invalid size");
    }
    if (input instanceof Uint8Array && !(input.buffer instanceof ArrayBuffer)) {
      throw new MajikEnvelopeError("Legacy MJKMSG V3 input must not be backed by shared memory");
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
    if (!bytes) {
      throw new MajikEnvelopeError("Legacy MJKMSG V3 binary input must be bytes");
    }
    if (bytes[0] !== 3) {
      bytes.fill(0);
      throw new MajikEnvelopeError("Legacy MJKMSG reader accepts only V3 binary envelopes");
    }
    const exact = bytes.buffer.slice(
      bytes.byteOffset,
      bytes.byteOffset + bytes.byteLength,
    ) as ArrayBuffer;
    try {
      const legacy = LegacyV3Envelope.fromBinary(exact);
      return new MajikEnvelopeV3(legacy, bytes);
    } catch (error) {
      bytes.fill(0);
      if (error instanceof MajikEnvelopeError) throw error;
      throw new MajikEnvelopeError("Unable to parse legacy MJKMSG V3 envelope", error);
    }
  }

  /**
   * Restore the historical V3 JSON cache representation.
   * The optional cached plaintext property is intentionally ignored.
   * @param input - Version 3 JSON containing the original encrypted payload.
   * @returns A read-only adapter that decrypts the encrypted payload on demand.
   * @throws {MajikEnvelopeError} If the version, fingerprint, payload, or size is invalid.
   */
  static fromJSON(input: MajikEnvelopeV3JSON): MajikEnvelopeV3 {
    const record = snapshotLegacyV3Record(
      input,
      "Legacy MJKMSG V3 JSON envelope",
      ["version", "fingerprint", "payload"],
      ["plaintext"],
    );
    if (record.version !== 3) {
      throw new MajikEnvelopeError("Legacy MJKMSG V3 JSON input must have version 3");
    }
    if (record.plaintext !== undefined) {
      if (
        typeof record.plaintext !== "string" ||
        record.plaintext.length > 64 * 1024 * 1024 ||
        new TextEncoder().encode(record.plaintext).byteLength > 64 * 1024 * 1024
      ) {
        throw new MajikEnvelopeError("Legacy MJKMSG V3 plaintext cache exceeds its 64 MiB limit");
      }
    }
    const fingerprint = normalizeLegacyV3Fingerprint(
      record.fingerprint,
      "Legacy MJKMSG V3 JSON fingerprint",
    );
    // The legacy class makes a bounded, strict deep snapshot of the payload.
    const legacy = LegacyV3Envelope.fromJSON({
      version: 3,
      fingerprint,
      payload: record.payload as MajikEnvelopeJSON["payload"],
    });
    const binary = new Uint8Array(legacy.toBinary());
    if (binary.byteLength < 34 || binary.byteLength > MAX_LEGACY_V3_BYTES) {
      binary.fill(0);
      throw new MajikEnvelopeError("Legacy MJKMSG V3 JSON payload has an invalid size");
    }
    return new MajikEnvelopeV3(legacy, binary);
  }

  /**
   * Parse a canonical scanner string containing a legacy V3 binary envelope.
   * @param value - The historical MJKMSG scanner representation.
   * @returns A read-only V3 compatibility adapter.
   * @throws {MajikEnvelopeError} If the scanner string is not canonical or not V3.
   */
  static fromMJKMSGString(value: string): MajikEnvelopeV3 {
    if (typeof value !== "string") {
      throw new MajikEnvelopeError("Legacy MJKMSG V3 scanner input must be a string");
    }
    const maxScannerCharacters = PREFIX.length + Math.ceil(MAX_LEGACY_V3_BYTES / 3) * 4;
    if (value.length > maxScannerCharacters) {
      throw new MajikEnvelopeError("Legacy MJKMSG V3 scanner string exceeds the size limit");
    }
    const input = value.trim();
    if (!input.startsWith(PREFIX)) {
      throw new MajikEnvelopeError("Invalid legacy MJKMSG scanner prefix");
    }
    const bytes = decodeBase64(input.slice(PREFIX.length));
    try {
      return MajikEnvelopeV3.fromMJKMSG(bytes);
    } finally {
      bytes.fill(0);
    }
  }
}
