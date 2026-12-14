import { MajikEnvelope, MJKMSG_SCANNER_PREFIX } from "../majik-envelope.js";
import { MajikEnvelopeV3 } from "./legacy/v3-reader.js";
import { MajikEnvelopeError } from "../core/error.js";

const MAX_MJKMSG_SCANNER_CHARS = 14 + Math.ceil((128 * 1024 * 1024) / 3) * 4;

/**
 * Result of parsing an envelope that may use the current V1 or historical V3
 * representation. The discriminant narrows the matching envelope API.
 */
export type ParsedMJKMSG =
  | { readonly version: 1; readonly envelope: MajikEnvelope }
  | { readonly version: 3; readonly envelope: MajikEnvelopeV3 };

/**
 * Parse and dispatch binary MJKMSG input.
 *
 * Dispatches one binary input by its unambiguous representation:
 * V3 starts with the legacy version byte 0x03; V1 is one CBOR map.
 * A selected parser failure is final; no cross-version fallback is attempted.
 */
export function parseMJKMSG(input: Uint8Array | ArrayBuffer): ParsedMJKMSG {
  const bytes = input instanceof Uint8Array
    ? input
    : input instanceof ArrayBuffer
      ? new Uint8Array(input)
      : undefined;
  if (!bytes || bytes.byteLength === 0) {
    throw new MajikEnvelopeError("MJKMSG input must be a non-empty byte sequence");
  }

  if (bytes[0] === 3) {
    return Object.freeze({
      version: 3 as const,
      envelope: MajikEnvelopeV3.fromMJKMSG(bytes),
    });
  }
  if (bytes[0] === 1 || bytes[0] === 2) {
    throw new MajikEnvelopeError(
      "Unsupported legacy MJKMSG version " + bytes[0] + "; only V3 legacy and MJKMSG V1 are readable",
    );
  }
  return Object.freeze({
    version: 1 as const,
    envelope: MajikEnvelope.fromMJKMSG(bytes),
  });
}

/**
 * Parse and dispatch a scanner string.
 *
 * The decoded first byte selects the version-specific parser. A selected
 * parser failure is final; the input is never retried as another generation.
 *
 * @param input - A MJKMSG scanner string with canonical Base64 payload.
 * @returns A version-discriminated V1 or V3 envelope.
 * @throws {MajikEnvelopeError} If the prefix, Base64, selected format, or schema is invalid.
 */
export function parseMJKMSGString(input: string): ParsedMJKMSG {
  if (typeof input !== "string") {
    throw new MajikEnvelopeError("MJKMSG scanner input must be a string");
  }
  if (input.length > MAX_MJKMSG_SCANNER_CHARS) {
    throw new MajikEnvelopeError("MJKMSG scanner input exceeds the legacy compatibility size limit");
  }
  const value = input.trim();
  if (!value.startsWith(MJKMSG_SCANNER_PREFIX)) {
    throw new MajikEnvelopeError("Invalid MJKMSG scanner prefix");
  }
  const payload = value.slice(MJKMSG_SCANNER_PREFIX.length);
  // Read only the first encoded byte to select the parser. The second Base64
  // character also contains the top four bits of the next byte, so a V3
  // payload does not necessarily begin with the literal two-character string
  // "Aw". Full canonical Base64 validation remains in the selected adapter.
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const first = alphabet.indexOf(payload[0] ?? "");
  const second = alphabet.indexOf(payload[1] ?? "");
  const firstByte = first < 0 || second < 0 ? -1 : (first << 2) | (second >> 4);
  if (firstByte === 3) {
    return Object.freeze({
      version: 3 as const,
      envelope: MajikEnvelopeV3.fromMJKMSGString(value),
    });
  }
  return Object.freeze({
    version: 1 as const,
    envelope: MajikEnvelope.fromMJKMSGString(value),
  });
}

/**
 * Parse either native MJKMSG bytes or a scanner string.
 *
 * @param input - Native binary bytes, an ArrayBuffer, or scanner text.
 * @returns A version-discriminated V1 or V3 envelope.
 * @throws {MajikEnvelopeError} If parsing or strict format validation fails.
 */
export function parseMJKMSGInput(input: Uint8Array | ArrayBuffer | string): ParsedMJKMSG {
  return typeof input === "string"
    ? parseMJKMSGString(input)
    : parseMJKMSG(input);
}
