import { MajikEnvelope, MJKMSG_SCANNER_PREFIX } from "../majik-envelope.js";
import { MajikEnvelopeV3 } from "./legacy/v3-reader.js";
import { MajikEnvelopeError } from "../core/error.js";

export type ParsedMJKMSG =
  | { readonly version: 1; readonly envelope: MajikEnvelope }
  | { readonly version: 3; readonly envelope: MajikEnvelopeV3 };

/**
 * Dispatch one binary input by its unambiguous representation:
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

/** Dispatch the scanner representation without retrying another version on parse failure. */
export function parseMJKMSGString(input: string): ParsedMJKMSG {
  if (typeof input !== "string") {
    throw new MajikEnvelopeError("MJKMSG scanner input must be a string");
  }
  const value = input.trim();
  if (!value.startsWith(MJKMSG_SCANNER_PREFIX)) {
    throw new MajikEnvelopeError("Invalid MJKMSG scanner prefix");
  }
  const payload = value.slice(MJKMSG_SCANNER_PREFIX.length);
  // The first two Base64 characters encode the first byte. Hex 03 is Base64 Aw.
  // The selected adapter performs full canonical Base64 and payload validation.
  if (payload.startsWith("Aw")) {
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

/** Convenience parser for CLI/file consumers that may receive either transport. */
export function parseMJKMSGInput(input: Uint8Array | ArrayBuffer | string): ParsedMJKMSG {
  return typeof input === "string"
    ? parseMJKMSGString(input)
    : parseMJKMSG(input);
}
