/* -------------------------------
 * Error Types
 * ------------------------------- */

/** Error raised by MJKMSG parsing, validation, cryptographic, and facade operations. */
export class MajikEnvelopeError extends Error {
  /** Create a protocol error while preserving an optional underlying cause. */
  constructor(
    message: string,
    public readonly cause?: unknown,
  ) {
    super(message);
    this.name = "MajikEnvelopeError";
  }
}

/** Stable categories used by the deprecated legacy MessageEnvelope wrapper. */
export type EnvelopeErrorCode =
  | "INVALID_INPUT"
  | "FORMAT_ERROR"
  | "VALIDATION_ERROR";

/** @deprecated Legacy compatibility error; prefer MajikEnvelopeError. */
export class MessageEnvelopeError extends Error {
  readonly code: EnvelopeErrorCode;
  readonly raw?: string;

  /** Create a legacy wrapper error with its category and optional original input. */
  constructor(code: EnvelopeErrorCode, message: string, raw?: string) {
    super(message);
    this.name = "MessageEnvelopeError";
    this.code = code;
    this.raw = raw;
  }
}
