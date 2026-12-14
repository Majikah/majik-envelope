import type { ByteLengthConstraint } from "./handler-types.js";

/** Assert that a primitive input is a Uint8Array. */
export function assertByteArray(value: unknown, field: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${field} must be a Uint8Array`);
}
/** Assert a safe positive integer for sizes and resource limits. */
export function assertPositiveInteger(value: unknown, field: string): asserts value is number {
  if (!Number.isSafeInteger(value) || (value as number) <= 0) throw new TypeError(`${field} must be a positive safe integer`);
}
/** Assert a non-empty, well-formed identifier or metadata string. */
export function assertNonEmptyString(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0) throw new TypeError(`${field} must be a non-empty string`);
}
/** Validate an exact or inclusive ranged byte-length constraint. */
export function assertByteLengthConstraint(constraint: ByteLengthConstraint, field: string): void {
  if (typeof constraint === "number") { assertPositiveInteger(constraint, field); return; }
  if (!constraint || typeof constraint !== "object" ||
      !Number.isSafeInteger(constraint.min) || !Number.isSafeInteger(constraint.max) ||
      constraint.min <= 0 || constraint.max < constraint.min) {
    throw new TypeError(`${field} must declare a positive exact or bounded byte length`);
  }
}
/** Check whether a byte length satisfies an exact or ranged constraint. */
export function matchesByteLengthConstraint(length: number, constraint: ByteLengthConstraint): boolean {
  return typeof constraint === "number" ? length === constraint : length >= constraint.min && length <= constraint.max;
}
/** Assert that a byte buffer satisfies its declared length constraint. */
export function assertByteLength(value: Uint8Array, constraint: ByteLengthConstraint, field: string): void {
  if (!matchesByteLengthConstraint(value.byteLength, constraint)) {
    const expected = typeof constraint === "number" ? String(constraint) : `${constraint.min}–${constraint.max}`;
    throw new TypeError(`${field} must be ${expected} bytes (got ${value.byteLength})`);
  }
}
