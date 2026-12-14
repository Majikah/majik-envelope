import { resolveHashAlgorithm } from "./registry.js";
import type { HashAlgorithmId } from "./registry.js";

/** Untrusted JSON input parsed into a validated digest representation. */
export interface HashDigestJSONInput {
  readonly alg: HashAlgorithmId;
  readonly hash: string;
}
/** Validated algorithm identifier and owned digest bytes. */
export interface ParsedHashDigest {
  readonly alg: HashAlgorithmId;
  readonly bytes: Uint8Array;
}
function isRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
function assertExactKeys(value: Record<string, unknown>, allowed: readonly string[], field: string): void {
  const allow = new Set(allowed);
  const unexpected = Object.keys(value).filter((key) => !allow.has(key));
  if (unexpected.length) throw new TypeError(`${field} contains unsupported field(s): ${unexpected.join(", ")}`);
}
function bytesFromHex(value: unknown, length: number, field: string, lowercase: boolean): Uint8Array {
  if (typeof value !== "string" || value.length !== length * 2 ||
      !/^[0-9a-f]+$/i.test(value) || (lowercase && value !== value.toLowerCase())) {
    throw new TypeError(`${field} must be ${length * 2} hexadecimal characters`);
  }
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) bytes[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}
const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], hasB = i + 1 < bytes.length, hasC = i + 2 < bytes.length;
    const b = hasB ? bytes[i + 1] : 0, c = hasC ? bytes[i + 2] : 0;
    out += BASE64[a >> 2] + BASE64[((a & 3) << 4) | (b >> 4)];
    out += hasB ? BASE64[((b & 15) << 2) | (c >> 6)] : "=";
    out += hasC ? BASE64[c & 63] : "=";
  }
  return out;
}
function bytesFromBase64(value: unknown, length: number, field: string): Uint8Array {
  if (typeof value !== "string" || value.length !== Math.ceil(length / 3) * 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new TypeError(`${field} must be canonical Base64 encoding of exactly ${length} bytes`);
  }
  const out = new Uint8Array(length);
  let offset = 0;
  for (let i = 0; i < value.length; i += 4) {
    const a = BASE64.indexOf(value[i]), b = BASE64.indexOf(value[i + 1]);
    const c = value[i + 2] === "=" ? 0 : BASE64.indexOf(value[i + 2]);
    const d = value[i + 3] === "=" ? 0 : BASE64.indexOf(value[i + 3]);
    if (a < 0 || b < 0 || c < 0 || d < 0) throw new TypeError(`${field} must be canonical Base64`);
    if (offset < out.length) out[offset++] = (a << 2) | (b >> 4);
    if (offset < out.length) out[offset++] = ((b & 15) << 4) | (c >> 2);
    if (offset < out.length) out[offset++] = ((c & 3) << 6) | d;
  }
  if (offset !== length || bytesToBase64(out) !== value) {
    throw new TypeError(`${field} must be canonical Base64 encoding of exactly ${length} bytes`);
  }
  return out;
}
function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function validateScope(record: Record<string, unknown>, field: string): void {
  if (record.scope !== undefined && record.scope !== "content" && record.scope !== "signature") {
    throw new TypeError(`${field} scope must be content or signature`);
  }
}

/** Strict parser and validator for digest bytes and supported serializations. */
export class HashValidator {
  /** Resolve the algorithm and digest-length contract used by every parser. */
  static getHandler(alg: unknown) {
    try { return resolveHashAlgorithm(alg); }
    catch (error) { throw new TypeError(`Unsupported hash algorithm: ${String(alg)}`, { cause: error }); }
  }
  /** Validate that digest is a byte array with the selected algorithm's exact length. */
  static validateBytes(digest: unknown, alg: unknown, field = "hash"): asserts digest is Uint8Array {
    const handler = this.getHandler(alg);
    if (!(digest instanceof Uint8Array)) throw new TypeError(`${field} must be a Uint8Array`);
    if (digest.byteLength !== handler.digestLengthBytes) {
      throw new TypeError(`${field} for ${handler.id} must be exactly ${handler.digestLengthBytes} bytes; received ${digest.byteLength}`);
    }
  }
  /** Parse a hexadecimal digest and validate its length against the selected algorithm. */
  static parseHex(value: unknown, alg: unknown, field = "hash"): ParsedHashDigest {
    const handler = this.getHandler(alg);
    return { alg: handler.id, bytes: bytesFromHex(value, handler.digestLengthBytes, field, false) };
  }
  /** Parse a strict JSON digest object, rejecting unknown keys and encodings. */
  static parseJSON(input: unknown): ParsedHashDigest {
    if (!isRecord(input)) throw new TypeError("Hash JSON must be an object");
    assertExactKeys(input, ["alg", "hash", "scope"], "Hash JSON");
    validateScope(input, "Hash JSON");
    const handler = this.getHandler(input.alg);
    return { alg: handler.id, bytes: bytesFromHex(input.hash, handler.digestLengthBytes, "hash", true) };
  }
  /** Assert that an unknown value is a valid supported JSON digest object. */
  static validateJSON(input: unknown): asserts input is HashDigestJSONInput { this.parseJSON(input); }
  /** Parse an algorithm-tagged CBOR digest value containing native bytes. */
  static parseCBOR(input: unknown): ParsedHashDigest {
    if (!isRecord(input)) throw new TypeError("Hash CBOR value must be a map");
    assertExactKeys(input, ["alg", "hash", "scope"], "Hash CBOR");
    validateScope(input, "Hash CBOR");
    this.validateBytes(input.hash, input.alg);
    return { alg: this.getHandler(input.alg).id, bytes: Uint8Array.from(input.hash as Uint8Array) };
  }
  /** Parse a canonical Base64 digest and validate its algorithm-specific length. */
  static parseBase64(value: unknown, alg: unknown, field = "hash"): ParsedHashDigest {
    const handler = this.getHandler(alg);
    return { alg: handler.id, bytes: bytesFromBase64(value, handler.digestLengthBytes, field) };
  }
  /** Validate a canonical Base64 digest and return its owned bytes. */
  static validateBase64(value: unknown, alg: unknown, field = "hash"): Uint8Array {
    return this.parseBase64(value, alg, field).bytes;
  }
  /** Compare digest bytes to a strict JSON digest value. */
  static matchesBytes(digest: Uint8Array, expected: unknown): boolean {
    const parsed = this.parseJSON(expected);
    this.validateBytes(digest, parsed.alg);
    return equalBytes(digest, parsed.bytes);
  }
  /** Compare digest bytes to a canonical Base64 value for the specified algorithm. */
  static matchesBase64(digest: Uint8Array, alg: unknown, expected: unknown, field = "hash"): boolean {
    const parsed = this.parseBase64(expected, alg, field);
    this.validateBytes(digest, parsed.alg, field);
    return equalBytes(digest, parsed.bytes);
  }
  /** Hash the supplied text/bytes using the algorithm in expected and compare digests. */
  static verify(content: Uint8Array | string, expected: unknown): boolean {
    const parsed = this.parseJSON(expected);
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
    if (!(bytes instanceof Uint8Array)) throw new TypeError("Hash content must be a string or Uint8Array");
    return equalBytes(this.getHandler(parsed.alg).digest(bytes), parsed.bytes);
  }
}
