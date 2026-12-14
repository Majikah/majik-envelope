import { HASH_ALGORITHM_ID, HASH_HANDLER_REGISTRY, resolveHashAlgorithm } from "./registry.js";
import type { HashAlgorithmId, HashAlgorithmInfo } from "./registry.js";
import { HashValidator } from "./validator.js";

export { HASH_ALGORITHM_ID, HASH_HANDLER_REGISTRY } from "./registry.js";
export type { HashAlgorithmId, HashAlgorithmInfo } from "./registry.js";
export interface MajikHashJSON { alg: HashAlgorithmId; hash: string; }
export interface MajikHashBase64JSON { alg: HashAlgorithmId; hash: string; }
export interface MajikHashCBOR { alg: HashAlgorithmId; hash: Uint8Array; }
export type HashEntry = MajikHashJSON;
function isRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const p = Object.getPrototypeOf(value);
  return p === Object.prototype || p === null;
}
function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}
function bytesToBase64(bytes: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], hasB = i + 1 < bytes.length, hasC = i + 2 < bytes.length;
    const b = hasB ? bytes[i + 1] : 0, c = hasC ? bytes[i + 2] : 0;
    out += alphabet[a >> 2] + alphabet[((a & 3) << 4) | (b >> 4)];
    out += hasB ? alphabet[((b & 15) << 2) | (c >> 6)] : "=";
    out += hasC ? alphabet[c & 63] : "=";
  }
  return out;
}
export interface MajikHashWriter { update(chunk: Uint8Array): void; digest(): MajikHash; }

/** Immutable digest value. Raw bytes are private and all byte access is copied. */
export class MajikHash {
  readonly #alg: HashAlgorithmId;
  readonly #bytes: Uint8Array;
  private constructor(alg: HashAlgorithmId, bytes: Uint8Array) {
    HashValidator.validateBytes(bytes, alg);
    this.#alg = alg;
    this.#bytes = Uint8Array.from(bytes);
    Object.freeze(this);
  }
  static algorithms(): readonly HashAlgorithmInfo[] {
    return Object.freeze(HASH_HANDLER_REGISTRY.list().map(({ id, name, digestLengthBytes }) =>
      Object.freeze({ id, name, digestLengthBytes }),
    ));
  }
  get alg(): HashAlgorithmId { return this.#alg; }
  get algorithm(): string { return resolveHashAlgorithm(this.#alg).name; }
  get byteLength(): number { return this.#bytes.byteLength; }
  get hash(): string { return this.toHex(); }
  toBytes(): Uint8Array { return Uint8Array.from(this.#bytes); }
  toHex(): string { return bytesToHex(this.#bytes); }
  toBase64(): string { return bytesToBase64(this.#bytes); }
  toJSON(): MajikHashJSON { return this.toJSONHex(); }
  toJSONHex(): MajikHashJSON { return { alg: this.#alg, hash: this.toHex() }; }
  toJSONBase64(): MajikHashBase64JSON { return { alg: this.#alg, hash: this.toBase64() }; }
  toCBOR(): MajikHashCBOR { return { alg: this.#alg, hash: this.toBytes() }; }
  equals(other: unknown): boolean {
    if (!(other instanceof MajikHash) || this.#alg !== other.#alg) return false;
    let diff = 0;
    for (let i = 0; i < this.#bytes.length; i++) diff |= this.#bytes[i] ^ other.#bytes[i];
    return diff === 0;
  }
  static digest(input: Uint8Array | string, alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256): MajikHash {
    const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
    if (!(bytes instanceof Uint8Array)) throw new TypeError("Hash input must be a string or Uint8Array");
    return new MajikHash(alg, resolveHashAlgorithm(alg).digest(bytes));
  }
  static createWriter(alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256): MajikHashWriter {
    const hasher = resolveHashAlgorithm(alg).create();
    let finalized = false;
    return Object.freeze({
      update(chunk: Uint8Array): void {
        if (finalized) throw new Error("MajikHash writer is already finalized");
        if (!(chunk instanceof Uint8Array)) throw new TypeError("Hash chunks must be Uint8Array values");
        if (chunk.byteLength) hasher.update(chunk);
      },
      digest(): MajikHash {
        if (finalized) throw new Error("MajikHash writer is already finalized");
        finalized = true;
        return new MajikHash(alg, hasher.digest());
      },
    });
  }
  static fromBytes(bytes: Uint8Array, alg: HashAlgorithmId): MajikHash { return new MajikHash(alg, bytes); }
  static fromHex(hex: string, alg: HashAlgorithmId): MajikHash {
    return new MajikHash(alg, HashValidator.parseHex(hex, alg).bytes);
  }
  static fromJSON(input: unknown): MajikHash {
    const parsed = HashValidator.parseJSON(input);
    return new MajikHash(parsed.alg, parsed.bytes);
  }
  static fromCBOR(input: unknown): MajikHash {
    const parsed = HashValidator.parseCBOR(input);
    return new MajikHash(parsed.alg, parsed.bytes);
  }
  static fromBase64(value: string, alg: HashAlgorithmId): MajikHash {
    return new MajikHash(alg, HashValidator.parseBase64(value, alg).bytes);
  }
  static fromLegacy(
    value: string | { hash?: unknown; value?: unknown },
    options: { alg: HashAlgorithmId; encoding: "base64" | "hex" },
  ): MajikHash {
    const encoded = typeof value === "string" ? value : isRecord(value) ? value.hash ?? value.value : undefined;
    if (typeof encoded !== "string" || !encoded) throw new TypeError("Legacy hash value must be a non-empty string");
    if (options.encoding === "base64") return MajikHash.fromBase64(encoded, options.alg);
    return MajikHash.fromHex(encoded.startsWith("0x") ? encoded.slice(2) : encoded, options.alg);
  }
  static fromLegacyBase64(value: string, alg: HashAlgorithmId): MajikHash {
    return MajikHash.fromLegacy(value, { alg, encoding: "base64" });
  }
  static fromLegacyHex(value: string, alg: HashAlgorithmId): MajikHash {
    return MajikHash.fromLegacy(value, { alg, encoding: "hex" });
  }
}
