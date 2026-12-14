import { HASH_ALGORITHM_ID, MajikHash } from "./majik-hash.js";
import type { HashAlgorithmId } from "./registry.js";

/** @deprecated Use MajikHash.digest or the incremental MajikHash writer. */
export function sha256Bytes(input: Uint8Array): Uint8Array {
  return MajikHash.digest(input, HASH_ALGORITHM_ID.SHA_256).toBytes();
}
/** @deprecated Legacy SHA-256 string helper retained for compatibility. */
export function hashContent(content: Uint8Array | string): Uint8Array {
  return MajikHash.digest(content, HASH_ALGORITHM_ID.SHA_256).toBytes();
}
/** @deprecated Use MajikHash.digest with an explicit registered algorithm. */
export function hashContentWithAlgorithm(
  content: Uint8Array | string,
  alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
): MajikHash {
  return MajikHash.digest(content, alg);
}
/** @internal Encode digest bytes as standard padded Base64 for legacy values. */
export function bytesToBase64(bytes: Uint8Array): string {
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
/** @internal Decode a legacy Base64 digest value. */
export function base64ToBytes(value: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if (typeof value !== "string" || value.length % 4 !== 0 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new TypeError("Invalid canonical Base64 input");
  }
  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((value.length / 4) * 3 - padding);
  let offset = 0;
  for (let i = 0; i < value.length; i += 4) {
    const a = alphabet.indexOf(value[i]), b = alphabet.indexOf(value[i + 1]);
    const c = value[i + 2] === "=" ? 0 : alphabet.indexOf(value[i + 2]);
    const d = value[i + 3] === "=" ? 0 : alphabet.indexOf(value[i + 3]);
    if (a < 0 || b < 0 || c < 0 || d < 0) throw new TypeError("Invalid Base64 character");
    if (offset < out.length) out[offset++] = (a << 2) | (b >> 4);
    if (offset < out.length) out[offset++] = ((b & 15) << 4) | (c >> 2);
    if (offset < out.length) out[offset++] = ((c & 3) << 6) | d;
  }
  if (offset !== out.length || bytesToBase64(out) !== value) throw new TypeError("Invalid canonical Base64 input");
  return out;
}
