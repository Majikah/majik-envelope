import { MajikEnvelopeError } from "../../../core/error.js";
import type { EnvelopePayload, GroupKey, GroupPayload, SinglePayload } from "./types.js";

export const LEGACY_V3_FINGERPRINT_BYTES = 32;
export const LEGACY_V3_ML_KEM_CIPHERTEXT_BYTES = 1088;
export const LEGACY_V3_AES_KEY_BYTES = 32;
export const LEGACY_V3_IV_BYTES = 12;
export const LEGACY_V3_AUTH_TAG_BYTES = 16;
export const LEGACY_V3_MAX_CIPHERTEXT_BYTES = 90 * 1024 * 1024;
export const LEGACY_V3_MAX_RECIPIENTS = 128;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function snapshotLegacyV3Record(
  value: unknown,
  label: string,
  requiredKeys: readonly string[],
  optionalKeys: readonly string[] = [],
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new MajikEnvelopeError(label + " must be a plain object");
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new MajikEnvelopeError(label + " must not use a custom prototype");
  }
  const allowed = new Set([...requiredKeys, ...optionalKeys]);
  const keys = Reflect.ownKeys(value);
  if (
    keys.length < requiredKeys.length ||
    keys.some((key) => typeof key !== "string" || !allowed.has(key))
  ) {
    throw new MajikEnvelopeError(label + " contains missing or unexpected fields");
  }

  const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of keys as string[]) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      throw new MajikEnvelopeError(label + "." + key + " must be an enumerable own data property");
    }
    result[key] = descriptor.value;
  }
  for (const key of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(result, key)) {
      throw new MajikEnvelopeError(label + " is missing required field " + key);
    }
  }
  return result;
}

export function snapshotLegacyV3Array(value: unknown, label: string): readonly unknown[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > LEGACY_V3_MAX_RECIPIENTS) {
    throw new MajikEnvelopeError(label + " must contain between 1 and " + LEGACY_V3_MAX_RECIPIENTS + " entries");
  }
  const keys = Reflect.ownKeys(value);
  if (keys.length !== value.length + 1 || !keys.includes("length")) {
    throw new MajikEnvelopeError(label + " must be dense and must not contain custom properties");
  }
  const result: unknown[] = new Array(value.length);
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !descriptor.enumerable || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      throw new MajikEnvelopeError(label + " must not contain sparse or accessor-backed entries");
    }
    result[index] = descriptor.value;
  }
  return result;
}

export function validateLegacyV3Base64(
  value: unknown,
  label: string,
  expectedBytes: number,
  minimumBytes = expectedBytes,
  maximumBytes = expectedBytes,
): string {
  if (typeof value !== "string") {
    throw new MajikEnvelopeError(label + " must be canonical Base64");
  }
  const maximumCharacters = Math.ceil(maximumBytes / 3) * 4;
  const minimumCharacters = Math.ceil(minimumBytes / 3) * 4;
  if (value.length > maximumCharacters || value.length < minimumCharacters) {
    throw new MajikEnvelopeError(label + " exceeds its encoded size limit");
  }
  if (!BASE64_PATTERN.test(value)) {
    throw new MajikEnvelopeError(label + " must be canonical Base64");
  }
  let decoded: string;
  try {
    decoded = atob(value);
  } catch (error) {
    throw new MajikEnvelopeError(label + " failed Base64 decoding", error);
  }
  if (
    decoded.length < minimumBytes ||
    decoded.length > maximumBytes ||
    (minimumBytes === maximumBytes && decoded.length !== expectedBytes) ||
    btoa(decoded) !== value
  ) {
    throw new MajikEnvelopeError(label + " has an invalid decoded length or encoding");
  }
  return value;
}

export function normalizeLegacyV3Fingerprint(value: unknown, label: string): string {
  return validateLegacyV3Base64(value, label, LEGACY_V3_FINGERPRINT_BYTES);
}

export function normalizeLegacyV3Payload(value: unknown): EnvelopePayload {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new MajikEnvelopeError("Legacy V3 payload must be an object");
  }

  if (Object.prototype.hasOwnProperty.call(value, "keys")) {
    const payload = snapshotLegacyV3Record(value, "Legacy V3 group payload", [
      "iv",
      "ciphertext",
      "keys",
    ]);
    const iv = validateLegacyV3Base64(payload.iv, "Legacy V3 group IV", LEGACY_V3_IV_BYTES);
    const ciphertext = validateLegacyV3Base64(
      payload.ciphertext,
      "Legacy V3 group ciphertext",
      -1,
      LEGACY_V3_AUTH_TAG_BYTES,
      LEGACY_V3_MAX_CIPHERTEXT_BYTES,
    );
    const entries = snapshotLegacyV3Array(payload.keys, "Legacy V3 group keys");
    const seen = new Set<string>();
    const keys: GroupKey[] = [];
    for (let index = 0; index < entries.length; index += 1) {
      const entry = snapshotLegacyV3Record(entries[index], "Legacy V3 group key", [
        "fingerprint",
        "mlKemCipherText",
        "encryptedAesKey",
      ]);
      const fingerprint = normalizeLegacyV3Fingerprint(entry.fingerprint, "Legacy V3 recipient fingerprint");
      if (seen.has(fingerprint)) {
        throw new MajikEnvelopeError("Legacy V3 group contains duplicate recipient fingerprints");
      }
      seen.add(fingerprint);
      keys.push(Object.freeze({
        fingerprint,
        mlKemCipherText: validateLegacyV3Base64(
          entry.mlKemCipherText,
          "Legacy V3 ML-KEM ciphertext",
          LEGACY_V3_ML_KEM_CIPHERTEXT_BYTES,
        ),
        encryptedAesKey: validateLegacyV3Base64(
          entry.encryptedAesKey,
          "Legacy V3 encrypted AES key",
          LEGACY_V3_AES_KEY_BYTES,
        ),
      }));
    }
    return Object.freeze({
      iv,
      ciphertext,
      keys: Object.freeze(keys),
    }) as GroupPayload;
  }

  const payload = snapshotLegacyV3Record(value, "Legacy V3 single payload", [
    "iv",
    "ciphertext",
    "mlKemCipherText",
  ]);
  return Object.freeze({
    iv: validateLegacyV3Base64(payload.iv, "Legacy V3 IV", LEGACY_V3_IV_BYTES),
    ciphertext: validateLegacyV3Base64(
      payload.ciphertext,
      "Legacy V3 ciphertext",
      -1,
      LEGACY_V3_AUTH_TAG_BYTES,
      LEGACY_V3_MAX_CIPHERTEXT_BYTES,
    ),
    mlKemCipherText: validateLegacyV3Base64(
      payload.mlKemCipherText,
      "Legacy V3 ML-KEM ciphertext",
      LEGACY_V3_ML_KEM_CIPHERTEXT_BYTES,
    ),
  }) as SinglePayload;
}
