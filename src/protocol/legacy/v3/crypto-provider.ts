/**
 * Legacy V3 cryptographic primitives.
 *
 * This module is intentionally isolated under protocol/legacy/v3. New
 * protocol implementations must use the registered Majik Key KEM adapter,
 * KDF handler, and AEAD handler contracts instead of importing this module.
 */
import { AES } from "@stablelib/aes";
import { GCM } from "@stablelib/gcm";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export const IV_LENGTH = 12;

export function generateRandomBytes(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 1) {
    throw new TypeError("Random byte length must be a positive safe integer");
  }
  const output = new Uint8Array(length);
  crypto.getRandomValues(output);
  return output;
}

export function aesGcmEncrypt(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  const aes = new AES(keyBytes);
  const gcm = new GCM(aes);
  try {
    return gcm.seal(iv, plaintext);
  } finally {
    gcm.clean();
    aes.clean();
  }
}

export function aesGcmDecrypt(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array | null {
  const aes = new AES(keyBytes);
  const gcm = new GCM(aes);
  try {
    return gcm.open(iv, ciphertext);
  } finally {
    gcm.clean();
    aes.clean();
  }
}

export function mlKemEncapsulate(recipientPublicKey: Uint8Array): {
  sharedSecret: Uint8Array;
  cipherText: Uint8Array;
} {
  return ml_kem768.encapsulate(recipientPublicKey);
}

export function mlKemDecapsulate(
  cipherText: Uint8Array,
  recipientSecretKey: Uint8Array,
): Uint8Array {
  return ml_kem768.decapsulate(cipherText, recipientSecretKey);
}
