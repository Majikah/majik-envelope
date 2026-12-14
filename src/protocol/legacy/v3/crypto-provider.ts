/**
 * Legacy V3 cryptographic primitives.
 *
 * The historical V3 wire format remains isolated in this namespace. ML-KEM is
 * delegated to Majik Key so the package has one authoritative KEM source.
 */
import { AES } from "@stablelib/aes";
import { GCM } from "@stablelib/gcm";
import {
  mlKemDecapsulate as majikKeyMlKemDecapsulate,
  mlKemEncapsulate as majikKeyMlKemEncapsulate,
} from "@majikah/majik-key";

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
  let gcm: GCM | undefined;
  try {
    gcm = new GCM(aes);
    return gcm.seal(iv, plaintext);
  } finally {
    gcm?.clean();
    aes.clean();
  }
}

export function aesGcmDecrypt(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array | null {
  const aes = new AES(keyBytes);
  let gcm: GCM | undefined;
  try {
    gcm = new GCM(aes);
    return gcm.open(iv, ciphertext);
  } finally {
    gcm?.clean();
    aes.clean();
  }
}

export function mlKemEncapsulate(recipientPublicKey: Uint8Array): {
  sharedSecret: Uint8Array;
  cipherText: Uint8Array;
} {
  return majikKeyMlKemEncapsulate(recipientPublicKey);
}

export function mlKemDecapsulate(
  cipherText: Uint8Array,
  recipientSecretKey: Uint8Array,
): Uint8Array {
  return majikKeyMlKemDecapsulate(cipherText, recipientSecretKey);
}
