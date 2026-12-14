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

export /** Historical V3 AES-GCM nonce length in bytes. */
const IV_LENGTH = 12;

/** @internal Generate legacy V3 random byte material. */
export function generateRandomBytes(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 1) {
    throw new TypeError("Random byte length must be a positive safe integer");
  }
  const output = new Uint8Array(length);
  crypto.getRandomValues(output);
  return output;
}

/** @internal Historical V3 AES-GCM encryption primitive. */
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

/** @internal Historical V3 AES-GCM authenticated decryption primitive. */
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

/** @internal Historical V3 ML-KEM-768 encapsulation adapter. */
export function mlKemEncapsulate(recipientPublicKey: Uint8Array): {
  sharedSecret: Uint8Array;
  cipherText: Uint8Array;
} {
  return majikKeyMlKemEncapsulate(recipientPublicKey);
}

/** @internal Historical V3 ML-KEM-768 decapsulation adapter. */
export function mlKemDecapsulate(
  cipherText: Uint8Array,
  recipientSecretKey: Uint8Array,
): Uint8Array {
  return majikKeyMlKemDecapsulate(cipherText, recipientSecretKey);
}
