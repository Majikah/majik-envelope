// crypto-provider.ts from @majikah/majik-envelope
import * as ed25519 from "@stablelib/ed25519";
import ed2curve from "ed2curve";
import { AES } from "@stablelib/aes";
import { GCM } from "@stablelib/gcm";
import { deriveKey } from "@stablelib/pbkdf2";
import { hash, SHA256 } from "@stablelib/sha256";
import * as x25519 from "@stablelib/x25519";
import { arrayToBase64 } from "../utils.js";
import { argon2id } from "@noble/hashes/argon2.js";
import { ARGON2_PARAMS } from "./constants.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export const IV_LENGTH = 12;

export function generateRandomBytes(len: number): Uint8Array {
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return b;
}





export function aesGcmEncrypt(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  const aes = new AES(keyBytes);
  const gcm = new GCM(aes);
  return gcm.seal(iv, plaintext);
}

export function aesGcmDecrypt(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array | null {
  const aes = new AES(keyBytes);
  const gcm = new GCM(aes);
  return gcm.open(iv, ciphertext);
}



/**
 * ML-KEM encapsulation: generate a shared secret and ciphertext.
 *
 * The post-quantum replacement for X25519 ephemeral key exchange.
 * The sender calls this with the recipient's ML-KEM public key.
 * Only the holder of the corresponding ML-KEM secret key can decapsulate.
 *
 * @param recipientPublicKey - ML-KEM-768 public key (1184 bytes)
 * @returns { sharedSecret: 32 bytes, cipherText: 1088 bytes }
 *
 * Note: The noble library uses `cipherText` (camelCase T) — not `ciphertext`.
 */
export function mlKemEncapsulate(recipientPublicKey: Uint8Array): {
  sharedSecret: Uint8Array; // 32 bytes → use as AES-256-GCM key after hashing
  cipherText: Uint8Array; // 1088 bytes → send to recipient alongside encrypted message
} {
  return ml_kem768.encapsulate(recipientPublicKey);
}

/**
 * ML-KEM decapsulation: recover the shared secret from ciphertext.
 *
 * IMPORTANT: ML-KEM decapsulation NEVER throws on wrong key — it returns
 * a different (useless) shared secret instead. AES-GCM authentication will
 * catch this: decryption will fail with an auth tag mismatch.
 *
 * @param cipherText         - ML-KEM-768 ciphertext (1088 bytes)
 * @param recipientSecretKey - ML-KEM-768 secret key (2400 bytes)
 * @returns sharedSecret (32 bytes)
 */
export function mlKemDecapsulate(
  cipherText: Uint8Array,
  recipientSecretKey: Uint8Array,
): Uint8Array {
  return ml_kem768.decapsulate(cipherText, recipientSecretKey);
}
