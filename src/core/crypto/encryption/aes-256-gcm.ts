import { AES } from "@stablelib/aes";
import { GCM } from "@stablelib/gcm";
import { assertByteArray, assertByteLength } from "../registry-utils.js";
import type { DecryptionInput, EncryptionHandler, EncryptionInput } from "./handler.js";

export /** Stable suite registry identifier for AES-256-GCM. */
/** Stable suite registry identifier for AES-256-GCM. */
const AES_256_GCM_ID = "aead:aes-256-gcm" as const;
export /** AES-256 key size in bytes. */
/** AES-256 key size in bytes. */
const AES_256_GCM_KEY_BYTES = 32;
export /** GCM nonce size in bytes for the MJKMSG profile. */
/** GCM nonce size in bytes for the MJKMSG profile. */
const AES_256_GCM_NONCE_BYTES = 12;
export /** Complete GCM authentication tag size in bytes. */
/** Complete GCM authentication tag size in bytes. */
const AES_256_GCM_TAG_BYTES = 16;

function validateCommon(key: Uint8Array, nonce: Uint8Array, associatedData: Uint8Array): void {
  assertByteArray(key, "AES-256-GCM key");
  assertByteArray(nonce, "AES-256-GCM nonce");
  assertByteArray(associatedData, "AES-256-GCM associatedData");
  assertByteLength(key, AES_256_GCM_KEY_BYTES, "AES-256-GCM key");
  assertByteLength(nonce, AES_256_GCM_NONCE_BYTES, "AES-256-GCM nonce");
}

/** AES-256-GCM with mandatory AAD support and primitive-state cleanup. */
export const AES_256_GCM_HANDLER: EncryptionHandler<typeof AES_256_GCM_ID> = Object.freeze({
  id: AES_256_GCM_ID,
  name: "AES-256-GCM",
  standard: "NIST SP 800-38D",
  sizes: Object.freeze({
    key: AES_256_GCM_KEY_BYTES,
    nonce: AES_256_GCM_NONCE_BYTES,
    tag: AES_256_GCM_TAG_BYTES,
  }),
  encrypt(input: EncryptionInput): Uint8Array {
    validateCommon(input.key, input.nonce, input.associatedData);
    assertByteArray(input.plaintext, "AES-256-GCM plaintext");
    const aes = new AES(input.key);
    let gcm: GCM | undefined;
    try {
      gcm = new GCM(aes);
      return gcm.seal(input.nonce, input.plaintext, input.associatedData);
    } finally {
      gcm?.clean();
      aes.clean();
    }
  },
  decrypt(input: DecryptionInput): Uint8Array | null {
    validateCommon(input.key, input.nonce, input.associatedData);
    assertByteArray(input.ciphertext, "AES-256-GCM ciphertext");
    if (input.ciphertext.byteLength < AES_256_GCM_TAG_BYTES) {
      throw new TypeError("AES-256-GCM ciphertext must include a 16-byte authentication tag");
    }
    const aes = new AES(input.key);
    let gcm: GCM | undefined;
    try {
      gcm = new GCM(aes);
      return gcm.open(input.nonce, input.ciphertext, input.associatedData);
    } finally {
      gcm?.clean();
      aes.clean();
    }
  },
});
