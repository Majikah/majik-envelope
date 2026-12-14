import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { assertByteArray, assertPositiveInteger } from "../registry-utils.js";
import { secureFill } from "../zeroize.js";
import type { KeyDerivationHandler, KeyDerivationInput } from "./handler.js";

export /** Stable namespaced identifier for HKDF using SHA-256. */
/** Stable namespaced identifier for HKDF using SHA-256. */
const HKDF_SHA256_ID = "kdf:hkdf-sha256" as const;
export /** SHA-256 output length in bytes. */
/** SHA-256 output length in bytes. */
const HKDF_SHA256_HASH_LENGTH = 32;
export /** Maximum output length permitted by this HKDF implementation. */
/** Maximum output length permitted by this HKDF implementation. */
const HKDF_SHA256_MAX_OUTPUT_BYTES = 255 * HKDF_SHA256_HASH_LENGTH;

/**
 * RFC 5869 HKDF-SHA-256 adapter. Empty salt/info are permitted by RFC 5869;
 * production protocol calls must bind the context in the info field.
 */
export const HKDF_SHA256_HANDLER: KeyDerivationHandler<typeof HKDF_SHA256_ID> =
  Object.freeze({
    id: HKDF_SHA256_ID,
    name: "HKDF-SHA-256",
    standard: "RFC 5869",
    derive(input: KeyDerivationInput): Uint8Array {
      assertByteArray(input.inputKeyMaterial, "HKDF inputKeyMaterial");
      assertByteArray(input.salt, "HKDF salt");
      assertByteArray(input.info, "HKDF info");
      assertPositiveInteger(input.length, "HKDF output length");
      if (input.inputKeyMaterial.byteLength === 0) {
        throw new TypeError("HKDF inputKeyMaterial must not be empty");
      }
      if (input.length > HKDF_SHA256_MAX_OUTPUT_BYTES) {
        throw new TypeError(`HKDF-SHA-256 output cannot exceed ${HKDF_SHA256_MAX_OUTPUT_BYTES} bytes`);
      }
      const pseudorandomKey = extract(sha256, input.inputKeyMaterial, input.salt);
      try {
        return expand(sha256, pseudorandomKey, input.info, input.length);
      } finally {
        secureFill(pseudorandomKey);
      }
    },
  });
