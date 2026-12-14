import {
  KEY_ALGORITHMS, KeyId,
  mlKemDecapsulate as majikKeyMlKemDecapsulate,
  mlKemEncapsulate as majikKeyMlKemEncapsulate,
} from "@majikah/majik-key";
import { assertByteArray } from "../registry-utils.js";
import { secureFill } from "../zeroize.js";
import type { KEMDecapsulateInput, KEMEncapsulateInput, KEMHandler } from "./handler.js";

const definition = KEY_ALGORITHMS[KeyId.ML_KEM_768];
export /** ML-KEM-768 encapsulation public-key size in bytes. */
/** ML-KEM-768 encapsulation public-key size in bytes. */
const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
export /** ML-KEM-768 decapsulation secret-key size in bytes. */
/** ML-KEM-768 decapsulation secret-key size in bytes. */
const ML_KEM_768_SECRET_KEY_BYTES = 2400;
export /** ML-KEM-768 encapsulation ciphertext size in bytes. */
/** ML-KEM-768 encapsulation ciphertext size in bytes. */
const ML_KEM_768_ENCAPSULATION_BYTES = 1088;
export /** ML-KEM-768 shared-secret size in bytes. */
/** ML-KEM-768 shared-secret size in bytes. */
const ML_KEM_768_SHARED_SECRET_BYTES = 32;

/** ML-KEM-768 adapter backed only by Majik Key's exported primitive. */
export const ML_KEM_768_HANDLER: KEMHandler<typeof KeyId.ML_KEM_768> = Object.freeze({
  keyId: KeyId.ML_KEM_768,
  name: "ML-KEM-768",
  standard: definition.standard,
  status: definition.status,
  sizes: Object.freeze({
    publicKey: ML_KEM_768_PUBLIC_KEY_BYTES,
    secretKey: ML_KEM_768_SECRET_KEY_BYTES,
    encapsulation: ML_KEM_768_ENCAPSULATION_BYTES,
    sharedSecret: ML_KEM_768_SHARED_SECRET_BYTES,
  }),
  encapsulate({ publicKey }: KEMEncapsulateInput) {
    assertByteArray(publicKey, "ML-KEM-768 publicKey");
    if (publicKey.byteLength !== ML_KEM_768_PUBLIC_KEY_BYTES) {
      throw new TypeError(`ML-KEM-768 public key must be ${ML_KEM_768_PUBLIC_KEY_BYTES} bytes (got ${publicKey.byteLength})`);
    }
    const result = majikKeyMlKemEncapsulate(publicKey);
    if (!(result.cipherText instanceof Uint8Array) ||
        result.cipherText.byteLength !== ML_KEM_768_ENCAPSULATION_BYTES ||
        !(result.sharedSecret instanceof Uint8Array) ||
        result.sharedSecret.byteLength !== ML_KEM_768_SHARED_SECRET_BYTES) {
      if (result.sharedSecret instanceof Uint8Array) secureFill(result.sharedSecret);
      throw new TypeError("Majik Key returned invalid ML-KEM-768 encapsulation output");
    }
    return { encapsulation: result.cipherText, sharedSecret: result.sharedSecret };
  },
  decapsulate({ encapsulation, secretKey }: KEMDecapsulateInput) {
    assertByteArray(encapsulation, "ML-KEM-768 encapsulation");
    assertByteArray(secretKey, "ML-KEM-768 secretKey");
    if (encapsulation.byteLength !== ML_KEM_768_ENCAPSULATION_BYTES) {
      throw new TypeError(`ML-KEM-768 encapsulation must be ${ML_KEM_768_ENCAPSULATION_BYTES} bytes (got ${encapsulation.byteLength})`);
    }
    if (secretKey.byteLength !== ML_KEM_768_SECRET_KEY_BYTES) {
      throw new TypeError(`ML-KEM-768 secret key must be ${ML_KEM_768_SECRET_KEY_BYTES} bytes (got ${secretKey.byteLength})`);
    }
    const sharedSecret = majikKeyMlKemDecapsulate(encapsulation, secretKey);
    if (!(sharedSecret instanceof Uint8Array) || sharedSecret.byteLength !== ML_KEM_768_SHARED_SECRET_BYTES) {
      if (sharedSecret instanceof Uint8Array) secureFill(sharedSecret);
      throw new TypeError("Majik Key returned an invalid ML-KEM-768 shared-secret length");
    }
    return sharedSecret;
  },
});
