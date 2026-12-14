import {
  KEY_ALGORITHMS, KeyId,
} from "@majikah/majik-key";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { assertByteArray } from "../registry-utils.js";
import { secureFill } from "../zeroize.js";
import type { KEMDecapsulateInput, KEMEncapsulateInput, KEMHandler } from "./handler.js";

const definition = KEY_ALGORITHMS[KeyId.ML_KEM_1024];
/** ML-KEM-1024 encapsulation public-key size in bytes. */
export const ML_KEM_1024_PUBLIC_KEY_BYTES = 1568;
/** ML-KEM-1024 decapsulation secret-key size in bytes. */
export const ML_KEM_1024_SECRET_KEY_BYTES = 3168;
/** ML-KEM-1024 encapsulation ciphertext size in bytes. */
export const ML_KEM_1024_ENCAPSULATION_BYTES = 1568;
/** ML-KEM-1024 shared-secret size in bytes. */
export const ML_KEM_1024_SHARED_SECRET_BYTES = 32;

/** ML-KEM-1024 adapter backed by the same primitive used by Majik Key key generation. */
export const ML_KEM_1024_HANDLER: KEMHandler<typeof KeyId.ML_KEM_1024> = Object.freeze({
  keyId: KeyId.ML_KEM_1024,
  name: "ML-KEM-1024",
  standard: definition.standard,
  status: definition.status,
  sizes: Object.freeze({
    publicKey: ML_KEM_1024_PUBLIC_KEY_BYTES,
    secretKey: ML_KEM_1024_SECRET_KEY_BYTES,
    encapsulation: ML_KEM_1024_ENCAPSULATION_BYTES,
    sharedSecret: ML_KEM_1024_SHARED_SECRET_BYTES,
  }),
  encapsulate({ publicKey }: KEMEncapsulateInput) {
    assertByteArray(publicKey, "ML-KEM-1024 publicKey");
    if (publicKey.byteLength !== ML_KEM_1024_PUBLIC_KEY_BYTES) {
      throw new TypeError(`ML-KEM-1024 public key must be ${ML_KEM_1024_PUBLIC_KEY_BYTES} bytes (got ${publicKey.byteLength})`);
    }
    const result = ml_kem1024.encapsulate(publicKey);
    if (
      !(result.cipherText instanceof Uint8Array) ||
      !(result.sharedSecret instanceof Uint8Array) ||
      result.cipherText.byteLength !== ML_KEM_1024_ENCAPSULATION_BYTES ||
      result.sharedSecret.byteLength !== ML_KEM_1024_SHARED_SECRET_BYTES
    ) {
      if (result.sharedSecret instanceof Uint8Array) secureFill(result.sharedSecret);
      throw new TypeError("ML-KEM-1024 returned invalid encapsulation output");
    }
    return { encapsulation: result.cipherText, sharedSecret: result.sharedSecret };
  },
  decapsulate({ encapsulation, secretKey }: KEMDecapsulateInput) {
    assertByteArray(encapsulation, "ML-KEM-1024 encapsulation");
    assertByteArray(secretKey, "ML-KEM-1024 secretKey");
    if (encapsulation.byteLength !== ML_KEM_1024_ENCAPSULATION_BYTES) {
      throw new TypeError(`ML-KEM-1024 encapsulation must be ${ML_KEM_1024_ENCAPSULATION_BYTES} bytes (got ${encapsulation.byteLength})`);
    }
    if (secretKey.byteLength !== ML_KEM_1024_SECRET_KEY_BYTES) {
      throw new TypeError(`ML-KEM-1024 secret key must be ${ML_KEM_1024_SECRET_KEY_BYTES} bytes (got ${secretKey.byteLength})`);
    }
    const sharedSecret = ml_kem1024.decapsulate(encapsulation, secretKey);
    if (!(sharedSecret instanceof Uint8Array) || sharedSecret.byteLength !== ML_KEM_1024_SHARED_SECRET_BYTES) {
      secureFill(sharedSecret);
      throw new TypeError("ML-KEM-1024 returned an invalid shared-secret length");
    }
    return sharedSecret;
  },
});
