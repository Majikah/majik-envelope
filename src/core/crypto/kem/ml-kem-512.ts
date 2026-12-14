import {
  KEY_ALGORITHMS, KeyId,
} from "@majikah/majik-key";
import { ml_kem512 } from "@noble/post-quantum/ml-kem.js";
import { assertByteArray } from "../registry-utils.js";
import { secureFill } from "../zeroize.js";
import type { KEMDecapsulateInput, KEMEncapsulateInput, KEMHandler } from "./handler.js";

const definition = KEY_ALGORITHMS[KeyId.ML_KEM_512];
/** ML-KEM-512 encapsulation public-key size in bytes. */
export const ML_KEM_512_PUBLIC_KEY_BYTES = 800;
/** ML-KEM-512 decapsulation secret-key size in bytes. */
export const ML_KEM_512_SECRET_KEY_BYTES = 1632;
/** ML-KEM-512 encapsulation ciphertext size in bytes. */
export const ML_KEM_512_ENCAPSULATION_BYTES = 768;
/** ML-KEM-512 shared-secret size in bytes. */
export const ML_KEM_512_SHARED_SECRET_BYTES = 32;

/** ML-KEM-512 adapter backed by the same primitive used by Majik Key key generation. */
export const ML_KEM_512_HANDLER: KEMHandler<typeof KeyId.ML_KEM_512> = Object.freeze({
  keyId: KeyId.ML_KEM_512,
  name: "ML-KEM-512",
  standard: definition.standard,
  status: definition.status,
  sizes: Object.freeze({
    publicKey: ML_KEM_512_PUBLIC_KEY_BYTES,
    secretKey: ML_KEM_512_SECRET_KEY_BYTES,
    encapsulation: ML_KEM_512_ENCAPSULATION_BYTES,
    sharedSecret: ML_KEM_512_SHARED_SECRET_BYTES,
  }),
  encapsulate({ publicKey }: KEMEncapsulateInput) {
    assertByteArray(publicKey, "ML-KEM-512 publicKey");
    if (publicKey.byteLength !== ML_KEM_512_PUBLIC_KEY_BYTES) {
      throw new TypeError(`ML-KEM-512 public key must be ${ML_KEM_512_PUBLIC_KEY_BYTES} bytes (got ${publicKey.byteLength})`);
    }
    const result = ml_kem512.encapsulate(publicKey);
    if (
      !(result.cipherText instanceof Uint8Array) ||
      !(result.sharedSecret instanceof Uint8Array) ||
      result.cipherText.byteLength !== ML_KEM_512_ENCAPSULATION_BYTES ||
      result.sharedSecret.byteLength !== ML_KEM_512_SHARED_SECRET_BYTES
    ) {
      if (result.sharedSecret instanceof Uint8Array) secureFill(result.sharedSecret);
      throw new TypeError("ML-KEM-512 returned invalid encapsulation output");
    }
    return { encapsulation: result.cipherText, sharedSecret: result.sharedSecret };
  },
  decapsulate({ encapsulation, secretKey }: KEMDecapsulateInput) {
    assertByteArray(encapsulation, "ML-KEM-512 encapsulation");
    assertByteArray(secretKey, "ML-KEM-512 secretKey");
    if (encapsulation.byteLength !== ML_KEM_512_ENCAPSULATION_BYTES) {
      throw new TypeError(`ML-KEM-512 encapsulation must be ${ML_KEM_512_ENCAPSULATION_BYTES} bytes (got ${encapsulation.byteLength})`);
    }
    if (secretKey.byteLength !== ML_KEM_512_SECRET_KEY_BYTES) {
      throw new TypeError(`ML-KEM-512 secret key must be ${ML_KEM_512_SECRET_KEY_BYTES} bytes (got ${secretKey.byteLength})`);
    }
    const sharedSecret = ml_kem512.decapsulate(encapsulation, secretKey);
    if (!(sharedSecret instanceof Uint8Array) || sharedSecret.byteLength !== ML_KEM_512_SHARED_SECRET_BYTES) {
      secureFill(sharedSecret);
      throw new TypeError("ML-KEM-512 returned an invalid shared-secret length");
    }
    return sharedSecret;
  },
});
