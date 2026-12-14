import { KeyId } from "@majikah/majik-key";
import { describe, expect, it } from "vitest";
import { getTestKey } from "../../helpers/crypto.js";
import { secureFillMany } from "../../../src/core/crypto/zeroize.js";
import {
  ML_KEM_512_HANDLER,
  ML_KEM_512_PUBLIC_KEY_BYTES,
  ML_KEM_512_SECRET_KEY_BYTES,
  ML_KEM_768_HANDLER,
  ML_KEM_768_PUBLIC_KEY_BYTES,
  ML_KEM_768_SECRET_KEY_BYTES,
  ML_KEM_1024_HANDLER,
  ML_KEM_1024_PUBLIC_KEY_BYTES,
  ML_KEM_1024_SECRET_KEY_BYTES,
  KEM_HANDLER_REGISTRY,
  KEMHandlerRegistry,
} from "../../../src/core/crypto/kem/index.js";
import type { KEMHandler } from "../../../src/core/crypto/kem/handler.js";
import {
  AES_256_GCM_HANDLER,
  AES_256_GCM_KEY_BYTES,
  AES_256_GCM_NONCE_BYTES,
} from "../../../src/core/crypto/encryption/index.js";
import { HKDF_SHA256_HANDLER } from "../../../src/core/crypto/kdf/index.js";

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(hex.match(/.{2}/g)!.map((byte) => Number.parseInt(byte, 16)));
}
function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

describe("MJKMSG cryptographic handlers", () => {
  describe("ML-KEM-768 adapter", () => {
    it("uses Majik Key for a real encapsulation/decapsulation round trip", async () => {
      const account = await getTestKey("mjkmsg-kem-adapter");
      let senderSecret: Uint8Array | undefined;
      let recipientSecret: Uint8Array | undefined;
      try {
        const publicKey = account.getPublicKey(KeyId.ML_KEM_768);
        const secretKey = account.getPrivateKey(KeyId.ML_KEM_768);
        const encapsulated = ML_KEM_768_HANDLER.encapsulate({ publicKey });
        senderSecret = encapsulated.sharedSecret;
        recipientSecret = ML_KEM_768_HANDLER.decapsulate({
          encapsulation: encapsulated.encapsulation,
          secretKey,
        });
        expect(encapsulated.encapsulation.byteLength).toBe(1088);
        expect(senderSecret.byteLength).toBe(32);
        expect(Array.from(recipientSecret)).toEqual(Array.from(senderSecret));
      } finally {
        secureFillMany(senderSecret, recipientSecret);
        account.lock();
      }
    });

    it("rejects malformed public, secret, and encapsulation lengths", () => {
      expect(() => ML_KEM_768_HANDLER.encapsulate({
        publicKey: new Uint8Array(ML_KEM_768_PUBLIC_KEY_BYTES - 1),
      })).toThrow(/public key must be 1184 bytes/);
      expect(() => ML_KEM_768_HANDLER.decapsulate({
        encapsulation: new Uint8Array(1088),
        secretKey: new Uint8Array(ML_KEM_768_SECRET_KEY_BYTES - 1),
      })).toThrow(/secret key must be 2400 bytes/);
      expect(() => ML_KEM_768_HANDLER.decapsulate({
        encapsulation: new Uint8Array(1087),
        secretKey: new Uint8Array(ML_KEM_768_SECRET_KEY_BYTES),
      })).toThrow(/encapsulation must be 1088 bytes/);
    });

    it("validates KEM purpose and status against Majik Key", () => {
      const signatureHandler = {
        ...ML_KEM_768_HANDLER,
        keyId: KeyId.ML_DSA_87,
      } as unknown as KEMHandler;
      expect(() => new KEMHandlerRegistry([signatureHandler])).toThrow(/not kem/);

      const unknownHandler = {
        ...ML_KEM_768_HANDLER,
        keyId: "pq:future-kem",
      } as unknown as KEMHandler;
      expect(() => new KEMHandlerRegistry([unknownHandler])).toThrow(/Unknown Majik Key algorithm/);

      const wrongStatusHandler = {
        ...ML_KEM_768_HANDLER,
        status: "experimental",
      } as unknown as KEMHandler;
      expect(() => new KEMHandlerRegistry([wrongStatusHandler])).toThrow(/does not match Majik Key/);

      expect(KEM_HANDLER_REGISTRY.get(KeyId.ML_KEM_768)).toBe(ML_KEM_768_HANDLER);
      expect(Object.isFrozen(KEM_HANDLER_REGISTRY.list())).toBe(true);
    });
  });

  describe("additional ML-KEM adapters", () => {
    const profiles = [
      {
        id: KeyId.ML_KEM_512,
        handler: ML_KEM_512_HANDLER,
        publicBytes: ML_KEM_512_PUBLIC_KEY_BYTES,
        secretBytes: ML_KEM_512_SECRET_KEY_BYTES,
        encapsulationBytes: 768,
      },
      {
        id: KeyId.ML_KEM_1024,
        handler: ML_KEM_1024_HANDLER,
        publicBytes: ML_KEM_1024_PUBLIC_KEY_BYTES,
        secretBytes: ML_KEM_1024_SECRET_KEY_BYTES,
        encapsulationBytes: 1568,
      },
    ] as const;

    for (const profile of profiles) {
      it(`round-trips ${profile.id} using the matching Majik Key account keypair`, async () => {
        const account = await getTestKey("mjkmsg-kem-" + profile.id, [profile.id]);
        let senderSecret: Uint8Array | undefined;
        let recipientSecret: Uint8Array | undefined;
        try {
          const publicKey = account.getPublicKey(profile.id);
          const secretKey = account.getPrivateKey(profile.id);
          const encapsulated = profile.handler.encapsulate({ publicKey });
          senderSecret = encapsulated.sharedSecret;
          recipientSecret = profile.handler.decapsulate({
            encapsulation: encapsulated.encapsulation,
            secretKey,
          });
          expect(publicKey.byteLength).toBe(profile.publicBytes);
          expect(secretKey.byteLength).toBe(profile.secretBytes);
          expect(encapsulated.encapsulation.byteLength).toBe(profile.encapsulationBytes);
          expect(senderSecret.byteLength).toBe(32);
          expect(Array.from(recipientSecret)).toEqual(Array.from(senderSecret));
        } finally {
          secureFillMany(senderSecret, recipientSecret);
          account.lock();
        }
      });
    }
  });

  describe("AES-256-GCM handler", () => {
    it("authenticates ciphertext and associated data", () => {
      const key = new Uint8Array(AES_256_GCM_KEY_BYTES).fill(7);
      const nonce = new Uint8Array(AES_256_GCM_NONCE_BYTES).fill(9);
      const associatedData = new TextEncoder().encode("MJKMSG/V1/test-header");
      const plaintext = new TextEncoder().encode("authenticated message");
      const ciphertext = AES_256_GCM_HANDLER.encrypt({
        key, nonce, plaintext, associatedData,
      });

      const decrypted = AES_256_GCM_HANDLER.decrypt({
        key, nonce, ciphertext, associatedData,
      });
      expect(decrypted).not.toBeNull();
      expect(new TextDecoder().decode(decrypted!)).toBe("authenticated message");

      expect(AES_256_GCM_HANDLER.decrypt({
        key, nonce, ciphertext,
        associatedData: new TextEncoder().encode("different-header"),
      })).toBeNull();

      const tampered = new Uint8Array(ciphertext);
      tampered[0] ^= 0x01;
      expect(AES_256_GCM_HANDLER.decrypt({
        key, nonce, ciphertext: tampered, associatedData,
      })).toBeNull();
    });

    it("rejects invalid key, nonce, and tag lengths", () => {
      expect(() => AES_256_GCM_HANDLER.encrypt({
        key: new Uint8Array(31),
        nonce: new Uint8Array(12),
        plaintext: new Uint8Array(),
        associatedData: new Uint8Array(),
      })).toThrow(/key must be 32 bytes/);
      expect(() => AES_256_GCM_HANDLER.encrypt({
        key: new Uint8Array(32),
        nonce: new Uint8Array(11),
        plaintext: new Uint8Array(),
        associatedData: new Uint8Array(),
      })).toThrow(/nonce must be 12 bytes/);
      expect(() => AES_256_GCM_HANDLER.decrypt({
        key: new Uint8Array(32),
        nonce: new Uint8Array(12),
        ciphertext: new Uint8Array(15),
        associatedData: new Uint8Array(),
      })).toThrow(/include a 16-byte authentication tag/);
    });
  });

  describe("HKDF-SHA-256 handler", () => {
    it("matches RFC 5869 test case 1", () => {
      const result = HKDF_SHA256_HANDLER.derive({
        inputKeyMaterial: new Uint8Array(22).fill(0x0b),
        salt: fromHex("000102030405060708090a0b0c"),
        info: fromHex("f0f1f2f3f4f5f6f7f8f9"),
        length: 42,
      });
      expect(toHex(result)).toBe(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
      );
    });

    it("rejects empty input key material and invalid output lengths", () => {
      expect(() => HKDF_SHA256_HANDLER.derive({
        inputKeyMaterial: new Uint8Array(),
        salt: new Uint8Array(),
        info: new Uint8Array(),
        length: 32,
      })).toThrow(/must not be empty/);
      expect(() => HKDF_SHA256_HANDLER.derive({
        inputKeyMaterial: new Uint8Array([1]),
        salt: new Uint8Array(),
        info: new Uint8Array(),
        length: 0,
      })).toThrow(/positive safe integer/);
      expect(() => HKDF_SHA256_HANDLER.derive({
        inputKeyMaterial: new Uint8Array([1]),
        salt: new Uint8Array(),
        info: new Uint8Array(),
        length: 8161,
      })).toThrow(/cannot exceed 8160 bytes/);
    });
  });
});
