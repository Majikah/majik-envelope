import { describe, expect, it } from "vitest";
import { ImmutableHandlerRegistry } from "../../../src/core/crypto/internal/immutable-registry.js";
import {
  AES_256_GCM_HANDLER,
  EncryptionHandlerRegistry,
} from "../../../src/core/crypto/encryption/index.js";
import {
  HKDF_SHA256_HANDLER,
  KeyDerivationHandlerRegistry,
} from "../../../src/core/crypto/kdf/index.js";
import { ML_KEM_768_HANDLER, KEMHandlerRegistry } from "../../../src/core/crypto/kem/index.js";
import type { EncryptionHandler } from "../../../src/core/crypto/encryption/handler.js";
import type { KeyDerivationHandler } from "../../../src/core/crypto/kdf/handler.js";

describe("immutable cryptographic registries", () => {
  it("rejects duplicate identifiers and exposes only frozen snapshots", () => {
    expect(() => new ImmutableHandlerRegistry(
      [{ id: "alpha" }, { id: "alpha" }],
      (entry) => entry.id,
      "test",
    )).toThrow(/Duplicate test handler/);

    const registry = new ImmutableHandlerRegistry([{ id: "alpha" }], (entry) => entry.id, "test");
    expect(registry.has("alpha")).toBe(true);
    expect(registry.get("alpha")).toEqual({ id: "alpha" });
    expect(Object.isFrozen(registry.list())).toBe(true);
    expect(Object.isFrozen(registry)).toBe(true);
  });

  it("rejects duplicate KEM, AEAD, and KDF identifiers", () => {
    expect(() => new KEMHandlerRegistry([ML_KEM_768_HANDLER, ML_KEM_768_HANDLER]))
      .toThrow(/Duplicate KEM handler/);
    expect(() => new EncryptionHandlerRegistry([AES_256_GCM_HANDLER, AES_256_GCM_HANDLER]))
      .toThrow(/Duplicate encryption handler/);
    expect(() => new KeyDerivationHandlerRegistry([HKDF_SHA256_HANDLER, HKDF_SHA256_HANDLER]))
      .toThrow(/Duplicate KDF handler/);
  });

  it("rejects invalid namespaces and incomplete handler declarations", () => {
    const invalidAead = {
      ...AES_256_GCM_HANDLER,
      id: "aes-256-gcm",
    } as unknown as EncryptionHandler;
    expect(() => new EncryptionHandlerRegistry([invalidAead])).toThrow(/aead: namespace/);

    const invalidKdf = {
      ...HKDF_SHA256_HANDLER,
      id: "hkdf-sha256",
    } as unknown as KeyDerivationHandler;
    expect(() => new KeyDerivationHandlerRegistry([invalidKdf])).toThrow(/kdf: namespace/);
  });
});
