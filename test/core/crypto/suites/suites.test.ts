import { KeyId } from "@majikah/majik-key";
import { describe, expect, it } from "vitest";
import {
  MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
  MJKMSG_V1_DEFAULT_SUITE,
  CryptoSuiteRegistry,
} from "../../../../src/core/crypto/suites/index.js";
import { KEM_HANDLER_REGISTRY } from "../../../../src/core/crypto/kem/index.js";
import { ENCRYPTION_HANDLER_REGISTRY } from "../../../../src/core/crypto/encryption/index.js";
import { KEY_DERIVATION_HANDLER_REGISTRY } from "../../../../src/core/crypto/kdf/index.js";
import { HASH_HANDLER_REGISTRY, HASH_ALGORITHM_ID } from "../../../../src/core/crypto/hash/index.js";
import { COMPRESSION_CODEC_REGISTRY, ZSTD_COMPRESSION_ID } from "../../../../src/core/crypto/compression/index.js";
import type { CryptoSuiteV1 } from "../../../../src/core/crypto/suites/types.js";

const dependencies = {
  kems: KEM_HANDLER_REGISTRY,
  encryptions: ENCRYPTION_HANDLER_REGISTRY,
  kdfs: KEY_DERIVATION_HANDLER_REGISTRY,
  hashes: HASH_HANDLER_REGISTRY,
  compressions: COMPRESSION_CODEC_REGISTRY,
};

describe("MJKMSG V1 crypto suites", () => {
  it("registers the initial V1 suite against its available primitive handlers", () => {
    const suite = MJKMSG_V1_CRYPTO_SUITE_REGISTRY.require(MJKMSG_V1_DEFAULT_SUITE.id);
    expect(suite).toEqual(MJKMSG_V1_DEFAULT_SUITE);
    expect(suite.protocolVersion).toBe(1);
    expect(suite.kemKeyId).toBe(KeyId.ML_KEM_768);
    expect(suite.keyAgreementKeyId).toBe(KeyId.X25519);
    expect(MJKMSG_V1_CRYPTO_SUITE_REGISTRY.list()).toHaveLength(3);
    expect(suite.kdf).toBe("kdf:hkdf-sha256");
    expect(suite.encryption).toBe("aead:aes-256-gcm");
    expect(suite.hash).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(suite.compressionAlgorithms).toEqual([ZSTD_COMPRESSION_ID]);
    expect(Object.isFrozen(suite)).toBe(true);
    expect(Object.isFrozen(suite.compressionAlgorithms)).toBe(true);
  });

  it("provides matching reviewed profiles for all implemented ML-KEM parameter sets", () => {
    expect(MJKMSG_V1_CRYPTO_SUITE_REGISTRY.list().map((entry) => entry.kemKeyId)).toEqual([
      KeyId.ML_KEM_512,
      KeyId.ML_KEM_768,
      KeyId.ML_KEM_1024,
    ]);
    for (const profile of MJKMSG_V1_CRYPTO_SUITE_REGISTRY.list()) {
      expect(profile.keyAgreementKeyId).toBe(KeyId.X25519);
      expect(profile.encryption).toBe("aead:aes-256-gcm");
      expect(profile.kdf).toBe("kdf:hkdf-sha256");
    }
  });

  it("fails closed for unknown suite IDs", () => {
    expect(() => MJKMSG_V1_CRYPTO_SUITE_REGISTRY.require("suite:unknown"))
      .toThrow(/Unsupported MJKMSG V1 crypto suite/);
  });

  it("rejects protocol versions other than V1 and unknown primitives", () => {
    const invalidVersion = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      protocolVersion: 2,
    } as unknown as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([invalidVersion], dependencies)).toThrow(/protocol version 1/);

    const unsupportedKeyAgreement = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      keyAgreementKeyId: KeyId.ED25519,
    } as unknown as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([unsupportedKeyAgreement], dependencies))
      .toThrow(/unsupported V1 key-agreement/);

    const unknownKem = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      kemKeyId: "pq:unknown-kem",
    } as unknown as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([unknownKem], dependencies)).toThrow(/unavailable KEM/);

    const unknownKdf = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      kdf: "kdf:unknown",
    } as unknown as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([unknownKdf], dependencies)).toThrow(/unavailable KDF/);

    const unknownAead = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      encryption: "aead:unknown",
    } as unknown as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([unknownAead], dependencies)).toThrow(/unavailable AEAD/);

    const unknownHash = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      hash: "hash:unknown",
    } as unknown as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([unknownHash], dependencies)).toThrow(/unavailable hash/);

    const unknownCompression = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      compressionAlgorithms: ["compression:unknown"],
    } as unknown as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([unknownCompression], dependencies)).toThrow(/unavailable compression codec/);
  });

  it("allows an explicit no-compression suite and rejects duplicate suite IDs/codecs", () => {
    const noCompression: CryptoSuiteV1 = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      id: "suite:mjkmsg-v1-no-compression-test",
      compressionAlgorithms: [],
    };
    const registry = new CryptoSuiteRegistry([noCompression], dependencies);
    expect(registry.require(noCompression.id).compressionAlgorithms).toEqual([]);

    expect(() => new CryptoSuiteRegistry([
      MJKMSG_V1_DEFAULT_SUITE,
      MJKMSG_V1_DEFAULT_SUITE,
    ], dependencies)).toThrow(/Duplicate crypto suite/);

    const duplicateCodecs = {
      ...MJKMSG_V1_DEFAULT_SUITE,
      compressionAlgorithms: [ZSTD_COMPRESSION_ID, ZSTD_COMPRESSION_ID],
    } as CryptoSuiteV1;
    expect(() => new CryptoSuiteRegistry([duplicateCodecs], dependencies)).toThrow(/duplicate compression algorithm/);
  });
});
