import { KeyId } from "@majikah/majik-key";
import { COMPRESSION_CODEC_REGISTRY } from "../compression/registry.js";
import { ZSTD_COMPRESSION_ID } from "../compression/zstd.js";
import { AES_256_GCM_ID } from "../encryption/aes-256-gcm.js";
import { ENCRYPTION_HANDLER_REGISTRY } from "../encryption/registry.js";
import { HASH_ALGORITHM_ID, HASH_HANDLER_REGISTRY } from "../hash/registry.js";
import { HKDF_SHA256_ID } from "../kdf/hkdf-sha256.js";
import { KEY_DERIVATION_HANDLER_REGISTRY } from "../kdf/registry.js";
import { KEM_HANDLER_REGISTRY } from "../kem/registry.js";
import { CryptoSuiteRegistry } from "./registry.js";
import type { CryptoSuiteV1 } from "./types.js";

/** Initial reviewed MJKMSG V1 suite; compression remains opt-in. */
export const MJKMSG_V1_DEFAULT_SUITE: CryptoSuiteV1 = Object.freeze({
  id: "suite:mjkmsg-v1-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-v1",
  protocolVersion: 1,
  kemKeyId: KeyId.ML_KEM_768,
  kdf: HKDF_SHA256_ID,
  encryption: AES_256_GCM_ID,
  hash: HASH_ALGORITHM_ID.SHA_256,
  compressionAlgorithms: Object.freeze([ZSTD_COMPRESSION_ID]),
});

/** Immutable registry of cryptographic suites authorized for MJKMSG V1. */
/** Immutable registry of cryptographic suites authorized for MJKMSG V1. */
export const MJKMSG_V1_CRYPTO_SUITE_REGISTRY = new CryptoSuiteRegistry(
  [MJKMSG_V1_DEFAULT_SUITE],
  {
    kems: KEM_HANDLER_REGISTRY,
    encryptions: ENCRYPTION_HANDLER_REGISTRY,
    kdfs: KEY_DERIVATION_HANDLER_REGISTRY,
    hashes: HASH_HANDLER_REGISTRY,
    compressions: COMPRESSION_CODEC_REGISTRY,
  },
);
