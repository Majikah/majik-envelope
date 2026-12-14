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

/** Shared V1 suite profile for the supported ML-KEM and X25519 combinations. */
function makeSuite(kemKeyId: KeyId, kemName: string): CryptoSuiteV1 {
  return Object.freeze({
    id: `suite:mjkmsg-v1-${kemName}-x25519-hkdf-sha256-aes-256-gcm-sha-256-v1`,
    protocolVersion: 1,
    kemKeyId,
    keyAgreementKeyId: KeyId.X25519,
    kdf: HKDF_SHA256_ID,
    encryption: AES_256_GCM_ID,
    hash: HASH_ALGORITHM_ID.SHA_256,
    compressionAlgorithms: Object.freeze([ZSTD_COMPRESSION_ID]),
  });
}

/** MJKMSG V1 profile using ML-KEM-512 plus X25519. */
export const MJKMSG_V1_ML_KEM_512_SUITE = makeSuite(KeyId.ML_KEM_512, "ml-kem-512");
/** Default MJKMSG V1 profile: ML-KEM-768 plus X25519 and AES-256-GCM. */
export const MJKMSG_V1_DEFAULT_SUITE = makeSuite(KeyId.ML_KEM_768, "ml-kem-768");
/** MJKMSG V1 profile using ML-KEM-1024 plus X25519. */
export const MJKMSG_V1_ML_KEM_1024_SUITE = makeSuite(KeyId.ML_KEM_1024, "ml-kem-1024");

/** Immutable mapping from a requested Majik Key KEM ID to its reviewed V1 suite. */
export const MJKMSG_V1_SUITE_BY_KEM_KEY_ID: Readonly<Record<string, CryptoSuiteV1>> = Object.freeze({
  [KeyId.ML_KEM_512]: MJKMSG_V1_ML_KEM_512_SUITE,
  [KeyId.ML_KEM_768]: MJKMSG_V1_DEFAULT_SUITE,
  [KeyId.ML_KEM_1024]: MJKMSG_V1_ML_KEM_1024_SUITE,
});

/** Resolve a supported KEM ID to its immutable V1 profile. */
export function getMJKMSGV1SuiteForKem(kemKeyId: KeyId): CryptoSuiteV1 {
  const suite = MJKMSG_V1_SUITE_BY_KEM_KEY_ID[kemKeyId];
  if (!suite) throw new TypeError(`No approved MJKMSG V1 suite for KEM: ${String(kemKeyId)}`);
  return suite;
}

/** Immutable registry of cryptographic suites authorized for MJKMSG V1. */
export const MJKMSG_V1_CRYPTO_SUITE_REGISTRY = new CryptoSuiteRegistry(
  [
    MJKMSG_V1_ML_KEM_512_SUITE,
    MJKMSG_V1_DEFAULT_SUITE,
    MJKMSG_V1_ML_KEM_1024_SUITE,
  ],
  {
    kems: KEM_HANDLER_REGISTRY,
    encryptions: ENCRYPTION_HANDLER_REGISTRY,
    kdfs: KEY_DERIVATION_HANDLER_REGISTRY,
    hashes: HASH_HANDLER_REGISTRY,
    compressions: COMPRESSION_CODEC_REGISTRY,
  },
);
