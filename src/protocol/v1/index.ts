export type * from "./types.js";
export {
  MJKMSG_MAGIC,
  MJKMSG_V1_PROTOCOL_VERSION,
  MJKMSG_V1_SCHEMA_VERSION,
  MJKMSG_V1_MAX_RECIPIENTS,
  MJKMSG_V1_MAX_METADATA_BYTES,
  MJKMSG_V1_MAX_PLAINTEXT_BYTES,
  MJKMSG_V1_MAX_IDENTITY_TEXT_BYTES,
  MJKMSG_V1_MAX_CONTENT_TYPE_BYTES,
  MJKMSG_V1_MAX_ALGORITHM_ID_BYTES,
  MJKMSG_V1_MAX_CBOR_ITEMS,
  MJKMSG_V1_MAX_CIPHERTEXT_BYTES,
  MJKMSG_V1_MAX_ENVELOPE_BYTES,
  encodeMJKMSGV1Envelope,
  decodeMJKMSGV1Envelope,
  validateMJKMSGV1Envelope,
  toMJKMSGV1IdentityCBORValue,
  toMJKMSGV1RecipientCBORValue,
  toMJKMSGV1ContentCBORValue,
} from "./wire.js";
export type { MJKMSGV1WireOptions } from "./wire.js";

export {
  MJKMSG_V1_DEFAULT_KEM_KEY_ID,
  MJKMSG_V1_KEM_KEY_ID,
  encryptMJKMSGV1Shared,
  encryptMJKMSGV1PerRecipient,
  encryptMJKMSGV1SharedToMJKMSG,
  decryptMJKMSGV1,
  serializeMJKMSGV1Envelope,
  parseMJKMSGV1Envelope,
} from "./encryption.js";
export type {
  MJKMSGV1RecipientPublicKey,
  MJKMSGV1RecipientPrivateKey,
  MJKMSGV1CompressionOptions,
  MJKMSGV1EncryptOptions,
  MJKMSGV1DecryptOptions,
} from "./encryption.js";
