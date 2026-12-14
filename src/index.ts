/**
 * Public package exports.
 *
 * During the modernization window, MajikEnvelope remains an alias to the
 * isolated legacy V3 implementation so existing 0.3.x consumers continue to
 * work. The new MJKMSG V1 facade replaces this export only after its complete
 * writer and reader are implemented and validated.
 */
export {
  MajikEnvelope,
  MajikEnvelope as MajikEnvelopeV3,
} from "./protocol/legacy/v3/majik-envelope.js";
export type {
  MajikRecipient,
  MajikIdentity,
  EncryptOptions,
} from "./protocol/legacy/v3/majik-envelope.js";

export type * from "./core/types.js";
export type * from "./protocol/legacy/v3/types.js";

export * from "./core/error.js";
export { MessageEnvelope } from "./protocol/legacy/message-envelope.js";
export * from "./core/cbor/index.js";
export * from "./core/crypto/index.js";
export * from "./protocol/v1/index.js";
