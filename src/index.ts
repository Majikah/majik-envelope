/**
 * Public Majik Envelope API.
 *
 * New messages use MJKMSG V1. Legacy V3 is available through a read-only
 * compatibility adapter and is never selected as a fallback for malformed V1.
 */
export { MajikEnvelope, MJKMSG_SCANNER_PREFIX } from "./majik-envelope.js";
export { MajikEnvelopeV3 } from "./protocol/legacy/v3-reader.js";
export type { MajikEnvelopeV3JSON } from "./protocol/legacy/v3-reader.js";
export {
  parseMJKMSG,
  parseMJKMSGString,
  parseMJKMSGInput,
} from "./protocol/dispatch.js";
export type { ParsedMJKMSG } from "./protocol/dispatch.js";
export type {
  MajikIdentity,
  MajikRecipient,
} from "./protocol/legacy/v3/majik-envelope.js";

export type * from "./core/types.js";
export * from "./core/error.js";
export { MessageEnvelope } from "./protocol/legacy/message-envelope.js";
export * from "./core/crypto/index.js";
export * from "./protocol/v1/index.js";
