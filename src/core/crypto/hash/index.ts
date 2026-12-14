export type { IncrementalHasher, HashHandler, MajikHashHandlerOptions } from "./handler.js";
export { MajikHashHandler } from "./handler.js";
export {
  HASH_ALGORITHM_ID, HASH_HANDLER_REGISTRY, HashHandlerRegistry, resolveHashAlgorithm,
} from "./registry.js";
export type { HashAlgorithmId, HashAlgorithmInfo } from "./registry.js";
export { HashValidator } from "./validator.js";
export type { HashDigestJSONInput, ParsedHashDigest } from "./validator.js";
export { MajikHash } from "./majik-hash.js";
export type {
  HashEntry, MajikHashBase64JSON, MajikHashCBOR, MajikHashJSON, MajikHashWriter,
} from "./majik-hash.js";
export {
  base64ToBytes, bytesToBase64, hashContent, hashContentWithAlgorithm, sha256Bytes,
} from "./legacy.js";
