export {
  DEFAULT_CBOR_MAX_BYTES,
  DEFAULT_CBOR_MAX_DEPTH,
  DEFAULT_CBOR_MAX_ITEMS,
  DEFAULT_CBOR_MAX_BYTE_STRING_BYTES,
  DEFAULT_CBOR_MAX_TEXT_STRING_BYTES,
  encodeDeterministicCbor,
  decodeDeterministicCbor,
} from "./deterministic-cbor.js";
export type {
  CborInteger,
  DeterministicCborLimits,
  DeterministicCborValue,
} from "./deterministic-cbor.js";
