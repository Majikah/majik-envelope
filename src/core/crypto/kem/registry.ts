import { getAlgorithm } from "@majikah/majik-key";
import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import { assertByteLengthConstraint, assertNonEmptyString } from "../registry-utils.js";
import { ML_KEM_512_HANDLER } from "./ml-kem-512.js";
import { ML_KEM_768_HANDLER } from "./ml-kem-768.js";
import { ML_KEM_1024_HANDLER } from "./ml-kem-1024.js";
import type { KEMHandler } from "./handler.js";

export /** Options controlling construction of the immutable KEM handler registry. */
/** Options controlling construction of the immutable KEM handler registry. */
interface KEMHandlerRegistryOptions {
  readonly allowExperimental?: boolean;
}

/** Immutable KEM registry validated against Majik Key metadata. */
/** Immutable registry that validates KEM identifiers, sizes, and operations. */
/** Immutable registry that validates KEM identifiers, sizes, and operations. */
export class KEMHandlerRegistry extends ImmutableHandlerRegistry<KEMHandler> {
  constructor(handlers: readonly KEMHandler[], options: KEMHandlerRegistryOptions = {}) {
    for (const handler of handlers) {
      if (!handler || typeof handler !== "object") {
        throw new TypeError("KEM registry entries must be handler objects");
      }
      assertNonEmptyString(handler.keyId, "KEM handler keyId");
      const definition = getAlgorithm(handler.keyId);
      if (!definition) throw new TypeError(`Unknown Majik Key algorithm: ${String(handler.keyId)}`);
      if (definition.purpose !== "kem") {
        throw new TypeError(`Majik Key algorithm ${handler.keyId} has purpose ${definition.purpose}, not kem`);
      }
      if (!definition.implemented) throw new TypeError(`Majik Key algorithm ${handler.keyId} has no implementation`);
      if (definition.status !== "stable" &&
          !(options.allowExperimental && definition.status === "experimental")) {
        throw new TypeError(`Majik Key algorithm ${handler.keyId} has disallowed status ${definition.status}`);
      }
      if (handler.status !== definition.status) {
        throw new TypeError(`KEM handler status for ${handler.keyId} does not match Majik Key registry metadata`);
      }
      assertNonEmptyString(handler.name, `KEM handler ${handler.keyId} name`);
      assertNonEmptyString(handler.standard, `KEM handler ${handler.keyId} standard`);
      if (!handler.sizes || typeof handler.sizes !== "object") {
        throw new TypeError(`KEM handler ${handler.keyId} must declare byte sizes`);
      }
      assertByteLengthConstraint(handler.sizes.publicKey, `${handler.keyId}.publicKey`);
      assertByteLengthConstraint(handler.sizes.secretKey, `${handler.keyId}.secretKey`);
      assertByteLengthConstraint(handler.sizes.encapsulation, `${handler.keyId}.encapsulation`);
      assertByteLengthConstraint(handler.sizes.sharedSecret, `${handler.keyId}.sharedSecret`);
      if (typeof handler.encapsulate !== "function" || typeof handler.decapsulate !== "function") {
        throw new TypeError(`KEM handler ${handler.keyId} must implement encapsulate and decapsulate`);
      }
    }
    super(handlers, (handler) => handler.keyId, "KEM");
  }
}
/** Built-in immutable KEM registry, including the three standardized ML-KEM parameter sets. */
/** Built-in immutable KEM registry, including ML-KEM-768. */
export const KEM_HANDLER_REGISTRY = new KEMHandlerRegistry([ML_KEM_512_HANDLER, ML_KEM_768_HANDLER, ML_KEM_1024_HANDLER]);
