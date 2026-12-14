import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import {
  assertByteLengthConstraint, assertNonEmptyString, assertPositiveInteger,
} from "../registry-utils.js";
import { AES_256_GCM_HANDLER } from "./aes-256-gcm.js";
import type { EncryptionHandler } from "./handler.js";

/** Immutable registry of AEAD implementations approved for envelope use. */
export class EncryptionHandlerRegistry extends ImmutableHandlerRegistry<EncryptionHandler> {
  /** Validate AEAD identifiers, metadata, and operation functions. */
  constructor(handlers: readonly EncryptionHandler[]) {
    for (const handler of handlers) {
      if (!handler || typeof handler !== "object") {
        throw new TypeError("Encryption registry entries must be handler objects");
      }
      assertNonEmptyString(handler.id, "Encryption handler id");
      if (!handler.id.startsWith("aead:")) {
        throw new TypeError(`Encryption handler ID must use aead: namespace: ${handler.id}`);
      }
      assertNonEmptyString(handler.name, `Encryption handler ${handler.id} name`);
      assertNonEmptyString(handler.standard, `Encryption handler ${handler.id} standard`);
      if (!handler.sizes || typeof handler.sizes !== "object") {
        throw new TypeError(`Encryption handler ${handler.id} must declare byte sizes`);
      }
      assertByteLengthConstraint(handler.sizes.key, `${handler.id}.key`);
      assertPositiveInteger(handler.sizes.nonce, `${handler.id}.nonce`);
      assertPositiveInteger(handler.sizes.tag, `${handler.id}.tag`);
      if (typeof handler.encrypt !== "function" || typeof handler.decrypt !== "function") {
        throw new TypeError(`Encryption handler ${handler.id} must implement encrypt and decrypt`);
      }
    }
    super(handlers, (handler) => handler.id, "encryption");
  }
}
/** Built-in authenticated-encryption handler registry. */
export const ENCRYPTION_HANDLER_REGISTRY =
  new EncryptionHandlerRegistry([AES_256_GCM_HANDLER]);
