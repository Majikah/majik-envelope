import { ImmutableHandlerRegistry } from "../internal/immutable-registry.js";
import { assertNonEmptyString } from "../registry-utils.js";
import { HKDF_SHA256_HANDLER } from "./hkdf-sha256.js";
import type { KeyDerivationHandler } from "./handler.js";

/** Immutable registry of key-derivation handlers approved by the package. */
/** Immutable registry of key-derivation handlers approved by the package. */
export class KeyDerivationHandlerRegistry extends ImmutableHandlerRegistry<KeyDerivationHandler> {
  /** Validate KDF identifiers and freeze the supplied implementations. */
  /** Validate KDF identifiers and freeze the supplied implementations. */
  constructor(handlers: readonly KeyDerivationHandler[]) {
    for (const handler of handlers) {
      if (!handler || typeof handler !== "object") {
        throw new TypeError("KDF registry entries must be handler objects");
      }
      assertNonEmptyString(handler.id, "KDF handler id");
      if (!handler.id.startsWith("kdf:")) {
        throw new TypeError(`KDF handler ID must use kdf: namespace: ${handler.id}`);
      }
      assertNonEmptyString(handler.name, `KDF handler ${handler.id} name`);
      assertNonEmptyString(handler.standard, `KDF handler ${handler.id} standard`);
      if (typeof handler.derive !== "function") {
        throw new TypeError(`KDF handler ${handler.id} must implement derive`);
      }
    }
    super(handlers, (handler) => handler.id, "KDF");
  }
}
/** Built-in immutable KDF handler registry. */
/** Built-in immutable KDF handler registry. */
export const KEY_DERIVATION_HANDLER_REGISTRY =
  new KeyDerivationHandlerRegistry([HKDF_SHA256_HANDLER]);
