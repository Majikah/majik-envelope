/**
 * Base class for read-only handler registries with unique stable identifiers,
 * private backing storage, and frozen list snapshots.
 */
export class ImmutableHandlerRegistry<T> {
  readonly #handlers: ReadonlyMap<string, T>;
  /** Validate unique identifiers, snapshot the handler set, and freeze the registry. */
  constructor(handlers: readonly T[], getId: (handler: T) => string, label: string) {
    const entries = new Map<string, T>();
    for (const handler of handlers) {
      const id = getId(handler);
      if (entries.has(id)) throw new TypeError(`Duplicate ${label} handler: ${id}`);
      entries.set(id, handler);
    }
    this.#handlers = entries;
    Object.freeze(this);
  }
  /** Return the handler registered under id, or undefined when absent. */
  get(id: string): T | undefined { return this.#handlers.get(id); }
  /** Return whether a handler with the supplied identifier is registered. */
  has(id: string): boolean { return this.#handlers.has(id); }
  /** Return a frozen snapshot of the registered handler values. */
  list(): readonly T[] { return Object.freeze([...this.#handlers.values()]); }
}
