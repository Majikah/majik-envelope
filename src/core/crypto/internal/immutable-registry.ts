/** Immutable registry with a private backing map and frozen list snapshots. */
/** Base class for read-only handler registries with unique stable identifiers. */
export class ImmutableHandlerRegistry<T> {
  readonly #handlers: ReadonlyMap<string, T>;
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
  get(id: string): T | undefined { return this.#handlers.get(id); }
  has(id: string): boolean { return this.#handlers.has(id); }
  list(): readonly T[] { return Object.freeze([...this.#handlers.values()]); }
}
