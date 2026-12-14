/** Independent hash-handler contracts for MJKMSG. */
export interface IncrementalHasher {
  update(data: Uint8Array): void;
  digest(): Uint8Array;
}
export interface HashHandler<Id extends string = string> {
  readonly id: Id;
  readonly name: string;
  readonly digestLengthBytes: number;
  digest(input: Uint8Array): Uint8Array;
  create(): IncrementalHasher;
}
export interface MajikHashHandlerOptions<Id extends string = string> {
  readonly id: Id;
  readonly name: string;
  readonly digestLengthBytes: number;
  readonly digest: (input: Uint8Array) => Uint8Array;
  readonly create: () => IncrementalHasher;
}
/** Immutable validating wrapper around a concrete hash primitive. */
export class MajikHashHandler<Id extends string = string> implements HashHandler<Id> {
  readonly id: Id;
  readonly name: string;
  readonly digestLengthBytes: number;
  readonly #digest: MajikHashHandlerOptions<Id>["digest"];
  readonly #create: MajikHashHandlerOptions<Id>["create"];

  constructor(options: MajikHashHandlerOptions<Id>) {
    if (!options || typeof options !== "object" ||
        typeof options.id !== "string" || !options.id ||
        typeof options.name !== "string" || !options.name.trim() ||
        !Number.isSafeInteger(options.digestLengthBytes) ||
        options.digestLengthBytes <= 0 ||
        typeof options.digest !== "function" ||
        typeof options.create !== "function") {
      throw new TypeError("Hash handler requires an id, name, positive digest length, digest, and create function");
    }
    this.id = options.id;
    this.name = options.name;
    this.digestLengthBytes = options.digestLengthBytes;
    this.#digest = options.digest;
    this.#create = options.create;
    Object.freeze(this);
  }

  digest(input: Uint8Array): Uint8Array {
    if (!(input instanceof Uint8Array)) throw new TypeError("Hash input must be a Uint8Array");
    const output = this.#digest(input);
    if (!(output instanceof Uint8Array) || output.byteLength !== this.digestLengthBytes) {
      throw new TypeError(`${this.name} handler returned an invalid digest length`);
    }
    return Uint8Array.from(output);
  }

  create(): IncrementalHasher {
    const writer = this.#create();
    if (!writer || typeof writer.update !== "function" || typeof writer.digest !== "function") {
      throw new TypeError(`${this.name} handler returned an invalid incremental writer`);
    }
    let finalized = false;
    return Object.freeze({
      update: (data: Uint8Array): void => {
        if (finalized) throw new Error(`${this.name} hasher is already finalized`);
        if (!(data instanceof Uint8Array)) throw new TypeError("Hash input must be a Uint8Array");
        if (data.byteLength > 0) writer.update(data);
      },
      digest: (): Uint8Array => {
        if (finalized) throw new Error(`${this.name} hasher is already finalized`);
        finalized = true;
        const output = writer.digest();
        if (!(output instanceof Uint8Array) || output.byteLength !== this.digestLengthBytes) {
          throw new TypeError(`${this.name} handler returned an invalid incremental digest length`);
        }
        return Uint8Array.from(output);
      },
    });
  }
}
