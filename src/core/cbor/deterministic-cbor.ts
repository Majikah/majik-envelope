import { MajikEnvelopeError } from "../error.js";

/** Default maximum encoded CBOR payload size in bytes. */
export const DEFAULT_CBOR_MAX_BYTES = 68_157_456;
/** Default maximum nested array/map depth. */
export const DEFAULT_CBOR_MAX_DEPTH = 4;
/** Default aggregate item budget across all CBOR containers. */
export const DEFAULT_CBOR_MAX_ITEMS = 4_096;
/** Default maximum size for one decoded CBOR byte string. */
export const DEFAULT_CBOR_MAX_BYTE_STRING_BYTES = 67_108_880;
/** Default maximum UTF-8 byte size for one CBOR text string. */
export const DEFAULT_CBOR_MAX_TEXT_STRING_BYTES = 256;

const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/** Unsigned CBOR integer represented without unsafe JavaScript number coercion. */
export type CborInteger = number | bigint;
/** Value model supported by the restricted deterministic MJKMSG CBOR codec. */
export type DeterministicCborValue =
  | null
  | boolean
  | string
  | Uint8Array
  | CborInteger
  | readonly DeterministicCborValue[]
  | ReadonlyMap<CborInteger, DeterministicCborValue>;

/** Caller-overridable bounds applied before encoding allocations and during decoding. */
export interface DeterministicCborLimits {
  readonly maxBytes?: number;
  readonly maxDepth?: number;
  readonly maxItems?: number;
  readonly maxByteStringBytes?: number;
  readonly maxTextStringBytes?: number;
}

interface ResolvedLimits {
  readonly maxBytes: number;
  readonly maxDepth: number;
  readonly maxItems: number;
  readonly maxByteStringBytes: number;
  readonly maxTextStringBytes: number;
}

function resolveLimits(limits: DeterministicCborLimits = {}): ResolvedLimits {
  if (!limits || typeof limits !== "object" || Array.isArray(limits)) {
    throw new TypeError("CBOR limits must be a plain object");
  }
  const prototype = Object.getPrototypeOf(limits);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("CBOR limits must not use a custom prototype");
  }

  const defaults: ResolvedLimits = {
    maxBytes: DEFAULT_CBOR_MAX_BYTES,
    maxDepth: DEFAULT_CBOR_MAX_DEPTH,
    maxItems: DEFAULT_CBOR_MAX_ITEMS,
    maxByteStringBytes: DEFAULT_CBOR_MAX_BYTE_STRING_BYTES,
    maxTextStringBytes: DEFAULT_CBOR_MAX_TEXT_STRING_BYTES,
  };
  const allowed = new Set(Object.keys(defaults));
  const values: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  const keys = Reflect.ownKeys(limits);
  if (keys.some((key) => typeof key !== "string" || !allowed.has(key))) {
    throw new TypeError("CBOR limits contain unknown properties");
  }
  for (const key of keys as (keyof ResolvedLimits)[]) {
    const descriptor = Object.getOwnPropertyDescriptor(limits, key);
    if (
      !descriptor ||
      !descriptor.enumerable ||
      !Object.prototype.hasOwnProperty.call(descriptor, "value")
    ) {
      throw new TypeError("CBOR limit " + key + " must be an own data property");
    }
    values[key] = descriptor.value;
  }

  const resolved = {} as { -readonly [K in keyof ResolvedLimits]: ResolvedLimits[K] };
  for (const name of Object.keys(defaults) as (keyof ResolvedLimits)[]) {
    const value = values[name] === undefined ? defaults[name] : values[name];
    if (
      !Number.isSafeInteger(value) ||
      (value as number) <= 0 ||
      (value as number) > defaults[name]
    ) {
      throw new TypeError(
        "CBOR " + name + " must be a positive safe integer no greater than " + defaults[name],
      );
    }
    resolved[name] = value as number;
  }
  return resolved;
}

function asUnsignedBigInt(value: CborInteger, label: string): bigint {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError(label + " must be a non-negative safe integer or bigint");
    }
    return BigInt(value);
  }
  if (typeof value !== "bigint" || value < 0n || value > MAX_UINT64) {
    throw new TypeError(label + " must be between 0 and 2^64-1");
  }
  return value;
}

function toLength(value: bigint, label: string): number {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new TypeError(label + " exceeds the safe allocation range");
  }
  return Number(value);
}

function assertWellFormedUtf16(value: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new TypeError("Text contains an unpaired high surrogate");
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new TypeError("Text contains an unpaired low surrogate");
    }
  }
}

function utf8ByteLength(value: string, maximum: number, label: string): number {
  // Every UTF-16 code unit contributes at least one UTF-8 byte. This cheap
  // lower bound avoids allocating or scanning arbitrarily long attacker text.
  if (value.length > maximum) {
    throw new RangeError(label + " exceeds the configured UTF-8 byte limit");
  }
  assertWellFormedUtf16(value);
  let total = 0;
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit <= 0x7f) total += 1;
    else if (unit <= 0x7ff) total += 2;
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      total += 4;
      index += 1;
    } else total += 3;
    if (total > maximum) {
      throw new RangeError(label + " exceeds the configured UTF-8 byte limit");
    }
  }
  return total;
}

function snapshotByteArray(value: unknown, label: string, maximumBytes: number): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(label + " must be a Uint8Array");
  }
  if (!(value.buffer instanceof ArrayBuffer)) {
    throw new TypeError(label + " must not be backed by shared memory");
  }
  const length = value.byteLength;
  if (length > maximumBytes) {
    throw new TypeError(label + " exceeds the configured byte limit");
  }
  const snapshot = new Uint8Array(length);
  for (let index = 0; index < length; index += 1) {
    snapshot[index] = value[index]!;
  }
  return snapshot;
}

function headBytes(major: number, argument: bigint): Uint8Array {
  if (argument < 0n || argument > MAX_UINT64) {
    throw new TypeError("CBOR argument is outside the unsigned 64-bit range");
  }
  if (argument < 24n) return Uint8Array.of((major << 5) | Number(argument));
  if (argument <= 0xffn) return Uint8Array.of((major << 5) | 24, Number(argument));
  if (argument <= 0xffffn) {
    return Uint8Array.of(
      (major << 5) | 25,
      Number((argument >> 8n) & 0xffn),
      Number(argument & 0xffn),
    );
  }
  if (argument <= 0xffff_ffffn) {
    return Uint8Array.of(
      (major << 5) | 26,
      Number((argument >> 24n) & 0xffn),
      Number((argument >> 16n) & 0xffn),
      Number((argument >> 8n) & 0xffn),
      Number(argument & 0xffn),
    );
  }
  const bytes = new Uint8Array(9);
  bytes[0] = (major << 5) | 27;
  let remaining = argument;
  for (let index = 8; index >= 1; index -= 1) {
    bytes[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return bytes;
}

/** @internal Stateful encoder that emits the restricted deterministic profile. */
class CborEncoder {
  private readonly chunks: Uint8Array[] = [];
  private totalBytes = 0;
  private items = 0;
  private readonly utf8 = new TextEncoder();

  /** @internal Create an encoder with already validated resource limits. */
  constructor(private readonly limits: ResolvedLimits) {}

  /** Encode exactly one value into a new byte array. */
  encode(value: DeterministicCborValue): Uint8Array {
    this.writeValue(value, 0);
    const output = new Uint8Array(this.totalBytes);
    let offset = 0;
    for (const chunk of this.chunks) {
      output.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return output;
  }

  private write(bytes: Uint8Array): void {
    this.totalBytes += bytes.byteLength;
    if (this.totalBytes > this.limits.maxBytes) {
      throw new TypeError("CBOR payload exceeds the configured byte limit");
    }
    this.chunks.push(bytes);
  }

  private countItem(): void {
    this.items += 1;
    if (this.items > this.limits.maxItems) {
      throw new TypeError("CBOR item count exceeds the configured limit");
    }
  }

  private writeValue(value: DeterministicCborValue, depth: number): void {
    this.countItem();
    if (depth > this.limits.maxDepth) {
      throw new TypeError("CBOR nesting depth exceeds the configured limit");
    }

    if (value === null) {
      this.write(Uint8Array.of(0xf6));
      return;
    }
    if (value === false) {
      this.write(Uint8Array.of(0xf4));
      return;
    }
    if (value === true) {
      this.write(Uint8Array.of(0xf5));
      return;
    }
    if (typeof value === "number" || typeof value === "bigint") {
      this.write(headBytes(0, asUnsignedBigInt(value, "CBOR integer")));
      return;
    }
    if (typeof value === "string") {
      const byteLength = utf8ByteLength(
        value,
        this.limits.maxTextStringBytes,
        "CBOR text string",
      );
      const bytes = this.utf8.encode(value);
      if (bytes.byteLength !== byteLength) {
        throw new TypeError("CBOR text encoder produced an inconsistent byte length");
      }
      this.write(headBytes(3, BigInt(bytes.byteLength)));
      this.write(bytes);
      return;
    }
    if (value instanceof Uint8Array) {
      const bytes = snapshotByteArray(
        value,
        "CBOR byte string",
        this.limits.maxByteStringBytes,
      );
      this.write(headBytes(2, BigInt(bytes.byteLength)));
      this.write(bytes);
      return;
    }
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype) {
        throw new TypeError("CBOR arrays must use the standard Array prototype");
      }
      const length = value.length;
      if (length > this.limits.maxItems - this.items) {
        throw new TypeError("CBOR array exceeds the remaining item budget");
      }
      const keys = Reflect.ownKeys(value);
      if (keys.length !== length + 1 || !keys.includes("length")) {
        throw new TypeError("CBOR arrays must be dense and must not have custom properties");
      }
      const snapshot: DeterministicCborValue[] = new Array(length);
      for (let index = 0; index < length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (
          !descriptor ||
          !descriptor.enumerable ||
          !Object.prototype.hasOwnProperty.call(descriptor, "value")
        ) {
          throw new TypeError("CBOR arrays must not contain sparse or accessor-backed entries");
        }
        snapshot[index] = descriptor.value as DeterministicCborValue;
      }
      this.write(headBytes(4, BigInt(length)));
      for (const child of snapshot) this.writeValue(child, depth + 1);
      return;
    }
    if (value instanceof Map) {
      if (Object.getPrototypeOf(value) !== Map.prototype || Reflect.ownKeys(value).length !== 0) {
        throw new TypeError("CBOR maps must be native Map instances without custom properties");
      }
      const sizeGetter = Object.getOwnPropertyDescriptor(Map.prototype, "size")?.get;
      if (!sizeGetter) throw new TypeError("Native Map size accessor is unavailable");
      const size = sizeGetter.call(value) as number;
      const remainingItems = this.limits.maxItems - this.items;
      if (size > Math.floor(remainingItems / 2)) {
        throw new TypeError("CBOR map exceeds the remaining item budget");
      }

      const entries: { key: bigint; child: DeterministicCborValue }[] = [];
      const iterator = Map.prototype.entries.call(value) as MapIterator<[CborInteger, DeterministicCborValue]>;
      for (let index = 0; index < size; index += 1) {
        const next = iterator.next();
        if (next.done || !next.value) {
          throw new TypeError("CBOR map changed while being snapshotted");
        }
        entries.push({
          key: asUnsignedBigInt(next.value[0], "CBOR map key"),
          child: next.value[1],
        });
      }
      if (!iterator.next().done) {
        throw new TypeError("CBOR map changed while being snapshotted");
      }
      entries.sort((left, right) =>
        left.key < right.key ? -1 : left.key > right.key ? 1 : 0,
      );
      for (let index = 1; index < entries.length; index += 1) {
        if (entries[index - 1]!.key === entries[index]!.key) {
          throw new TypeError("CBOR map contains duplicate keys");
        }
      }
      this.write(headBytes(5, BigInt(entries.length)));
      for (const entry of entries) {
        this.countItem();
        this.write(headBytes(0, entry.key));
        this.writeValue(entry.child, depth + 1);
      }
      return;
    }
    throw new TypeError("Unsupported CBOR value type");
  }
}

/** @internal Stateful decoder that rejects non-canonical and unsupported CBOR forms. */
class CborDecoder {
  private offset = 0;
  private items = 0;
  private readonly utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

  /** @internal Create a decoder over one bounded input byte sequence. */
  constructor(
    private readonly bytes: Uint8Array,
    private readonly limits: ResolvedLimits,
  ) {}

  /** Decode exactly one item and reject trailing bytes. */
  decode(): DeterministicCborValue {
    if (this.bytes.byteLength === 0) throw new TypeError("CBOR payload is empty");
    if (this.bytes.byteLength > this.limits.maxBytes) {
      throw new TypeError("CBOR payload exceeds the configured byte limit");
    }
    const value = this.readValue(0);
    if (this.offset !== this.bytes.byteLength) {
      throw new TypeError("Trailing bytes follow the CBOR item");
    }
    return value;
  }

  private countItem(): void {
    this.items += 1;
    if (this.items > this.limits.maxItems) {
      throw new TypeError("CBOR item count exceeds the configured limit");
    }
  }

  private readByte(): number {
    if (this.offset >= this.bytes.byteLength) throw new TypeError("Unexpected end of CBOR payload");
    const value = this.bytes[this.offset]!;
    this.offset += 1;
    return value;
  }

  private readBytes(length: number): Uint8Array {
    if (length > this.bytes.byteLength - this.offset) {
      throw new TypeError("CBOR byte or text string is truncated");
    }
    const result = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return result;
  }

  private readArgument(additional: number): bigint {
    if (additional < 24) return BigInt(additional);
    let byteLength: number;
    let minimum: bigint;
    switch (additional) {
      case 24:
        byteLength = 1;
        minimum = 24n;
        break;
      case 25:
        byteLength = 2;
        minimum = 0x100n;
        break;
      case 26:
        byteLength = 4;
        minimum = 0x1_0000n;
        break;
      case 27:
        byteLength = 8;
        minimum = 0x1_0000_0000n;
        break;
      default:
        throw new TypeError("Indefinite-length or reserved CBOR additional information is forbidden");
    }
    if (byteLength > this.bytes.byteLength - this.offset) {
      throw new TypeError("Truncated CBOR argument");
    }
    let value = 0n;
    for (let index = 0; index < byteLength; index += 1) {
      value = (value << 8n) | BigInt(this.readByte());
    }
    if (value < minimum) {
      throw new TypeError("CBOR integer or length is not encoded in its shortest form");
    }
    return value;
  }

  private readValue(depth: number): DeterministicCborValue {
    this.countItem();
    if (depth > this.limits.maxDepth) {
      throw new TypeError("CBOR nesting depth exceeds the configured limit");
    }

    const initial = this.readByte();
    const major = initial >> 5;
    const additional = initial & 0x1f;

    if (major === 7) {
      if (additional === 20) return false;
      if (additional === 21) return true;
      if (additional === 22) return null;
      throw new TypeError("CBOR floats and unsupported simple values are forbidden");
    }
    if (major === 1 || major === 6) {
      throw new TypeError("Negative integers and CBOR tags are forbidden");
    }

    const argument = this.readArgument(additional);
    if (major === 0) {
      return argument <= MAX_SAFE_BIGINT ? Number(argument) : argument;
    }
    if (major === 2 || major === 3) {
      const length = toLength(argument, "CBOR string length");
      const maximum = major === 2 ? this.limits.maxByteStringBytes : this.limits.maxTextStringBytes;
      if (length > maximum) {
        throw new TypeError("CBOR string exceeds the configured byte limit");
      }
      const bytes = this.readBytes(length);
      if (major === 2) return bytes;
      try {
        return this.utf8.decode(bytes);
      } catch {
        throw new TypeError("CBOR text string is not valid UTF-8");
      }
    }
    if (major === 4) {
      const length = toLength(argument, "CBOR array length");
      if (length > this.limits.maxItems - this.items) {
        throw new TypeError("CBOR array exceeds the remaining item budget");
      }
      const values: DeterministicCborValue[] = [];
      for (let index = 0; index < length; index += 1) {
        values.push(this.readValue(depth + 1));
      }
      return values;
    }
    if (major === 5) {
      const length = toLength(argument, "CBOR map length");
      if (length > Math.floor((this.limits.maxItems - this.items) / 2)) {
        throw new TypeError("CBOR map exceeds the remaining item budget");
      }
      const result = new Map<CborInteger, DeterministicCborValue>();
      let previousKey: bigint | undefined;
      for (let index = 0; index < length; index += 1) {
        const key = this.readValue(depth + 1);
        if (typeof key !== "number" && typeof key !== "bigint") {
          throw new TypeError("CBOR map keys must be unsigned integers");
        }
        const numericKey = BigInt(key);
        if (previousKey !== undefined && numericKey <= previousKey) {
          throw new TypeError("CBOR map keys must be unique and in ascending numeric order");
        }
        previousKey = numericKey;
        result.set(key, this.readValue(depth + 1));
      }
      return result;
    }
    throw new TypeError("Unsupported CBOR major type");
  }
}

/** Encode the restricted MJKMSG deterministic-CBOR value model. */
export function encodeDeterministicCbor(
  value: DeterministicCborValue,
  limits?: DeterministicCborLimits,
): Uint8Array {
  try {
    return new CborEncoder(resolveLimits(limits)).encode(value);
  } catch (error) {
    if (error instanceof MajikEnvelopeError) throw error;
    throw new MajikEnvelopeError(
      "Invalid deterministic CBOR value: " +
        (error instanceof Error ? error.message : String(error)),
      error,
    );
  }
}

/** Decode exactly one canonical item; non-shortest, unordered, or unsupported forms fail closed. */
export function decodeDeterministicCbor(
  bytes: Uint8Array,
  limits?: DeterministicCborLimits,
): DeterministicCborValue {
  try {
    if (!(bytes instanceof Uint8Array)) throw new TypeError("CBOR input must be a Uint8Array");
    const resolved = resolveLimits(limits);
    if (!(bytes.buffer instanceof ArrayBuffer)) {
      throw new TypeError("CBOR input must not be backed by shared memory");
    }
    if (bytes.byteLength > resolved.maxBytes) {
      throw new TypeError("CBOR payload exceeds the configured byte limit");
    }
    const snapshot = snapshotByteArray(bytes, "CBOR input", resolved.maxBytes);
    return new CborDecoder(snapshot, resolved).decode();
  } catch (error) {
    if (error instanceof MajikEnvelopeError) throw error;
    throw new MajikEnvelopeError(
      "Invalid deterministic CBOR payload: " +
        (error instanceof Error ? error.message : String(error)),
      error,
    );
  }
}
