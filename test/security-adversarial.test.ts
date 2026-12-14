import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { MJKMSG_V1_DEFAULT_SUITE } from "../src/core/crypto/suites/default.js";
import { getTestKey } from "./helpers/crypto.js";
import {
  encryptMJKMSGV1Shared,
  decryptMJKMSGV1,
} from "../src/protocol/v1/encryption.js";
import {
  encodeMJKMSGV1Envelope,
} from "../src/protocol/v1/wire.js";
import type { MJKMSGV1Envelope } from "../src/protocol/v1/types.js";
import { MajikEnvelopeV3 } from "../src/protocol/legacy/v3-reader.js";
import { MajikCompressor } from "../src/protocol/legacy/v3/majik-compressor.js";
import { ZSTD_CODEC } from "../src/core/crypto/compression/zstd.js";
import {
  DEFAULT_CBOR_MAX_BYTES,
  decodeDeterministicCbor,
  encodeDeterministicCbor,
} from "../src/core/cbor/index.js";
import {
  MAX_CLI_INPUT_BYTES,
  readBoundedFile,
  resolvePath,
  writeAtomicFile,
} from "../src/cli-core/io.js";

const encoder = new TextEncoder();

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function wireFixture(): MJKMSGV1Envelope {
  return {
    magic: "MJKMSG",
    protocolVersion: 1,
    schemaVersion: 1,
    envelopeId: Uint8Array.from({ length: 16 }, (_, index) => index),
    distributionMode: "shared",
    suiteId: MJKMSG_V1_DEFAULT_SUITE.id,
    sender: null,
    recipients: [{
      identityFingerprint: "a".repeat(64),
      identityPublicKey: "muid:adversarial-fixture",
      kemKeyId: KeyId.ML_KEM_768,
      kemKeyFingerprint: new Uint8Array(32).fill(0x11),
      encapsulation: new Uint8Array(1088).fill(0x22),
      keyAgreementPublicKey: new Uint8Array(32).fill(0x23),
      keyAgreementEphemeralPublicKey: new Uint8Array(32).fill(0x24),
      wrapping: {
        algorithm: "aead:aes-256-gcm",
        nonce: new Uint8Array(12).fill(0x33),
        ciphertext: new Uint8Array(48).fill(0x44),
      },
    }],
    content: {
      contentType: "application/octet-stream",
      contentEncoding: "opaque",
      compression: null,
    },
    encryptedPayload: {
      nonce: new Uint8Array(12).fill(0x55),
      ciphertext: new Uint8Array(16).fill(0x66),
    },
  };
}

function legacySinglePayload() {
  return {
    iv: base64(new Uint8Array(12)),
    ciphertext: base64(new Uint8Array(16)),
    mlKemCipherText: base64(new Uint8Array(1088)),
  };
}

describe("final MJKMSG adversarial input hardening", () => {
  it("rejects accessor-backed V1 schema fields without invoking getters", () => {
    const input = wireFixture() as unknown as Record<string, unknown>;
    let invoked = false;
    Object.defineProperty(input, "magic", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return "MJKMSG";
      },
    });

    expect(() => encodeMJKMSGV1Envelope(input as never)).toThrow(/data property/i);
    expect(invoked).toBe(false);
  });

  it("rejects sparse and accessor-backed recipient arrays before reading entries", () => {
    const sparse = wireFixture();
    (sparse.recipients as unknown as Array<unknown>).length = 2;
    expect(() => encodeMJKMSGV1Envelope(sparse)).toThrow(/dense array/i);

    const accessor = wireFixture();
    let invoked = false;
    Object.defineProperty(accessor.recipients, "0", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return wireFixture().recipients[0];
      },
    });
    expect(() => encodeMJKMSGV1Envelope(accessor)).toThrow(/accessor-backed/i);
    expect(invoked).toBe(false);
  });

  it("rejects custom-prototype V1 objects instead of accepting inherited schema fields", () => {
    const input = Object.assign(
      Object.create({ magic: "MJKMSG" }) as Record<string, unknown>,
      wireFixture(),
    );
    expect(() => encodeMJKMSGV1Envelope(input as never)).toThrow(/plain object/i);
  });
});

describe("V1 asynchronous input snapshots", () => {
  let account: Awaited<ReturnType<typeof getTestKey>>;
  let publicRecipient: {
    identityFingerprint: string;
    identityPublicKey: string;
    kemPublicKey: Uint8Array;
    keyAgreementPublicKey: Uint8Array;
  };
  let privateRecipient: {
    identityFingerprint: string;
    identityPublicKey: string;
    kemPublicKey: Uint8Array;
    kemSecretKey: Uint8Array;
    keyAgreementPublicKey: Uint8Array;
    keyAgreementSecretKey: Uint8Array;
  };

  beforeAll(async () => {
    account = await getTestKey("envelope-adversarial-snapshot");
    const kemPublicKey = account.getPublicKey(KeyId.ML_KEM_768);
    const kemSecretKey = account.getPrivateKey(KeyId.ML_KEM_768);
    const keyAgreementPublicKey = account.getPublicKey(KeyId.X25519);
    const keyAgreementSecretKey = account.getPrivateKey(KeyId.X25519);
    publicRecipient = {
      identityFingerprint: "identity-fingerprint-hardening",
      identityPublicKey: "muid:hardening-recipient",
      kemPublicKey,
      keyAgreementPublicKey,
    };
    privateRecipient = {
      ...publicRecipient,
      kemSecretKey,
      keyAgreementSecretKey,
    };
  }, 120_000);

  afterAll(() => {
    privateRecipient?.kemSecretKey.fill(0);
    privateRecipient?.keyAgreementSecretKey.fill(0);
    account?.lock();
  });

  it("rejects option getters without executing attacker-controlled code", async () => {
    let invoked = false;
    const options = {
      recipients: [publicRecipient],
      plaintext: encoder.encode("never encrypted"),
    };
    Object.defineProperty(options, "plaintext", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return encoder.encode("getter executed");
      },
    });

    await expect(encryptMJKMSGV1Shared(options as never)).rejects.toThrow(/data property/i);
    expect(invoked).toBe(false);
  });

  it("rejects accessor-backed recipient entries without invoking getters", async () => {
    let invoked = false;
    const hostileRecipient = {
      identityFingerprint: publicRecipient.identityFingerprint,
      identityPublicKey: publicRecipient.identityPublicKey,
      kemPublicKey: publicRecipient.kemPublicKey,
      keyAgreementPublicKey: publicRecipient.keyAgreementPublicKey,
    };
    Object.defineProperty(hostileRecipient, "kemPublicKey", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return publicRecipient.kemPublicKey;
      },
    });

    await expect(encryptMJKMSGV1Shared({
      recipients: [hostileRecipient] as never,
      plaintext: encoder.encode("rejected before crypto"),
    })).rejects.toThrow(/data property/i);
    expect(invoked).toBe(false);
  });

  it("encrypts a synchronous snapshot even when the caller mutates plaintext immediately", async () => {
    const original = encoder.encode("the bytes captured at API entry must be encrypted");
    const callerBuffer = Uint8Array.from(original);
    const pending = encryptMJKMSGV1Shared({
      recipients: [publicRecipient],
      plaintext: callerBuffer,
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });
    callerBuffer.fill(0x78);

    const envelope = await pending;
    const decrypted = await decryptMJKMSGV1({
      envelope,
      recipient: privateRecipient,
    });
    expect(decrypted).toEqual(original);
    decrypted.fill(0);
  });

  it("snapshots private KEM material before asynchronous decapsulation", async () => {
    const plaintext = encoder.encode("private key snapshot");
    const envelope = await encryptMJKMSGV1Shared({
      recipients: [publicRecipient],
      plaintext,
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });
    const callerSecret = Uint8Array.from(privateRecipient.kemSecretKey);
    const pending = decryptMJKMSGV1({
      envelope,
      recipient: {
        ...privateRecipient,
        kemSecretKey: callerSecret,
      },
    });
    callerSecret.fill(0);

    const decrypted = await pending;
    expect(decrypted).toEqual(plaintext);
    decrypted.fill(0);
  });

  it("rejects a substituted KEM public key even when the declared identity is unchanged", async () => {
    const plaintext = encoder.encode("recipient key binding");
    const envelope = await encryptMJKMSGV1Shared({
      recipients: [publicRecipient],
      plaintext,
    });
    const substitutedAccount = await getTestKey("envelope-adversarial-kem-substitution");
    try {
      await expect(decryptMJKMSGV1({
        envelope,
        recipient: {
          ...privateRecipient,
          kemPublicKey: substitutedAccount.getPublicKey(KeyId.ML_KEM_768),
        },
      })).rejects.toThrow(/decryption failed/i);
    } finally {
      substitutedAccount.lock();
    }
  });
});

describe("legacy V3 compatibility boundary hardening", () => {
  const fingerprint = base64(new Uint8Array(32).fill(0x12));

  it("rejects accessor-backed legacy payload fields without invoking getters", () => {
    const payload = legacySinglePayload();
    let invoked = false;
    Object.defineProperty(payload, "iv", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return base64(new Uint8Array(12));
      },
    });
    expect(() => MajikEnvelopeV3.fromJSON({
      version: 3,
      fingerprint,
      payload: payload as never,
    })).toThrow(/data property/i);
    expect(invoked).toBe(false);
  });

  it("rejects duplicate group recipient fingerprints and malformed key encodings", () => {
    const group = {
      iv: base64(new Uint8Array(12)),
      ciphertext: base64(new Uint8Array(16)),
      keys: [
        {
          fingerprint,
          mlKemCipherText: base64(new Uint8Array(1088)),
          encryptedAesKey: base64(new Uint8Array(32)),
        },
        {
          fingerprint,
          mlKemCipherText: base64(new Uint8Array(1088)),
          encryptedAesKey: base64(new Uint8Array(32)),
        },
      ],
    };
    expect(() => MajikEnvelopeV3.fromJSON({
      version: 3,
      fingerprint,
      payload: group as never,
    })).toThrow(/duplicate recipient fingerprints/i);

    const badLength = {
      ...legacySinglePayload(),
      mlKemCipherText: base64(new Uint8Array(1087)),
    };
    expect(() => MajikEnvelopeV3.fromJSON({
      version: 3,
      fingerprint,
      payload: badLength as never,
    })).toThrow(/invalid decoded length/i);
  });

  it("binds historical single-recipient envelopes to the declared recipient fingerprint", async () => {
    const envelope = MajikEnvelopeV3.fromJSON({
      version: 3,
      fingerprint,
      payload: legacySinglePayload(),
    });
    await expect(envelope.decrypt({
      fingerprint: base64(new Uint8Array(32).fill(0x13)),
      mlKemSecretKey: new Uint8Array(2400),
    })).rejects.toThrow(/decryption failed/i);
  });
});

describe("bounded legacy compressor and Zstandard backend migration", () => {
  it("round-trips historical binary Zstandard wrappers through structured-zstd", async () => {
    const input = encoder.encode("legacy binary payload ".repeat(1024));
    const wrapper = await MajikCompressor.compress("binary", input);
    const output = await MajikCompressor.decompress("binary", wrapper);
    expect(output).toEqual(input);
  });

  it("round-trips historical GZIP plaintext wrappers", async () => {
    const input = "legacy V3 plaintext payload ".repeat(128);
    const wrapper = await MajikCompressor.compress("plaintext", input);
    await expect(MajikCompressor.decompress("plaintext", wrapper)).resolves.toBe(input);
  });

  it("rejects accessor-backed JSON compression input without invoking getters", async () => {
    let invoked = false;
    const input = { value: "safe" };
    Object.defineProperty(input, "value", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return "attacker-controlled";
      },
    });
    await expect(MajikCompressor.compress("binary", input)).rejects.toThrow(/data properties/i);
    expect(invoked).toBe(false);
  });

  it("rejects cyclic or excessively deep JSON compression inputs", async () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    await expect(MajikCompressor.compress("binary", cyclic)).rejects.toThrow(/cycles/i);

    let deep: Record<string, unknown> = {};
    const root = deep;
    for (let index = 0; index < 40; index += 1) {
      const child: Record<string, unknown> = {};
      deep.next = child;
      deep = child;
    }
    await expect(MajikCompressor.compress("binary", root)).rejects.toThrow(/nesting depth/i);
  });

  it("rejects malformed wrapper types and non-canonical Base64 before decompression", async () => {
    await expect(MajikCompressor.decompress("binary", "mjkcmp:unknown:AA=="))
      .rejects.toThrow(/wrapper format/i);
    await expect(MajikCompressor.decompress("binary", "mjkcmp:blob:AB=="))
      .rejects.toThrow(/canonical/i);
  });

  it("rejects accessor-backed Zstandard bounds without executing getters", async () => {
    const input = encoder.encode("config accessor test");
    const compressed = await ZSTD_CODEC.compress(input);
    let invoked = false;
    const options = { expectedOutputBytes: input.byteLength } as Record<string, unknown>;
    Object.defineProperty(options, "expectedOutputBytes", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return input.byteLength;
      },
    });
    await expect(ZSTD_CODEC.decompress(compressed, options as never)).rejects.toThrow(/data property/i);
    expect(invoked).toBe(false);
  });

  it("uses compressed input captured before asynchronous WASM decompression", async () => {
    const original = encoder.encode("compressed source bytes must be snapshotted ".repeat(128));
    const compressed = await ZSTD_CODEC.compress(original);
    const pending = ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: original.byteLength,
    });
    compressed.fill(0);
    await expect(pending).resolves.toEqual(original);
  });

  it("uses plaintext captured before asynchronous WASM compression", async () => {
    const original = encoder.encode("compression source bytes must be snapshotted ".repeat(128));
    const callerBuffer = Uint8Array.from(original);
    const pending = ZSTD_CODEC.compress(callerBuffer);
    callerBuffer.fill(0);
    const compressed = await pending;
    await expect(ZSTD_CODEC.decompress(compressed, {
      expectedOutputBytes: original.byteLength,
    })).resolves.toEqual(original);
  });
});

describe("strict identifier and legacy cache budgets", () => {
  it("rejects an oversized suite identifier before registry lookup", async () => {
    await expect(encryptMJKMSGV1Shared({
      recipients: [{
        identityFingerprint: "bounded-suite-test",
        identityPublicKey: "muid:bounded-suite-test",
        kemPublicKey: new Uint8Array(1184),
        keyAgreementPublicKey: publicRecipient.keyAgreementPublicKey,
      }],
      plaintext: encoder.encode("bounded"),
      suiteId: "s".repeat(129),
    })).rejects.toThrow(/suiteId exceeds 128 UTF-8 bytes/i);
  });

  it("rejects an oversized legacy plaintext cache even though it is never trusted", () => {
    expect(() => MajikEnvelopeV3.fromJSON({
      version: 3,
      fingerprint: base64(new Uint8Array(32).fill(0x12)),
      payload: legacySinglePayload(),
      plaintext: "x".repeat(64 * 1024 * 1024 + 1),
    })).toThrow(/plaintext cache exceeds/i);
  });
});

describe("deterministic CBOR adversarial input hardening", () => {
  it("rejects accessor-backed codec limits without invoking getters", () => {
    let invoked = false;
    const limits = { maxBytes: 32 };
    Object.defineProperty(limits, "maxBytes", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return 32;
      },
    });
    expect(() => encodeDeterministicCbor("x", limits as never)).toThrow(/own data property/i);
    expect(invoked).toBe(false);
  });

  it("does not allow caller limits to exceed the protocol hard ceilings", () => {
    expect(() => encodeDeterministicCbor("x", {
      maxBytes: DEFAULT_CBOR_MAX_BYTES + 1,
    })).toThrow(/no greater than/i);
  });

  it("rejects sparse, accessor-backed, and custom-property CBOR arrays", () => {
    const sparse: unknown[] = [];
    sparse.length = 1;
    expect(() => encodeDeterministicCbor(sparse as never)).toThrow(/dense/i);

    let invoked = false;
    const accessor: unknown[] = [];
    Object.defineProperty(accessor, "0", {
      enumerable: true,
      configurable: true,
      get() {
        invoked = true;
        return 7;
      },
    });
    accessor.length = 1;
    expect(() => encodeDeterministicCbor(accessor as never)).toThrow(/accessor-backed/i);
    expect(invoked).toBe(false);

    const custom = [1];
    (custom as unknown as Record<string, unknown>).extra = true;
    expect(() => encodeDeterministicCbor(custom as never)).toThrow(/custom properties/i);
  });

  it("rejects Map subclasses and overridden iterators without invoking user code", () => {
    let invoked = false;
    class HostileMap extends Map<number, DeterministicCborValue> {
      override entries(): MapIterator<[number, DeterministicCborValue]> {
        invoked = true;
        return super.entries();
      }
    }
    const hostile = new HostileMap([[0, "value"]]);
    expect(() => encodeDeterministicCbor(hostile as never)).toThrow(/native Map/i);
    expect(invoked).toBe(false);

    const modified = new Map<number, DeterministicCborValue>([[0, "value"]]);
    Object.defineProperty(modified, "entries", {
      value: () => {
        invoked = true;
        return Map.prototype.entries.call(modified);
      },
    });
    expect(() => encodeDeterministicCbor(modified)).toThrow(/custom properties/i);
    expect(invoked).toBe(false);
  });

  it("rejects shared-memory-backed byte strings and decoder inputs", () => {
    if (typeof SharedArrayBuffer === "undefined") return;
    const shared = new Uint8Array(new SharedArrayBuffer(2));
    expect(() => encodeDeterministicCbor(shared)).toThrow(/shared memory/i);
    expect(() => decodeDeterministicCbor(shared)).toThrow(/shared memory/i);
  });
});

describe("CLI boundary resource ceilings", () => {
  it("rejects oversized paths and invalid file size policies before filesystem access", async () => {
    expect(() => resolvePath("x".repeat(4097))).toThrow(/path/i);
    await expect(readBoundedFile("does-not-need-to-exist", MAX_CLI_INPUT_BYTES + 1))
      .rejects.toThrow(/size limit is invalid/i);
  });

  it("rejects shared-memory output buffers before creating files", async () => {
    if (typeof SharedArrayBuffer === "undefined") return;
    const shared = new Uint8Array(new SharedArrayBuffer(1));
    await expect(writeAtomicFile("unused-output.mjkmsg", shared))
      .rejects.toThrow(/non-shared/i);
  });
});
