import { KeyId } from "@majikah/majik-key";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { getTestKey } from "../../helpers/crypto.js";
import { secureFillMany } from "../../../src/core/crypto/zeroize.js";
import {
  decodeMJKMSGV1Envelope,
  decryptMJKMSGV1,
  encodeMJKMSGV1Envelope,
  encryptMJKMSGV1PerRecipient,
  encryptMJKMSGV1Shared,
} from "../../../src/protocol/v1/index.js";
import type {
  MJKMSGV1Envelope,
  MJKMSGV1RecipientPrivateKey,
  MJKMSGV1RecipientPublicKey,
} from "../../../src/protocol/v1/index.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

interface TestIdentity {
  readonly publicInput: MJKMSGV1RecipientPublicKey;
  readonly privateInput: MJKMSGV1RecipientPrivateKey;
}

describe("MJKMSG V1 encryption and distribution", () => {
  let accountA: Awaited<ReturnType<typeof getTestKey>>;
  let accountB: Awaited<ReturnType<typeof getTestKey>>;
  let identityA: TestIdentity;
  let identityB: TestIdentity;

  beforeAll(async () => {
    [accountA, accountB] = await Promise.all([
      getTestKey("mjkmsg-v1-encryption-a"),
      getTestKey("mjkmsg-v1-encryption-b"),
    ]);
    const publicA = accountA.getPublicKey(KeyId.ML_KEM_768);
    const secretA = accountA.getPrivateKey(KeyId.ML_KEM_768);
    const publicB = accountB.getPublicKey(KeyId.ML_KEM_768);
    const secretB = accountB.getPrivateKey(KeyId.ML_KEM_768);
    identityA = {
      publicInput: {
        identityFingerprint: "identity-fingerprint-a",
        identityPublicKey: "muid:recipient-a",
        kemPublicKey: publicA,
      },
      privateInput: {
        identityFingerprint: "identity-fingerprint-a",
        identityPublicKey: "muid:recipient-a",
        kemPublicKey: publicA,
        kemSecretKey: secretA,
      },
    };
    identityB = {
      publicInput: {
        identityFingerprint: "identity-fingerprint-b",
        identityPublicKey: "muid:recipient-b",
        kemPublicKey: publicB,
      },
      privateInput: {
        identityFingerprint: "identity-fingerprint-b",
        identityPublicKey: "muid:recipient-b",
        kemPublicKey: publicB,
        kemSecretKey: secretB,
      },
    };
  }, 30_000);

  afterAll(() => {
    accountA?.lock();
    accountB?.lock();
  });

  it("encrypts, serializes, parses, and decrypts one shared recipient envelope", async () => {
    const plaintext = encoder.encode("MJKMSG V1 authenticated message.");
    const envelope = await encryptMJKMSGV1Shared({
      recipients: [identityA.publicInput],
      plaintext,
      contentType: "text/plain",
      contentEncoding: "utf-8",
      sender: {
        identityFingerprint: "sender-fingerprint",
        identityPublicKey: "muid:sender",
      },
    });

    expect(envelope.distributionMode).toBe("shared");
    expect(envelope.recipients).toHaveLength(1);
    expect(envelope.recipients[0]!.wrapping.ciphertext.byteLength).toBe(48);
    expect(envelope.recipients[0]!.kemKeyFingerprint.byteLength).toBe(32);
    expect(envelope.encryptedPayload.ciphertext).not.toEqual(plaintext);

    const bytes = encodeMJKMSGV1Envelope(envelope);
    const parsed = decodeMJKMSGV1Envelope(bytes);
    expect(encodeMJKMSGV1Envelope(parsed)).toEqual(bytes);
    expect(parsed.sender?.identityFingerprint).toBe("sender-fingerprint");

    const decrypted = await decryptMJKMSGV1({
      envelope: bytes,
      recipient: identityA.privateInput,
    });
    expect(decrypted).toEqual(plaintext);
  });

  it("wraps one CEK independently for each shared-mode recipient", async () => {
    const plaintext = encoder.encode("shared content for both recipients");
    const envelope = await encryptMJKMSGV1Shared({
      recipients: [identityB.publicInput, identityA.publicInput],
      plaintext,
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });

    expect(envelope.recipients.map((entry) => entry.identityFingerprint)).toEqual([
      "identity-fingerprint-a",
      "identity-fingerprint-b",
    ]);
    expect(await decryptMJKMSGV1({ envelope, recipient: identityA.privateInput })).toEqual(plaintext);
    expect(await decryptMJKMSGV1({ envelope, recipient: identityB.privateInput })).toEqual(plaintext);
  });

  it("creates isolated one-recipient envelopes with fresh IDs and ciphertexts", async () => {
    const plaintext = encoder.encode("independent delivery payload");
    const envelopes = await encryptMJKMSGV1PerRecipient({
      recipients: [identityA.publicInput, identityB.publicInput],
      plaintext,
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });

    expect(envelopes).toHaveLength(2);
    expect(envelopes.every((envelope) => envelope.distributionMode === "per-recipient")).toBe(true);
    expect(envelopes.map((envelope) => envelope.recipients.length)).toEqual([1, 1]);
    expect(envelopes[0]!.envelopeId).not.toEqual(envelopes[1]!.envelopeId);
    expect(envelopes[0]!.encryptedPayload.ciphertext).not.toEqual(
      envelopes[1]!.encryptedPayload.ciphertext,
    );
    expect(await decryptMJKMSGV1({
      envelope: envelopes[0]!,
      recipient: identityA.privateInput,
    })).toEqual(plaintext);
    expect(await decryptMJKMSGV1({
      envelope: envelopes[1]!,
      recipient: identityB.privateInput,
    })).toEqual(plaintext);
    await expect(decryptMJKMSGV1({
      envelope: envelopes[0]!,
      recipient: identityB.privateInput,
    })).rejects.toThrow(/decryption failed/);
  });

  it("rejects a mismatched secret key and tampering of wrappers, content AAD, or ciphertext", async () => {
    const envelope = await encryptMJKMSGV1Shared({
      recipients: [identityA.publicInput],
      plaintext: encoder.encode("tamper-evident message"),
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });

    await expect(decryptMJKMSGV1({
      envelope,
      recipient: {
        ...identityA.privateInput,
        kemSecretKey: identityB.privateInput.kemSecretKey,
      },
    })).rejects.toThrow(/decryption failed/);

    const changedWrapperCiphertext = Uint8Array.from(envelope.recipients[0]!.wrapping.ciphertext);
    changedWrapperCiphertext[0] ^= 0x01;
    const wrapperTampered: MJKMSGV1Envelope = {
      ...envelope,
      recipients: [{
        ...envelope.recipients[0]!,
        wrapping: {
          ...envelope.recipients[0]!.wrapping,
          ciphertext: changedWrapperCiphertext,
        },
      }],
    };
    await expect(decryptMJKMSGV1({
      envelope: wrapperTampered,
      recipient: identityA.privateInput,
    })).rejects.toThrow(/decryption failed/);

    const contentMetadataTampered: MJKMSGV1Envelope = {
      ...envelope,
      content: { ...envelope.content, contentType: "application/json" },
    };
    await expect(decryptMJKMSGV1({
      envelope: contentMetadataTampered,
      recipient: identityA.privateInput,
    })).rejects.toThrow(/decryption failed/);

    const payloadCiphertext = Uint8Array.from(envelope.encryptedPayload.ciphertext);
    payloadCiphertext[0] ^= 0x80;
    const contentTampered: MJKMSGV1Envelope = {
      ...envelope,
      encryptedPayload: {
        ...envelope.encryptedPayload,
        ciphertext: payloadCiphertext,
      },
    };
    await expect(decryptMJKMSGV1({
      envelope: contentTampered,
      recipient: identityA.privateInput,
    })).rejects.toThrow(/decryption failed/);
  });

  it("compresses only when smaller and authenticates the decompressed length", async () => {
    const plaintext = new Uint8Array(32 * 1024).fill(0x61);
    const envelope = await encryptMJKMSGV1Shared({
      recipients: [identityA.publicInput],
      plaintext,
      contentType: "application/octet-stream",
      compression: { algorithm: "compression:zstd" },
    });
    expect(envelope.content.compression?.algorithm).toBe("compression:zstd");
    expect(envelope.content.compression?.uncompressedLength).toBe(plaintext.byteLength);
    expect(await decryptMJKMSGV1({
      envelope,
      recipient: identityA.privateInput,
    })).toEqual(plaintext);

    const badLength: MJKMSGV1Envelope = {
      ...envelope,
      content: {
        ...envelope.content,
        compression: {
          ...envelope.content.compression!,
          uncompressedLength: plaintext.byteLength - 1,
        },
      },
    };
    await expect(decryptMJKMSGV1({
      envelope: badLength,
      recipient: identityA.privateInput,
    })).rejects.toThrow(/decryption failed/);
  });

  it("fails closed for duplicate recipients, malformed keys, and invalid UTF-8", async () => {
    const publicInput = identityA.publicInput;
    await expect(encryptMJKMSGV1Shared({
      recipients: [publicInput, publicInput],
      plaintext: encoder.encode("duplicate"),
    })).rejects.toThrow(/Duplicate recipient/);

    await expect(encryptMJKMSGV1Shared({
      recipients: [{
        ...publicInput,
        kemPublicKey: new Uint8Array(1183),
      }],
      plaintext: encoder.encode("bad key"),
    })).rejects.toThrow(/invalid length/);

    await expect(encryptMJKMSGV1Shared({
      recipients: [publicInput],
      plaintext: new Uint8Array([0xff, 0xfe]),
      contentEncoding: "utf-8",
    })).rejects.toThrow(/well-formed UTF-8/);
  });
});
