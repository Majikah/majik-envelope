import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  decodeDeterministicCbor,
  encodeDeterministicCbor,
} from "../../../src/core/cbor/index.js";
import { MJKMSG_V1_DEFAULT_SUITE } from "../../../src/core/crypto/suites/index.js";
import {
  MJKMSG_V1_MAX_CIPHERTEXT_BYTES,
  MJKMSG_V1_MAX_ENVELOPE_BYTES,
  MJKMSG_V1_MAX_RECIPIENTS,
  decodeMJKMSGV1Envelope,
  encodeMJKMSGV1Envelope,
} from "../../../src/protocol/v1/index.js";
import type { MJKMSGV1Envelope, MJKMSGV1Recipient } from "../../../src/protocol/v1/index.js";
import type { DeterministicCborValue } from "../../../src/core/cbor/index.js";

interface ByteVector {
  readonly byteLength: number;
  readonly sha256: string;
}
const vectors = JSON.parse(readFileSync(
  new URL("../../fixtures/mjkmsg-v1/conformance-vectors.json", import.meta.url),
  "utf8",
)) as { readonly vectors: { readonly "envelope-shared-single": ByteVector } };

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function makeRecipient(fingerprint: string, publicKey = "muid:fixture-recipient-01"): MJKMSGV1Recipient {
  return {
    identityFingerprint: fingerprint,
    identityPublicKey: publicKey,
    kemKeyId: "pq:ml-kem-768",
    kemKeyFingerprint: new Uint8Array(32).fill(0x11),
    encapsulation: new Uint8Array(1088).fill(0xa5),
    keyAgreementPublicKey: new Uint8Array(32).fill(0x66),
    keyAgreementEphemeralPublicKey: new Uint8Array(32).fill(0x77),
    wrapping: {
      algorithm: "aead:aes-256-gcm",
      nonce: new Uint8Array(12).fill(0x22),
      ciphertext: new Uint8Array(48).fill(0x33),
    },
  };
}

function fixtureEnvelope(): MJKMSGV1Envelope {
  return {
    magic: "MJKMSG",
    protocolVersion: 1,
    schemaVersion: 1,
    envelopeId: Uint8Array.from({ length: 16 }, (_, index) => index),
    distributionMode: "shared",
    suiteId: MJKMSG_V1_DEFAULT_SUITE.id,
    sender: null,
    recipients: [makeRecipient("a".repeat(64))],
    content: {
      contentType: "text/plain",
      contentEncoding: "utf-8",
      compression: null,
    },
    encryptedPayload: {
      nonce: new Uint8Array(12).fill(0x44),
      ciphertext: new Uint8Array(19).fill(0x55),
    },
  };
}

function asMap(value: unknown): Map<number, DeterministicCborValue> {
  if (!(value instanceof Map)) throw new Error("Expected fixture to decode as a CBOR map");
  return value as Map<number, DeterministicCborValue>;
}

describe("MJKMSG V1 deterministic-CBOR wire", () => {
  it("matches the frozen shared one-recipient envelope vector", () => {
    const encoded = encodeMJKMSGV1Envelope(fixtureEnvelope());
    const expected = vectors.vectors["envelope-shared-single"];
    expect(encoded.byteLength).toBe(expected.byteLength);
    expect(hex(sha256(encoded))).toBe(expected.sha256);
    expect(encoded.byteLength).toBeLessThanOrEqual(MJKMSG_V1_MAX_ENVELOPE_BYTES);
    expect(MJKMSG_V1_MAX_CIPHERTEXT_BYTES).toBe(64 * 1024 * 1024 + 16);
  });

  it("round-trips a canonical envelope without changing its bytes", () => {
    const encoded = encodeMJKMSGV1Envelope(fixtureEnvelope());
    const decoded = decodeMJKMSGV1Envelope(encoded);
    const reencoded = encodeMJKMSGV1Envelope(decoded);
    expect(reencoded).toEqual(encoded);
    expect(decoded.recipients).toHaveLength(1);
    expect(decoded.encryptedPayload.ciphertext).toEqual(new Uint8Array(19).fill(0x55));
  });

  it("sorts recipients by UTF-8 identity fingerprint and rejects duplicates", () => {
    const input = {
      ...fixtureEnvelope(),
      recipients: [
        makeRecipient("b".repeat(64), "muid:recipient-b"),
        makeRecipient("a".repeat(64), "muid:recipient-a"),
      ],
    };
    const decoded = decodeMJKMSGV1Envelope(encodeMJKMSGV1Envelope(input));
    expect(decoded.recipients.map((recipient) => recipient.identityFingerprint))
      .toEqual(["a".repeat(64), "b".repeat(64)]);

    expect(() => encodeMJKMSGV1Envelope({
      ...fixtureEnvelope(),
      recipients: [
        makeRecipient("a".repeat(64)),
        makeRecipient("a".repeat(64), "muid:conflicting-identity"),
      ],
    })).toThrow(/Duplicate recipient/);
  });

  it("requires exactly one recipient in per-recipient mode", () => {
    expect(() => encodeMJKMSGV1Envelope({
      ...fixtureEnvelope(),
      distributionMode: "per-recipient",
      recipients: [
        makeRecipient("a".repeat(64)),
        makeRecipient("b".repeat(64)),
      ],
    })).toThrow(/exactly one recipient/);
    expect(() => encodeMJKMSGV1Envelope({
      ...fixtureEnvelope(),
      distributionMode: "per-recipient",
    })).not.toThrow();
  });

  it("enforces the closed schema, supported suite, and exact nested field sets", () => {
    const encoded = encodeMJKMSGV1Envelope(fixtureEnvelope());

    const extraField = asMap(decodeDeterministicCbor(encoded));
    extraField.set(10, "unexpected");
    expect(() => decodeMJKMSGV1Envelope(encodeDeterministicCbor(extraField)))
      .toThrow(/exactly 10 entries/);

    const top = asMap(decodeDeterministicCbor(encoded));
    top.delete(9);
    expect(() => decodeMJKMSGV1Envelope(encodeDeterministicCbor(top)))
      .toThrow(/exactly 10 entries/);

    expect(() => encodeMJKMSGV1Envelope({
      ...fixtureEnvelope(),
      suiteId: "suite:unknown",
    })).toThrow(/Unsupported MJKMSG V1 crypto suite/);
  });

  it("rejects unsorted recipient arrays received from the wire", () => {
    const encoded = encodeMJKMSGV1Envelope({
      ...fixtureEnvelope(),
      recipients: [
        makeRecipient("a".repeat(64)),
        makeRecipient("b".repeat(64), "muid:recipient-b"),
      ],
    });
    const top = asMap(decodeDeterministicCbor(encoded));
    const recipients = top.get(7) as DeterministicCborValue[];
    recipients.reverse();
    expect(() => decodeMJKMSGV1Envelope(encodeDeterministicCbor(top)))
      .toThrow(/sorted by UTF-8/);
  });

  it("rejects invalid identity, recipient, KEM, and AEAD fields", () => {
    const valid = fixtureEnvelope();
    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      recipients: Array.from({ length: MJKMSG_V1_MAX_RECIPIENTS + 1 }, (_, index) =>
        makeRecipient(index.toString(16).padStart(64, "0"))),
    })).toThrow(/between 1 and 128/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      recipients: [makeRecipient("a".repeat(64), "x".repeat(257))],
    })).toThrow(/256 UTF-8 bytes/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      recipients: [{
        ...valid.recipients[0]!,
        kemKeyFingerprint: new Uint8Array(31),
      }],
    })).toThrow(/exactly 32 bytes/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      recipients: [{
        ...valid.recipients[0]!,
        encapsulation: new Uint8Array(1087),
      }],
    })).toThrow(/invalid length/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      recipients: [{
        ...valid.recipients[0]!,
        wrapping: {
          ...valid.recipients[0]!.wrapping,
          nonce: new Uint8Array(11),
        },
      }],
    })).toThrow(/exactly 12 bytes/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      recipients: [{
        ...valid.recipients[0]!,
        keyAgreementPublicKey: new Uint8Array(31),
      }],
    })).toThrow(/keyAgreementPublicKey must be exactly 32 bytes/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      recipients: [{
        ...valid.recipients[0]!,
        keyAgreementEphemeralPublicKey: new Uint8Array(31),
      }],
    })).toThrow(/keyAgreementEphemeralPublicKey must be exactly 32 bytes/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      encryptedPayload: {
        ...valid.encryptedPayload,
        ciphertext: new Uint8Array(15),
      },
    })).toThrow(/authentication tag/);
  });

  it("rejects unknown compression, invalid content encoding, and unexpected object properties", () => {
    const valid = fixtureEnvelope();
    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      content: {
        ...valid.content,
        compression: {
          algorithm: "compression:gzip",
          uncompressedLength: 64,
        },
      },
    })).toThrow(/not permitted by the selected suite/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      content: { ...valid.content, contentEncoding: "json" as never },
    })).toThrow(/opaque or utf-8/);

    expect(() => encodeMJKMSGV1Envelope({
      ...valid,
      plaintext: "must never be silently serialized",
    })).toThrow(/exactly these fields/);
  });
});
