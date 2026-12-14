import { readFileSync } from "node:fs";
import { KeyId } from "@majikah/majik-key";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import { MJKMSG_V1_DEFAULT_SUITE } from "../../../../src/core/crypto/suites/index.js";
import {
  computeMJKMSGV1KemPublicKeyFingerprint,
  encodeMJKMSGV1ContentAAD,
  encodeMJKMSGV1KemPublicKeyFingerprintInput,
  encodeMJKMSGV1RecipientWrapAAD,
  encodeMJKMSGV1RecipientWrapKeyInfo,
} from "../../../../src/core/crypto/transcripts/index.js";
import type { MJKMSGV1Envelope, MJKMSGV1Recipient } from "../../../../src/protocol/v1/index.js";

interface ByteVector {
  readonly byteLength: number;
  readonly sha256: string;
}
const vectors = JSON.parse(readFileSync(
  new URL("../../../fixtures/mjkmsg-v1/conformance-vectors.json", import.meta.url),
  "utf8",
)) as {
  readonly vectors: {
    readonly "recipient-wrap-key-info": ByteVector;
    readonly "recipient-wrap-aad": ByteVector;
    readonly "content-aad": ByteVector;
    readonly "kem-public-key-fingerprint": {
      readonly publicKeyLength: number;
      readonly encodedInputByteLength: number;
      readonly fingerprintSha256: string;
    };
  };
};

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function recipient(fingerprint: string, publicKey = "muid:fixture-recipient-01"): MJKMSGV1Recipient {
  return {
    identityFingerprint: fingerprint,
    identityPublicKey: publicKey,
    kemKeyId: KeyId.ML_KEM_768,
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

function envelope(): MJKMSGV1Envelope {
  return {
    magic: "MJKMSG",
    protocolVersion: 1,
    schemaVersion: 1,
    envelopeId: Uint8Array.from({ length: 16 }, (_, index) => index),
    distributionMode: "shared",
    suiteId: MJKMSG_V1_DEFAULT_SUITE.id,
    sender: null,
    recipients: [recipient("a".repeat(64))],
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

describe("MJKMSG V1 domain-separated transcripts", () => {
  it("matches the frozen KEM public-key fingerprint vector", () => {
    const vector = vectors.vectors["kem-public-key-fingerprint"];
    const publicKey = Uint8Array.from(
      { length: vector.publicKeyLength },
      (_, index) => index % 256,
    );
    const encodedInput = encodeMJKMSGV1KemPublicKeyFingerprintInput(publicKey, KeyId.ML_KEM_768);
    expect(encodedInput.byteLength).toBe(vector.encodedInputByteLength);
    expect(hex(computeMJKMSGV1KemPublicKeyFingerprint({
      publicKey,
      keyId: KeyId.ML_KEM_768,
      suiteId: MJKMSG_V1_DEFAULT_SUITE.id,
    }))).toBe(vector.fingerprintSha256);
  });

  it("matches frozen HKDF info and recipient-wrapper AAD vectors", () => {
    const value = envelope();
    const info = encodeMJKMSGV1RecipientWrapKeyInfo(value, "a".repeat(64));
    const wrapperAad = encodeMJKMSGV1RecipientWrapAAD(value, "a".repeat(64));
    const infoVector = vectors.vectors["recipient-wrap-key-info"];
    const wrapperVector = vectors.vectors["recipient-wrap-aad"];
    expect(info.byteLength).toBe(infoVector.byteLength);
    expect(hex(sha256(info))).toBe(infoVector.sha256);
    expect(wrapperAad.byteLength).toBe(wrapperVector.byteLength);
    expect(hex(sha256(wrapperAad))).toBe(wrapperVector.sha256);
  });

  it("matches the frozen content-AAD vector and binds the full recipient wrapper", () => {
    const value = envelope();
    const aad = encodeMJKMSGV1ContentAAD(value);
    const vector = vectors.vectors["content-aad"];
    expect(aad.byteLength).toBe(vector.byteLength);
    expect(hex(sha256(aad))).toBe(vector.sha256);

    const alteredCiphertext = Uint8Array.from(value.recipients[0]!.wrapping.ciphertext);
    alteredCiphertext[0] ^= 0xff;
    const altered: MJKMSGV1Envelope = {
      ...value,
      recipients: [{
        ...value.recipients[0]!,
        wrapping: { ...value.recipients[0]!.wrapping, ciphertext: alteredCiphertext },
      }],
    };
    expect(encodeMJKMSGV1ContentAAD(altered)).not.toEqual(aad);
    expect(encodeMJKMSGV1RecipientWrapAAD(altered, "a".repeat(64)))
      .toEqual(encodeMJKMSGV1RecipientWrapAAD(value, "a".repeat(64)));
  });

  it("rejects invalid KEM public-key lengths, suite/key mismatches, and unknown recipients", () => {
    expect(() => computeMJKMSGV1KemPublicKeyFingerprint({
      publicKey: new Uint8Array(1183),
      keyId: KeyId.ML_KEM_768,
    })).toThrow(/invalid length/);

    expect(() => computeMJKMSGV1KemPublicKeyFingerprint({
      publicKey: new Uint8Array(1184),
      keyId: KeyId.ML_DSA_87,
    })).toThrow(/does not match the selected/);

    expect(() => encodeMJKMSGV1RecipientWrapKeyInfo(envelope(), "b".repeat(64)))
      .toThrow(/not present/);
  });
});
