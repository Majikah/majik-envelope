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
    const publicKey = Uint8Array.from({ length: 1184 }, (_, index) => index % 256);
    const encodedInput = encodeMJKMSGV1KemPublicKeyFingerprintInput(publicKey, KeyId.ML_KEM_768);
    expect(encodedInput.byteLength).toBe(1257);
    expect(hex(computeMJKMSGV1KemPublicKeyFingerprint({
      publicKey,
      keyId: KeyId.ML_KEM_768,
      suiteId: MJKMSG_V1_DEFAULT_SUITE.id,
    }))).toBe("c28ceb993fd044d5ac51c8b987b716ab4093719f566279e78c065a98cb801770");
  });

  it("matches frozen HKDF info and recipient-wrapper AAD vectors", () => {
    const value = envelope();
    const info = encodeMJKMSGV1RecipientWrapKeyInfo(value, "a".repeat(64));
    const wrapperAad = encodeMJKMSGV1RecipientWrapAAD(value, "a".repeat(64));
    expect(info.byteLength).toBe(1339);
    expect(hex(sha256(info))).toBe(
      "66d6a71c1d7758699bf14dfce8be03f201824541601e48ef3ad639b6d193b9b2",
    );
    expect(wrapperAad.byteLength).toBe(1399);
    expect(hex(sha256(wrapperAad))).toBe(
      "7ffc0d4785f15c5db9703f443059b5ba6bb760a2f18aec291441dff0b409613c",
    );
  });

  it("matches the frozen content-AAD vector and binds the full recipient wrapper", () => {
    const value = envelope();
    const aad = encodeMJKMSGV1ContentAAD(value);
    expect(aad.byteLength).toBe(1480);
    expect(hex(sha256(aad))).toBe(
      "d7712c5770900d7d471d0b583dacab625503b2dfa21d8fca413de7d164d3525b",
    );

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
