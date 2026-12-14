import { KeyId } from "@majikah/majik-key";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  MajikEnvelope,
  MajikEnvelopeV3,
  parseMJKMSG,
  parseMJKMSGString,
} from "../../src/index.js";
import { MajikEnvelope as LegacyV3Writer } from "../../src/protocol/legacy/v3/majik-envelope.js";
import { getTestKey } from "../helpers/crypto.js";

const encoder = new TextEncoder();

describe("MJKMSG public facade and version dispatch", () => {
  let accountA: Awaited<ReturnType<typeof getTestKey>>;
  let accountB: Awaited<ReturnType<typeof getTestKey>>;

  beforeAll(async () => {
    [accountA, accountB] = await Promise.all([
      getTestKey("mjkmsg-facade-a", [KeyId.ML_KEM_512, KeyId.ML_KEM_1024]),
      getTestKey("mjkmsg-facade-b", [KeyId.ML_KEM_512, KeyId.ML_KEM_1024]),
    ]);
  }, 30_000);

  afterAll(() => {
    accountA?.lock();
    accountB?.lock();
  });

  function publicRecipient(key: typeof accountA) {
    return {
      identityFingerprint: key.fingerprint,
      identityPublicKey: key.publicKeyBase64,
      kemPublicKey: key.getPublicKey(KeyId.ML_KEM_768),
      keyAgreementPublicKey: key.getPublicKey(KeyId.X25519),
    };
  }

  function privateRecipient(key: typeof accountA) {
    return {
      ...publicRecipient(key),
      kemSecretKey: key.getPrivateKey(KeyId.ML_KEM_768),
      keyAgreementSecretKey: key.getPrivateKey(KeyId.X25519),
    };
  }

  it("creates canonical MJKMSG V1 bytes and round-trips through fromMJKMSG", async () => {
    const envelope = await MajikEnvelope.encrypt({
      recipients: [publicRecipient(accountA)],
      plaintext: encoder.encode("MJKMSG public facade round trip"),
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });

    expect(envelope.version).toBe(1);
    expect(envelope.distributionMode).toBe("shared");
    expect(envelope.recipientCount).toBe(1);
    const bytes = envelope.toMJKMSG();
    const parsed = MajikEnvelope.fromMJKMSG(bytes);
    expect(parsed.toMJKMSG()).toEqual(bytes);
    expect(await parsed.decryptText(privateRecipient(accountA)))
      .toBe("MJKMSG public facade round trip");
    expect(parsed.inspect().authenticated).toBe(false);
  });

  it("uses an explicitly selected ML-KEM variant through the public facade", async () => {
    const envelope = await MajikEnvelope.encrypt({
      recipients: [{
        identityFingerprint: accountA.fingerprint,
        identityPublicKey: accountA.publicKeyBase64,
        kemPublicKey: accountA.getPublicKey(KeyId.ML_KEM_1024),
        keyAgreementPublicKey: accountA.getPublicKey(KeyId.X25519),
      }],
      plaintext: encoder.encode("public facade with ML-KEM-1024"),
      kemKeyId: KeyId.ML_KEM_1024,
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });
    expect(envelope.data.recipients[0]!.kemKeyId).toBe(KeyId.ML_KEM_1024);
    await expect(envelope.decryptText({
      identityFingerprint: accountA.fingerprint,
      identityPublicKey: accountA.publicKeyBase64,
      kemPublicKey: accountA.getPublicKey(KeyId.ML_KEM_1024),
      kemSecretKey: accountA.getPrivateKey(KeyId.ML_KEM_1024),
      keyAgreementPublicKey: accountA.getPublicKey(KeyId.X25519),
      keyAgreementSecretKey: accountA.getPrivateKey(KeyId.X25519),
    })).resolves.toBe("public facade with ML-KEM-1024");
  });

  it("round-trips the scanner string using toMJKMSGString/fromMJKMSGString", async () => {
    const envelope = await MajikEnvelope.encrypt({
      recipients: [publicRecipient(accountA)],
      plaintext: encoder.encode("scanner round trip"),
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });
    const scanner = envelope.toMJKMSGString();
    expect(scanner.startsWith("~*$MJKMSG:")).toBe(true);
    const parsed = MajikEnvelope.fromMJKMSGString(scanner);
    expect(parsed.toMJKMSG()).toEqual(envelope.toMJKMSG());
    expect(await parsed.decryptText(privateRecipient(accountA))).toBe("scanner round trip");
  });

  it("creates independent per-recipient facade instances", async () => {
    const envelopes = await MajikEnvelope.encryptPerRecipient({
      recipients: [publicRecipient(accountA), publicRecipient(accountB)],
      plaintext: encoder.encode("per recipient facade"),
      contentType: "text/plain",
      contentEncoding: "utf-8",
    });
    expect(envelopes).toHaveLength(2);
    expect(envelopes.every((entry) => entry instanceof MajikEnvelope)).toBe(true);
    expect(envelopes.every((entry) => entry.distributionMode === "per-recipient")).toBe(true);
    expect(envelopes[0]!.envelopeId).not.toEqual(envelopes[1]!.envelopeId);
    // Per-recipient outputs follow canonical identity-fingerprint order,
    // not the caller's original array order.
    const envelopeForA = envelopes.find(
      (entry) => entry.data.recipients[0]!.identityFingerprint === accountA.fingerprint,
    );
    const envelopeForB = envelopes.find(
      (entry) => entry.data.recipients[0]!.identityFingerprint === accountB.fingerprint,
    );
    expect(envelopeForA).toBeDefined();
    expect(envelopeForB).toBeDefined();
    expect(await envelopeForA!.decryptText(privateRecipient(accountA))).toBe("per recipient facade");
    expect(await envelopeForB!.decryptText(privateRecipient(accountB))).toBe("per recipient facade");
  });

  it("dispatches legacy V3 binary and scanner representations to the read-only adapter", async () => {
    const legacy = await LegacyV3Writer.encrypt({
      plaintext: "historical V3 content",
      recipients: [{
        fingerprint: accountA.fingerprint,
        mlKemPublicKey: accountA.getPublicKey(KeyId.ML_KEM_768),
      }],
      compress: false,
    });
    const binary = new Uint8Array(legacy.toBinary());
    const parsed = parseMJKMSG(binary);
    expect(parsed.version).toBe(3);
    expect(parsed.envelope).toBeInstanceOf(MajikEnvelopeV3);
    expect(parsed.envelope.inspect().legacy).toBe(true);
    expect("encrypt" in parsed.envelope).toBe(false);
    expect(await parsed.envelope.decrypt({
      fingerprint: accountA.fingerprint,
      mlKemSecretKey: accountA.getPrivateKey(KeyId.ML_KEM_768),
    })).toBe("historical V3 content");

    const scanner = legacy.toScannerString();
    const parsedScanner = parseMJKMSGString(scanner);
    expect(parsedScanner.version).toBe(3);
    expect(parsedScanner.envelope.toMJKMSG()).toEqual(binary);
  });

  it("restores historical V3 JSON while ignoring cached plaintext", async () => {
    const legacy = await LegacyV3Writer.encrypt({
      plaintext: "historical V3 JSON content",
      recipients: [{
        fingerprint: accountA.fingerprint,
        mlKemPublicKey: accountA.getPublicKey(KeyId.ML_KEM_768),
      }],
      compress: false,
    });
    const legacyJSON = legacy.toJSON();
    const parsed = MajikEnvelopeV3.fromJSON({
      ...legacyJSON,
      plaintext: "untrusted cached plaintext must be ignored",
    });

    expect(parsed.version).toBe(3);
    expect(parsed.inspect().legacy).toBe(true);
    expect(await parsed.decrypt({
      fingerprint: accountA.fingerprint,
      mlKemSecretKey: accountA.getPrivateKey(KeyId.ML_KEM_768),
    })).toBe("historical V3 JSON content");
  });

  it("does not fall back from malformed V1 CBOR to the legacy V3 reader", () => {
    expect(() => parseMJKMSG(Uint8Array.of(0xaa, 0x00))).toThrow();
    expect(() => parseMJKMSG(Uint8Array.of(2, ...new Array(40).fill(0)))).toThrow(/Unsupported legacy MJKMSG version 2/);
  });

  it("rejects scanner strings with non-canonical Base64", () => {
    expect(() => MajikEnvelope.fromMJKMSGString("~*$MJKMSG:AA=A")).toThrow(/Base64/);
    expect(() => parseMJKMSGString("~*$OTHER:AA==")).toThrow(/prefix/);
  });
});
