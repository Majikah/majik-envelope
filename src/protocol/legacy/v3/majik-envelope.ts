import {
  aesGcmEncrypt,
  aesGcmDecrypt,
  generateRandomBytes,
  IV_LENGTH,
  mlKemEncapsulate,
  mlKemDecapsulate,
} from "./crypto-provider.js";
import {
  arrayBufferToBase64,
  arrayToBase64,
  base64ToArrayBuffer,
} from "./utils.js";
import { MajikCompressor } from "./majik-compressor.js";
import type {
  EnvelopePayload,
  GroupKey,
  GroupPayload,
  MajikEnvelopeJSON,
  MajikKeyFingerprint,
  SinglePayload,
} from "./types.js";
import { MajikEnvelopeError } from "../../../core/error.js";
import { secureFill } from "../../../core/crypto/zeroize.js";
import {
  LEGACY_V3_AES_KEY_BYTES,
  LEGACY_V3_MAX_CIPHERTEXT_BYTES,
  normalizeLegacyV3Fingerprint,
  snapshotLegacyV3Array,
  normalizeLegacyV3Payload,
  snapshotLegacyV3Record,
} from "./validation.js";
import { ContactKeyId, MajikContact } from "@majikah/majik-contact";

// ─── Constants ────────────────────────────────────────────────────────────────

const PREFIX = "~*$MJKMSG";
const PREFIX_REGEX = /^~\*\$MJKMSG:([A-Za-z0-9+/=]+)$/;
const VERSION = 3;
function boundedUtf8ByteLength(value: string, maximum: number, label: string): number {
  if (value.length > maximum) throw new MajikEnvelopeError(label + " exceeds the 64 MiB limit");
  let total = 0;
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit <= 0x7f) total += 1;
    else if (unit <= 0x7ff) total += 2;
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new MajikEnvelopeError(label + " contains an unpaired high surrogate");
      }
      total += 4;
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new MajikEnvelopeError(label + " contains an unpaired low surrogate");
    } else total += 3;
    if (total > maximum) throw new MajikEnvelopeError(label + " exceeds the 64 MiB limit");
  }
  return total;
}

const FINGERPRINT_LEN = 32; // SHA-256 = 32 bytes
const ML_KEM_PK_LEN = 1184; // ML-KEM-768 public key
const ML_KEM_SK_LEN = 2400; // ML-KEM-768 secret key
const AES_KEY_LEN = LEGACY_V3_AES_KEY_BYTES;
const AES_GCM_TAG_LEN = 16;

// ─── Public Interfaces ────────────────────────────────────────────────────────

/** Any account or contact that can receive an encrypted message. */
export interface MajikRecipient {
  fingerprint: string; // base64 SHA-256 of X25519 public key (for lookup)
  mlKemPublicKey: Uint8Array; // 1184 bytes — ML-KEM-768 public key
}

/** The decrypting account's private ML-KEM key. */
export interface MajikIdentity {
  fingerprint: string; // used to find this identity's key entry in group envelopes
  mlKemSecretKey: Uint8Array; // 2400 bytes — ML-KEM-768 secret key
}

/** @internal Legacy V3 writer inputs retained for compatibility tests only. */
export interface EncryptOptions {
  plaintext: string;
  recipients: MajikRecipient[]; // 1 = solo, 2+ = group
  senderFingerprint?: string; // required for group (stored as envelope fingerprint)
  compress?: boolean; // default: true
}

/**
 * @internal Historical V3 implementation retained for read-only compatibility.
 *
 * The package-root adapter exposes parsing, inspection, byte-preserving
 * serialization, and decryption only. New messages must use the V1 facade.
 */
export class MajikEnvelope {
  private readonly _fingerprint: string;
  private readonly _payload: EnvelopePayload;
  private _plaintext?: string;

  /** @internal Create the legacy V3 representation from validated historical fields. */
  private constructor(
    fingerprint: string,
    payload: EnvelopePayload,
    plaintext?: string,
  ) {
    this._fingerprint = fingerprint;
    this._payload = payload;
    this._plaintext = plaintext;
  }

  // ── Getters ───────────────────────────────────────────────────────────────

  /** Return the historical envelope identity fingerprint. */
  get fingerprint(): MajikKeyFingerprint {
    return this._fingerprint;
  }
  /** @deprecated Historical in-memory plaintext cache; never serialized by V1. */
  get plaintext(): string | undefined {
    return this._plaintext;
  }
  /** Return whether this legacy payload contains group recipient entries. */
  get isGroup(): boolean {
    return "keys" in this._payload;
  }
  /** Return whether this legacy payload contains one recipient. */
  get isSingle(): boolean {
    return !this.isGroup;
  }
  /** Return the historical V3 protocol version. */
  get version(): 3 {
    return VERSION;
  }

  // ── ENCRYPT ───────────────────────────────────────────────────────────────

  /**
   * Encrypt plaintext for one or more recipients.
   *
   * Single  (1 recipient):
   *   Encapsulate → 32-byte sharedSecret used directly as AES-GCM key.
   *   Result: { iv, ciphertext, mlKemCipherText }
   *
   * Group (2+ recipients):
   *   Generate random 32-byte AES key → encrypt message once.
   *   Per recipient: encapsulate → encryptedAesKey = aesKey XOR sharedSecret.
   *   Result: { iv, ciphertext, keys: [...] }
   *
   * @throws MajikEnvelopeError on empty plaintext, missing recipients, bad key sizes.
   * @internal Historical V3 writer; never use for new application messages.
   */
  static async encrypt(options: EncryptOptions): Promise<MajikEnvelope> {
    const input = snapshotLegacyV3Record(
      options,
      "Legacy V3 encryption options",
      ["plaintext", "recipients"],
      ["senderFingerprint", "compress"],
    );
    if (typeof input.plaintext !== "string" || input.plaintext.trim().length === 0) {
      throw new MajikEnvelopeError("Plaintext cannot be empty");
    }
    const plaintext = input.plaintext;
    for (let index = 0; index < plaintext.length; index += 1) {
      const unit = plaintext.charCodeAt(index);
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const next = plaintext.charCodeAt(index + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          throw new MajikEnvelopeError("Plaintext contains an unpaired high surrogate");
        }
        index += 1;
      } else if (unit >= 0xdc00 && unit <= 0xdfff) {
        throw new MajikEnvelopeError("Plaintext contains an unpaired low surrogate");
      }
    }
    boundedUtf8ByteLength(plaintext, 64 * 1024 * 1024, "Legacy V3 plaintext");

    const rawRecipients = snapshotLegacyV3Array(input.recipients, "Legacy V3 recipients");
    const recipients: MajikRecipient[] = [];
    const seen = new Set<string>();
    try {
      for (let index = 0; index < rawRecipients.length; index += 1) {
        const recipient = snapshotLegacyV3Record(
          rawRecipients[index],
          "Legacy V3 recipients[" + index + "]",
          ["fingerprint", "mlKemPublicKey"],
        );
        const fingerprint = normalizeLegacyV3Fingerprint(
          recipient.fingerprint,
          "Legacy V3 recipient fingerprint",
        );
        if (seen.has(fingerprint)) {
          throw new MajikEnvelopeError("Legacy V3 recipients contain duplicate fingerprints");
        }
        seen.add(fingerprint);
        const publicKey = recipient.mlKemPublicKey;
        if (
          !(publicKey instanceof Uint8Array) ||
          !(publicKey.buffer instanceof ArrayBuffer) ||
          publicKey.byteLength !== ML_KEM_PK_LEN
        ) {
          throw new MajikEnvelopeError("mlKemPublicKey must be " + ML_KEM_PK_LEN + " bytes");
        }
        const copiedPublicKey = new Uint8Array(ML_KEM_PK_LEN);
        copiedPublicKey.set(publicKey);
        recipients.push({ fingerprint, mlKemPublicKey: copiedPublicKey });
      }

      const senderFingerprint = input.senderFingerprint === undefined
        ? undefined
        : normalizeLegacyV3Fingerprint(input.senderFingerprint, "Legacy V3 sender fingerprint");
      if (recipients.length > 1 && !senderFingerprint) {
        throw new MajikEnvelopeError("senderFingerprint is required for group messages");
      }
      const compress = input.compress === undefined ? true : input.compress;
      if (typeof compress !== "boolean") {
        throw new MajikEnvelopeError("compress must be a boolean");
      }

      const message = compress
        ? await MajikCompressor.compress("plaintext", plaintext)
        : plaintext;
      const encoded = new TextEncoder().encode(message);
      try {
        if (encoded.byteLength > LEGACY_V3_MAX_CIPHERTEXT_BYTES - AES_GCM_TAG_LEN) {
          throw new MajikEnvelopeError("Legacy V3 encrypted content exceeds the compatibility size limit");
        }

        let payload: EnvelopePayload;
        let envelopeFingerprint: string;
        if (recipients.length === 1) {
          const recipient = recipients[0]!;
          const { sharedSecret, cipherText } = mlKemEncapsulate(recipient.mlKemPublicKey);
          try {
            const iv = generateRandomBytes(IV_LENGTH);
            const ciphertext = aesGcmEncrypt(sharedSecret, iv, encoded);
            payload = {
              iv: arrayToBase64(iv),
              ciphertext: arrayToBase64(ciphertext),
              mlKemCipherText: arrayToBase64(cipherText),
            } satisfies SinglePayload;
            envelopeFingerprint = recipient.fingerprint;
          } finally {
            secureFill(sharedSecret);
          }
        } else {
          const aesKey = generateRandomBytes(AES_KEY_LEN);
          try {
            const iv = generateRandomBytes(IV_LENGTH);
            const ciphertext = aesGcmEncrypt(aesKey, iv, encoded);
            const keys: GroupKey[] = [];
            for (const recipient of recipients) {
              const { sharedSecret, cipherText } = mlKemEncapsulate(recipient.mlKemPublicKey);
              const encryptedAesKey = new Uint8Array(AES_KEY_LEN);
              try {
                for (let index = 0; index < AES_KEY_LEN; index += 1) {
                  encryptedAesKey[index] = aesKey[index]! ^ sharedSecret[index]!;
                }
                keys.push({
                  fingerprint: recipient.fingerprint,
                  mlKemCipherText: arrayToBase64(cipherText),
                  encryptedAesKey: arrayToBase64(encryptedAesKey),
                });
              } finally {
                secureFill(sharedSecret);
                secureFill(encryptedAesKey);
              }
            }
            payload = {
              iv: arrayToBase64(iv),
              ciphertext: arrayToBase64(ciphertext),
              keys,
            } satisfies GroupPayload;
            envelopeFingerprint = senderFingerprint!;
          } finally {
            secureFill(aesKey);
          }
        }

        const normalizedPayload = normalizeLegacyV3Payload(payload);
        return new MajikEnvelope(envelopeFingerprint, normalizedPayload);
      } finally {
        secureFill(encoded);
      }
    } catch (error) {
      if (error instanceof MajikEnvelopeError) throw error;
      throw new MajikEnvelopeError("Encryption failed", error);
    } finally {
      for (const recipient of recipients) secureFill(recipient.mlKemPublicKey);
    }
  }

  // ── DECRYPT ───────────────────────────────────────────────────────────────

  /**
   * Decrypt this envelope with the holder's ML-KEM secret key.
   *
   * Single:  decapsulate → sharedSecret → AES-GCM key → plaintext.
   * Group: find key entry by fingerprint → decapsulate → XOR to recover
   *        group AES key → AES-GCM decrypt → plaintext.
   *
   * Decompression is applied automatically if the payload is compressed.
   *
   * Note: ML-KEM decapsulation never throws on wrong key — it returns a
   * garbage shared secret, which causes AES-GCM authentication to fail.
   * That surfaces here as a MajikEnvelopeError.
   *
   * @throws MajikEnvelopeError on wrong key, missing key entry, or corrupted data.
   * @internal Used only by the public read-only V3 adapter.
   */
  async decrypt(identity: MajikIdentity): Promise<string> {
    const identityInput = snapshotLegacyV3Record(
      identity,
      "Legacy V3 decryption identity",
      ["fingerprint", "mlKemSecretKey"],
    );
    const fingerprint = normalizeLegacyV3Fingerprint(
      identityInput.fingerprint,
      "Legacy V3 decryption identity fingerprint",
    );
    const suppliedSecret = identityInput.mlKemSecretKey;
    if (
      !(suppliedSecret instanceof Uint8Array) ||
      !(suppliedSecret.buffer instanceof ArrayBuffer) ||
      suppliedSecret.byteLength !== ML_KEM_SK_LEN
    ) {
      throw new MajikEnvelopeError("Legacy V3 ML-KEM secret key must be exactly " + ML_KEM_SK_LEN + " bytes");
    }
    const mlKemSecretKey = new Uint8Array(ML_KEM_SK_LEN);
    mlKemSecretKey.set(suppliedSecret);

    let sharedSecret: Uint8Array | undefined;
    let encryptedAesKey: Uint8Array | undefined;
    let aesKey: Uint8Array | undefined;
    let plain: Uint8Array | null = null;
    try {
      if (this.isSingle && fingerprint !== this._fingerprint) {
        throw new MajikEnvelopeError("MJKMSG V3 decryption failed");
      }

      if (this.isSingle) {
        const payload = this._payload as SinglePayload;
        const mlKemCT = new Uint8Array(base64ToArrayBuffer(payload.mlKemCipherText));
        sharedSecret = mlKemDecapsulate(mlKemCT, mlKemSecretKey);
        const iv = new Uint8Array(base64ToArrayBuffer(payload.iv));
        const ciphertext = new Uint8Array(base64ToArrayBuffer(payload.ciphertext));
        plain = aesGcmDecrypt(sharedSecret, iv, ciphertext);
      } else {
        const payload = this._payload as GroupPayload;
        const entry = payload.keys.find((item) => item.fingerprint === fingerprint);
        if (!entry) {
          throw new MajikEnvelopeError(`No key entry found for fingerprint "${fingerprint}"`);
        }

        const mlKemCT = new Uint8Array(base64ToArrayBuffer(entry.mlKemCipherText));
        sharedSecret = mlKemDecapsulate(mlKemCT, mlKemSecretKey);
        encryptedAesKey = new Uint8Array(base64ToArrayBuffer(entry.encryptedAesKey));
        aesKey = new Uint8Array(AES_KEY_LEN);
        for (let index = 0; index < AES_KEY_LEN; index += 1) {
          aesKey[index] = encryptedAesKey[index]! ^ sharedSecret[index]!;
        }

        const iv = new Uint8Array(base64ToArrayBuffer(payload.iv));
        const ciphertext = new Uint8Array(base64ToArrayBuffer(payload.ciphertext));
        plain = aesGcmDecrypt(aesKey, iv, ciphertext);
      }

      if (!plain) {
        throw new MajikEnvelopeError("Decryption failed — wrong key or corrupted envelope");
      }

      let result = new TextDecoder("utf-8", { fatal: true }).decode(plain);
      if (result.startsWith("mjkcmp:")) {
        result = (await MajikCompressor.decompress("plaintext", result)) as string;
      }

      this._plaintext = result;
      return result;
    } catch (error) {
      if (error instanceof MajikEnvelopeError) throw error;
      throw new MajikEnvelopeError("Decryption failed", error);
    } finally {
      secureFill(mlKemSecretKey);
      secureFill(sharedSecret);
      secureFill(encryptedAesKey);
      secureFill(aesKey);
      secureFill(plain);
    }
  }

  /** @internal Convert a legacy Contact object into the historical V3 recipient shape. */
  static async buildMajikRecipientFromContact(
    contact: MajikContact,
  ): Promise<MajikRecipient> {
    if (!contact)
      throw new Error(`A contact is required to build a MajikRecipient`);

    // Contact 1.x exposes validated raw key bytes through the namespaced accessor.
    const mlPubKey = contact.getPublicKey(ContactKeyId.ML_KEM_768);

    if (!mlPubKey || mlPubKey.length === 0) {
      throw new MajikEnvelopeError(
        `Recipient key "${contact.fingerprint}" has no ML-KEM public key. `,
      );
    }
    return {
      fingerprint: contact.fingerprint,
      mlKemPublicKey: mlPubKey,
    };
  }

  /** @internal Convert legacy Contact objects into unique historical V3 recipients. */
  static async buildMajikRecipientsFromContacts(
    contacts: MajikContact[],
  ): Promise<MajikRecipient[]> {
    if (!contacts || contacts.length === 0) return [];

    const recipients: MajikRecipient[] = [];
    const seen = new Set<string>();
    const invalidContacts: string[] = [];

    for (const contact of contacts) {
      if (!contact) continue;

      // dedupe by fingerprint
      if (seen.has(contact.fingerprint)) continue;

      const mlPubKey = contact.getPublicKey(ContactKeyId.ML_KEM_768);

      if (!mlPubKey || mlPubKey.length === 0) {
        invalidContacts.push(contact.fingerprint);
        continue;
      }

      recipients.push({
        fingerprint: contact.fingerprint,
        mlKemPublicKey: mlPubKey,
      });

      seen.add(contact.fingerprint);
    }

    if (invalidContacts.length > 0) {
      throw new MajikEnvelopeError(
        `Invalid ML-KEM public key for contact(s): ${invalidContacts.join(", ")}`,
      );
    }

    return recipients;
  }

  // ── SERIALIZATION ─────────────────────────────────────────────────────────

  /** Scanner string: ~*$MJKMSG:<base64> */
  toScannerString(): string {
    return `${PREFIX}:${arrayBufferToBase64(this.toBinary())}`;
  }

  /** Serialize the historical V3 header and JSON payload into its original binary form. */
  toBinary(): ArrayBuffer {
    const version = new Uint8Array([VERSION]);
    const fingerprint = new Uint8Array(base64ToArrayBuffer(this._fingerprint));
    const payloadJson = new TextEncoder().encode(JSON.stringify(this._payload));

    const out = new Uint8Array(
      version.length + fingerprint.length + payloadJson.length,
    );
    out.set(version, 0);
    out.set(fingerprint, version.length);
    out.set(payloadJson, version.length + fingerprint.length);

    return out.buffer as ArrayBuffer;
  }

  /** Serialize the historical V3 cache representation (including deprecated plaintext cache). */
  toJSON(): MajikEnvelopeJSON {
    return {
      version: VERSION,
      fingerprint: this._fingerprint,
      payload: this._payload,
      plaintext: this._plaintext,
    };
  }

  // ── PARSING ───────────────────────────────────────────────────────────────

  /** Parse the historical V3 scanner string from a Base64-wrapped binary envelope. */
  static fromScannerString(str: string): MajikEnvelope {
    const match = PREFIX_REGEX.exec(str.trim());
    if (!match) {
      throw new MajikEnvelopeError(
        `Invalid format — expected ${PREFIX}:<base64>`,
      );
    }
    try {
      return MajikEnvelope.fromBinary(base64ToArrayBuffer(match[1]));
    } catch (err) {
      if (err instanceof MajikEnvelopeError) throw err;
      throw new MajikEnvelopeError("Failed to parse scanner string", err);
    }
  }

  /** Parse the legacy V3 binary header and its bounded JSON payload. */
  static fromBinary(blob: ArrayBuffer): MajikEnvelope {
    const view = new Uint8Array(blob);

    if (view.length < 1 + FINGERPRINT_LEN + 1) {
      throw new MajikEnvelopeError("Binary envelope too short");
    }

    const version = view[0];
    if (version !== VERSION) {
      throw new MajikEnvelopeError(
        `Unsupported envelope version: ${version}. Only v3 (ML-KEM) is supported.`,
      );
    }

    const fpBytes = view.slice(1, 1 + FINGERPRINT_LEN);
    const fingerprint = arrayBufferToBase64(
      fpBytes.buffer.slice(
        fpBytes.byteOffset,
        fpBytes.byteOffset + fpBytes.length,
      ),
    );

    if (view.byteLength > 128 * 1024 * 1024) {
      throw new MajikEnvelopeError("Legacy V3 binary envelope exceeds the 128 MiB input limit");
    }
    let payload: EnvelopePayload;
    try {
      payload = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(view.slice(1 + FINGERPRINT_LEN)),
      );
    } catch {
      throw new MajikEnvelopeError("Failed to parse envelope payload JSON");
    }

    const normalizedPayload = normalizeLegacyV3Payload(payload);
    return new MajikEnvelope(fingerprint, normalizedPayload);
  }

  /** Restore a historical V3 JSON cache payload after validating its encrypted payload. */
  static fromJSON(json: MajikEnvelopeJSON): MajikEnvelope {
    const record = snapshotLegacyV3Record(
      json,
      "Legacy V3 JSON envelope",
      ["version", "fingerprint", "payload"],
      ["plaintext"],
    );
    if (record.version !== VERSION) {
      throw new MajikEnvelopeError("Only historical V3 JSON envelopes are supported");
    }
    if (record.plaintext !== undefined) {
      if (
        typeof record.plaintext !== "string" ||
        record.plaintext.length > 64 * 1024 * 1024 ||
        new TextEncoder().encode(record.plaintext).byteLength > 64 * 1024 * 1024
      ) {
        throw new MajikEnvelopeError("Legacy V3 plaintext cache exceeds its 64 MiB limit");
      }
    }
    const fingerprint = normalizeLegacyV3Fingerprint(
      record.fingerprint,
      "Legacy V3 envelope fingerprint",
    );
    const payload = normalizeLegacyV3Payload(record.payload);
    // The optional historical plaintext cache is deliberately not restored.
    return new MajikEnvelope(fingerprint, payload);
  }

  // ── PRIVATE: Payload validation ───────────────────────────────────────────


}
