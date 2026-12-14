import { MajikKey, KeyId } from "@majikah/majik-key";
import type {
  MJKMSGV1RecipientPrivateKey,
  MJKMSGV1RecipientPublicKey,
} from "../majik-envelope.js";
import { CliError } from "./errors.js";
import { MAX_CLI_KEY_BYTES, readBoundedFile } from "./io.js";
import { getPassphrase } from "./prompt.js";

const MJKKEY_MAGIC = new TextEncoder().encode("MJKKEY");

/** Load a bounded Majik Key JSON or native MJKKEY account file. */
export async function loadMajikKey(path: string): Promise<MajikKey> {
  const bytes = await readBoundedFile(path, MAX_CLI_KEY_BYTES);
  try {
    const hasMagic = bytes.byteLength >= MJKKEY_MAGIC.byteLength &&
      MJKKEY_MAGIC.every((value, index) => bytes[index] === value);
    if (path.toLowerCase().endsWith(".mjkkey") || hasMagic) {
      return await MajikKey.fromMJKKEY(bytes);
    }
    let json: string;
    try {
      json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (error) {
      throw new CliError("Majik Key input is neither a valid .mjkkey file nor UTF-8 JSON.", 1, { cause: error });
    }
    return MajikKey.fromJSON(json);
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw new CliError("Unable to parse the supplied Majik Key account.", 1, { cause: error });
  } finally {
    bytes.fill(0);
  }
}

/** Extract the normalized V1 recipient identity and selected KEM/X25519 public keys from an account. */
export function toMJKMSGRecipient(
  key: MajikKey,
  kemKeyId: KeyId = KeyId.ML_KEM_768,
): MJKMSGV1RecipientPublicKey {
  if (!key.hasKey(kemKeyId)) {
    throw new CliError(`Majik Key account does not contain the requested KEM keypair: ${kemKeyId}.`);
  }
  if (!key.hasKey(KeyId.X25519)) {
    throw new CliError("Majik Key account does not contain the required X25519 keypair.");
  }
  return {
    identityFingerprint: key.fingerprint,
    identityPublicKey: key.publicKeyBase64,
    kemPublicKey: key.getPublicKey(kemKeyId),
    keyAgreementPublicKey: key.getPublicKey(KeyId.X25519),
  };
}

/** Unlock a CLI-loaded account using an approved passphrase input source. */
export async function unlockMajikKey(
  key: MajikKey,
  passphraseStdin = false,
): Promise<void> {
  if (key.isUnlocked) return;
  const passphrase = await getPassphrase(passphraseStdin);
  try {
    await key.unlock(passphrase);
  } catch (error) {
    throw new CliError("Unable to unlock Majik Key. Check the passphrase and account integrity.", 1, { cause: error });
  }
}

/** Extract V1 recipient identity and unlocked private KEM/X25519 material for decryption. */
export function toMJKMSGDecryptionIdentity(
  key: MajikKey,
  kemKeyId: KeyId,
): MJKMSGV1RecipientPrivateKey {
  if (key.isLocked) throw new CliError("Majik Key must be unlocked before decryption.");
  if (!key.hasKey(kemKeyId)) {
    throw new CliError(`Majik Key account does not contain the KEM keypair required by this envelope: ${kemKeyId}.`);
  }
  if (!key.hasKey(KeyId.X25519)) {
    throw new CliError("Majik Key account does not contain the required X25519 keypair.");
  }
  return {
    identityFingerprint: key.fingerprint,
    identityPublicKey: key.publicKeyBase64,
    kemPublicKey: key.getPublicKey(kemKeyId),
    kemSecretKey: key.getPrivateKey(kemKeyId),
    keyAgreementPublicKey: key.getPublicKey(KeyId.X25519),
    keyAgreementSecretKey: key.getPrivateKey(KeyId.X25519),
  };
}

/** Lock an account after CLI use, including operation failure paths. */
export function lockMajikKey(key: MajikKey): void {
  try {
    if (key.isUnlocked) key.lock();
  } catch {
    // Preserve the original command error/result.
  }
}
