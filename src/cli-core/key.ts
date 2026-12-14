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

/** Extract the normalized V1 recipient identity and ML-KEM public key from an account. */
export function toMJKMSGRecipient(key: MajikKey): MJKMSGV1RecipientPublicKey {
  if (!key.hasKey(KeyId.ML_KEM_768)) {
    throw new CliError("Majik Key account does not contain an ML-KEM-768 public key.");
  }
  return {
    identityFingerprint: key.fingerprint,
    identityPublicKey: key.publicKeyBase64,
    kemPublicKey: key.getPublicKey(KeyId.ML_KEM_768),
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

/** Extract V1 recipient identity and unlocked private ML-KEM material for decryption. */
export function toMJKMSGDecryptionIdentity(key: MajikKey): MJKMSGV1RecipientPrivateKey {
  if (key.isLocked) throw new CliError("Majik Key must be unlocked before decryption.");
  if (!key.hasKey(KeyId.ML_KEM_768)) {
    throw new CliError("Majik Key account does not contain an ML-KEM-768 keypair.");
  }
  return {
    identityFingerprint: key.fingerprint,
    identityPublicKey: key.publicKeyBase64,
    kemPublicKey: key.getPublicKey(KeyId.ML_KEM_768),
    kemSecretKey: key.getPrivateKey(KeyId.ML_KEM_768),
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
