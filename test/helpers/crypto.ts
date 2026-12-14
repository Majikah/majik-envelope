// test/helpers/crypto.ts
import { MajikKey } from "@majikah/majik-key";
import type { KeyId } from "@majikah/majik-key";

/**
 * Generates a fresh, fully-upgraded, and UNLOCKED MajikKey for testing.
 * Uses a 128-bit mnemonic for faster test execution.
 */
export async function getTestKey(name?: string, extraKeys: readonly KeyId[] = []): Promise<MajikKey> {
  // Return a pre-seeded or quickly generated key for testing

  const testPassphrase = "test_passphrase";

  const generatedMnemonic = await MajikKey.generateMnemonic();

  const key = await MajikKey.create(
    generatedMnemonic,
    testPassphrase,
    name || "Test Account",
    { keys: [...extraKeys] },
  );

  return key;
}
