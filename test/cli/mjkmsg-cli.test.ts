import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "../helpers/crypto.js";
import { runDecrypt, runEncrypt, runInspect, runValidate, runConvert } from "../../src/cli-core/operations.js";
import { runCli } from "../../src/cli/index.js";
import { UsageError } from "../../src/cli-core/errors.js";

describe("mjkmsg CLI operations", () => {
  let directory: string;
  let keyFile: string;
  let plaintextFile: string;
  let encryptedFile: string;
  let decryptedFile: string;
  let scannerFile: string;
  let account: Awaited<ReturnType<typeof getTestKey>>;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), "mjkmsg-cli-"));
    account = await getTestKey("mjkmsg-cli-integration", [KeyId.ML_KEM_512, KeyId.ML_KEM_1024]);
    keyFile = join(directory, "recipient.json");
    plaintextFile = join(directory, "message.txt");
    encryptedFile = join(directory, "message.mjkmsg");
    decryptedFile = join(directory, "message.decrypted");
    scannerFile = join(directory, "message.scanner.txt");
    await writeFile(keyFile, JSON.stringify(account.toJSON()), { mode: 0o600 });
    await writeFile(plaintextFile, "CLI MJKMSG integration message.", { mode: 0o600 });
  }, 30_000);

  afterAll(async () => {
    account?.lock();
    await rm(directory, { recursive: true, force: true });
    vi.unstubAllEnvs();
  });

  it("encrypts, inspects, validates, converts, and decrypts an envelope", async () => {
    const encrypted = await runEncrypt(plaintextFile, {
      recipients: [keyFile],
      contentType: "text/plain",
      utf8: true,
      output: encryptedFile,
    });
    expect(encrypted.ok).toBe(true);
    expect(encrypted.version).toBe(1);
    expect(encrypted.output).toBe(encryptedFile);

    const inspection = await runInspect(encryptedFile);
    expect(inspection.inspection).toMatchObject({
      format: "MJKMSG",
      version: 1,
      recipientCount: 1,
      authenticated: false,
    });

    const validation = await runValidate(encryptedFile);
    expect(validation.valid).toBe(true);
    expect(validation.authenticated).toBe(false);

    const converted = await runConvert(encryptedFile, {
      to: "scanner",
      output: scannerFile,
    });
    expect(converted.format).toBe("scanner");
    const scannerText = await readFile(scannerFile, "utf8");
    expect(scannerText.startsWith("~*$MJKMSG:")).toBe(true);

    vi.stubEnv("MAJIK_ENVELOPE_PASSPHRASE", "test_passphrase");
    const decrypted = await runDecrypt(scannerFile, {
      key: keyFile,
      output: decryptedFile,
    });
    expect(decrypted.version).toBe(1);
    expect(await readFile(decryptedFile, "utf8")).toBe("CLI MJKMSG integration message.");
  });

  it("encrypts and decrypts with a selected ML-KEM-1024 keypair", async () => {
    const alternateEncrypted = join(directory, "message-ml-kem-1024.mjkmsg");
    const alternateDecrypted = join(directory, "message-ml-kem-1024.decrypted");
    const encrypted = await runEncrypt(plaintextFile, {
      recipients: [keyFile],
      kemKeyId: KeyId.ML_KEM_1024,
      contentType: "text/plain",
      utf8: true,
      output: alternateEncrypted,
    });
    expect(encrypted.kemKeyId).toBe(KeyId.ML_KEM_1024);
    expect(String(encrypted.suiteId)).toContain("ml-kem-1024-x25519");

    const inspected = await runInspect(alternateEncrypted);
    expect(inspected.inspection).toMatchObject({
      recipients: [{ kemKeyId: KeyId.ML_KEM_1024 }],
    });

    vi.stubEnv("MAJIK_ENVELOPE_PASSPHRASE", "test_passphrase");
    const decrypted = await runDecrypt(alternateEncrypted, {
      key: keyFile,
      output: alternateDecrypted,
    });
    expect(decrypted.version).toBe(1);
    expect(await readFile(alternateDecrypted, "utf8")).toBe("CLI MJKMSG integration message.");
  });

  it("rejects unsupported CLI KEM identifiers", async () => {
    await expect(runCli([
      "encrypt",
      plaintextFile,
      "--recipient",
      keyFile,
      "--kem",
      "pq:unknown-kem",
    ])).rejects.toBeInstanceOf(UsageError);
  });

  it("does not overwrite output without explicit authorization", async () => {
    await expect(runEncrypt(plaintextFile, {
      recipients: [keyFile],
      output: encryptedFile,
    })).rejects.toThrow(/overwrite/);
  });

  it("returns a usage error for an unknown CLI command", async () => {
    await expect(runCli(["not-a-command"])).rejects.toBeInstanceOf(UsageError);
  });
});
