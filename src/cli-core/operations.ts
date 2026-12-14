import { KeyId } from "@majikah/majik-key";
import { MajikEnvelope } from "../majik-envelope.js";
import type { MajikIdentity } from "../protocol/legacy/v3/majik-envelope.js";
import {
  COMPRESSION_CODEC_REGISTRY,
  ENCRYPTION_HANDLER_REGISTRY,
  HASH_HANDLER_REGISTRY,
  KEM_HANDLER_REGISTRY,
  KEY_DERIVATION_HANDLER_REGISTRY,
  MJKMSG_V1_DEFAULT_SUITE,
  MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
} from "../core/crypto/index.js";
import { parseMJKMSGInput } from "../protocol/dispatch.js";
import type { ParsedMJKMSG } from "../protocol/dispatch.js";
import { CliError, UsageError } from "./errors.js";
import {
  defaultOutputPath,
  ensureDirectory,
  MAX_CLI_INPUT_BYTES,
  MAX_CLI_PLAINTEXT_BYTES,
  readBoundedFile,
  safeFilePart,
  writeAtomicFile,
} from "./io.js";
import {
  loadMajikKey,
  lockMajikKey,
  toMJKMSGDecryptionIdentity,
  toMJKMSGRecipient,
  unlockMajikKey,
} from "./key.js";

const utf8 = new TextEncoder();

/** Normalized command options shared by the CLI parser and operation layer. */
export interface CommandOptions {
  /** Repeatable recipient account file paths for encrypt. */
  readonly recipients?: readonly string[];
  /** Majik Key KEM ID to use for every recipient; defaults to ML-KEM-768. */
  readonly kemKeyId?: KeyId;
  /** Encryption distribution strategy; defaults to shared. */
  readonly distribution?: "shared" | "per-recipient";
  /** Output file path or per-recipient output directory. */
  readonly output?: string;
  /** Recipient account path required by decrypt. */
  readonly key?: string;
  /** Optional sender identity metadata account path; not a signature or recipient. */
  readonly senderKey?: string;
  /** Caller-declared media type for plaintext content. */
  readonly contentType?: string;
  /** Validate plaintext as UTF-8 and declare utf-8 content encoding. */
  readonly utf8?: boolean;
  /** Opt in to Zstandard when it reduces the output size. */
  readonly compress?: boolean;
  /** Permit replacement of an existing output file. */
  readonly overwrite?: boolean;
  /** Read the account passphrase from the first line of standard input. */
  readonly passphraseStdin?: boolean;
  /** Target representation for the convert command. */
  readonly to?: "scanner" | "mjkmsg";
  /** Stricter plaintext size bound; cannot exceed the hard CLI maximum. */
  readonly maxBytes?: number;
  /** Emit a structured JSON result instead of human-readable text. */
  readonly json?: boolean;
}

/** Machine-readable result shape returned by a successful CLI operation. */
export interface CliResult {
  /** True only for a successful operation result. */
  readonly ok: true;
  /** Command that produced this result. */
  readonly command: string;
  /** Human-readable summary; scanner conversion may place the scanner value here. */
  readonly message: string;
  readonly [key: string]: unknown;
}

interface InputEnvelope {
  readonly parsed: ParsedMJKMSG;
  readonly binaryBytes: Uint8Array;
}

function requirePath(value: string | undefined, option: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new UsageError(option + " is required.");
  }
  return value;
}

function checkMaximum(value: number | undefined, fallback: number, hardMaximum: number): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value <= 0 || value > hardMaximum) {
    throw new UsageError("--max-bytes must be a positive integer no greater than " + hardMaximum + ".");
  }
  return value;
}

function validateRecipientCount(recipients: readonly string[]): void {
  if (recipients.length === 0) throw new UsageError("At least one --recipient key file is required.");
  if (recipients.length > 128) throw new UsageError("MJKMSG V1 supports at most 128 recipients.");
}

function encodeScanner(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let index = 0; index < bytes.byteLength; index += chunk) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
  }
  return "~*$MJKMSG:" + btoa(binary);
}

function isScannerText(bytes: Uint8Array): string | undefined {
  const prefix = utf8.encode("~*$MJKMSG:");
  if (bytes.byteLength < prefix.byteLength) return undefined;
  for (let index = 0; index < prefix.byteLength; index += 1) {
    if (bytes[index] !== prefix[index]) return undefined;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new CliError("Scanner input is not valid UTF-8.");
  }
}

async function readEnvelope(path: string): Promise<InputEnvelope> {
  const bytes = await readBoundedFile(path, MAX_CLI_INPUT_BYTES);
  try {
    const scanner = isScannerText(bytes);
    const parsed = scanner
      ? parseMJKMSGInput(scanner)
      : parseMJKMSGInput(bytes);
    return { parsed, binaryBytes: parsed.envelope.toMJKMSG() };
  } finally {
    bytes.fill(0);
  }
}

function inspectParsed(parsed: ParsedMJKMSG): Readonly<Record<string, unknown>> {
  return parsed.envelope.inspect();
}

/** Encrypt a bounded input file to shared or per-recipient MJKMSG V1 output. */
export async function runEncrypt(input: string, options: CommandOptions): Promise<CliResult> {
  const recipientPaths = options.recipients ?? [];
  validateRecipientCount(recipientPaths);
  const distribution = options.distribution ?? "shared";
  const maximum = checkMaximum(options.maxBytes, MAX_CLI_PLAINTEXT_BYTES, MAX_CLI_PLAINTEXT_BYTES);
  const plaintext = await readBoundedFile(input, maximum);
  const loadedRecipients: Awaited<ReturnType<typeof loadMajikKey>>[] = [];
  let senderKey: Awaited<ReturnType<typeof loadMajikKey>> | undefined;
  const recipientInputs = [];
  try {
    for (const path of recipientPaths) {
      const key = await loadMajikKey(path);
      loadedRecipients.push(key);
      recipientInputs.push(toMJKMSGRecipient(key, options.kemKeyId ?? KeyId.ML_KEM_768));
    }

    let sender: { identityFingerprint: string; identityPublicKey: string } | null = null;
    if (options.senderKey) {
      senderKey = await loadMajikKey(options.senderKey);
      sender = {
        identityFingerprint: senderKey.fingerprint,
        identityPublicKey: senderKey.publicKeyBase64,
      };
    }

    const encryptOptions = {
      recipients: recipientInputs,
      plaintext,
      sender,
      kemKeyId: options.kemKeyId ?? KeyId.ML_KEM_768,
      contentType: options.contentType ?? "application/octet-stream",
      contentEncoding: options.utf8 ? "utf-8" as const : "opaque" as const,
      ...(options.compress ? { compression: { algorithm: "compression:zstd" as const } } : {}),
    };

    if (distribution === "shared") {
      const envelope = await MajikEnvelope.encryptShared(encryptOptions);
      const bytes = envelope.toMJKMSG();
      const output = options.output ?? defaultOutputPath(input, ".mjkmsg");
      try {
        const published = await writeAtomicFile(output, bytes, Boolean(options.overwrite));
        return {
          ok: true,
          command: "encrypt",
          message: "Created a canonical MJKMSG V1 shared envelope.",
          version: 1,
          kemKeyId: envelope.data.recipients[0]!.kemKeyId,
          suiteId: envelope.suiteId,
          distribution,
          output: published,
          recipients: envelope.recipientCount,
          encryptedBytes: bytes.byteLength,
          contentType: options.contentType ?? "application/octet-stream",
          compressed: envelope.data.content.compression !== null,
        };
      } finally {
        bytes.fill(0);
      }
    }

    const envelopes = await MajikEnvelope.encryptPerRecipient(encryptOptions);
    const directory = await ensureDirectory(
      options.output ?? defaultOutputPath(input, ".mjkmsg.d"),
    );
    const outputs: string[] = [];
    for (let index = 0; index < envelopes.length; index += 1) {
      const envelope = envelopes[index]!;
      const fingerprint = envelope.data.recipients[0]!.identityFingerprint;
      const name = String(index + 1).padStart(3, "0") + "-" + safeFilePart(fingerprint) + ".mjkmsg";
      const bytes = envelope.toMJKMSG();
      try {
        outputs.push(await writeAtomicFile(
          directory + "/" + name,
          bytes,
          Boolean(options.overwrite),
        ));
      } finally {
        bytes.fill(0);
      }
    }
    return {
      ok: true,
      command: "encrypt",
      message: "Created independent one-recipient MJKMSG V1 envelopes.",
      version: 1,
      kemKeyId: options.kemKeyId ?? KeyId.ML_KEM_768,
      suiteId: envelopes[0]?.suiteId,
      distribution,
      outputDirectory: directory,
      recipients: outputs.length,
      outputs,
    };
  } finally {
    plaintext.fill(0);
    for (const inputRecipient of recipientInputs) {
      inputRecipient.kemPublicKey.fill(0);
      inputRecipient.keyAgreementPublicKey.fill(0);
    }
    for (const key of loadedRecipients) lockMajikKey(key);
    if (senderKey) lockMajikKey(senderKey);
  }
}

/** Authenticate and decrypt a V1 or historical V3 envelope to an atomic output file. */
export async function runDecrypt(input: string, options: CommandOptions): Promise<CliResult> {
  const keyPath = requirePath(options.key, "--key");
  const loadedKey = await loadMajikKey(keyPath);
  try {
    await unlockMajikKey(loadedKey, Boolean(options.passphraseStdin));
    const parsedInput = await readEnvelope(input);
    let plaintext: Uint8Array | undefined;
    try {
      if (parsedInput.parsed.version === 1) {
        const suite = MJKMSG_V1_CRYPTO_SUITE_REGISTRY.require(parsedInput.parsed.envelope.suiteId);
        plaintext = await parsedInput.parsed.envelope.decrypt(
          toMJKMSGDecryptionIdentity(loadedKey, suite.kemKeyId),
        );
      } else {
        const identity: MajikIdentity = {
          fingerprint: loadedKey.fingerprint,
          mlKemSecretKey: loadedKey.getPrivateKey(KeyId.ML_KEM_768),
        };
        plaintext = utf8.encode(await parsedInput.parsed.envelope.decrypt(identity));
      }
      const maximum = checkMaximum(options.maxBytes, MAX_CLI_PLAINTEXT_BYTES, MAX_CLI_PLAINTEXT_BYTES);
      if (plaintext.byteLength > maximum) {
        throw new CliError("Decrypted output exceeds the configured --max-bytes limit.");
      }
      const output = options.output ?? defaultOutputPath(input, ".decrypted");
      const published = await writeAtomicFile(output, plaintext, Boolean(options.overwrite));
      return {
        ok: true,
        command: "decrypt",
        message: "Decrypted and authenticated MJKMSG content; plaintext was written atomically.",
        version: parsedInput.parsed.version,
        output: published,
        plaintextBytes: plaintext.byteLength,
      };
    } finally {
      plaintext?.fill(0);
      parsedInput.binaryBytes.fill(0);
    }
  } finally {
    lockMajikKey(loadedKey);
  }
}

/** Parse an envelope and return public metadata without authenticating ciphertext. */
export async function runInspect(input: string): Promise<CliResult> {
  const parsedInput = await readEnvelope(input);
  try {
    return {
      ok: true,
      command: "inspect",
      message: "Read public MJKMSG metadata only. No cryptographic authentication was performed.",
      inspection: inspectParsed(parsedInput.parsed),
    };
  } finally {
    parsedInput.binaryBytes.fill(0);
  }
}

/** Validate representation, schema, and resource limits without claiming authenticity. */
export async function runValidate(input: string): Promise<CliResult> {
  const parsedInput = await readEnvelope(input);
  try {
    return {
      ok: true,
      command: "validate",
      message: "MJKMSG structure and declared resource limits are valid. Cryptographic authenticity was not checked.",
      valid: true,
      authenticated: false,
      version: parsedInput.parsed.version,
      inspection: inspectParsed(parsedInput.parsed),
    };
  } finally {
    parsedInput.binaryBytes.fill(0);
  }
}

/** Convert between native envelope bytes and scanner text without decrypting or re-encrypting. */
export async function runConvert(input: string, options: CommandOptions): Promise<CliResult> {
  if (!options.to) throw new UsageError("convert requires --to scanner or --to mjkmsg.");
  const parsedInput = await readEnvelope(input);
  try {
    if (options.to === "scanner") {
      const scanner = encodeScanner(parsedInput.binaryBytes);
      if (options.output) {
        const published = await writeAtomicFile(
          options.output,
          utf8.encode(scanner),
          Boolean(options.overwrite),
        );
        return {
          ok: true,
          command: "convert",
          message: "Converted MJKMSG bytes to the Base64 scanner representation.",
          format: "scanner",
          output: published,
        };
      }
      return {
        ok: true,
        command: "convert",
        message: scanner,
        format: "scanner",
      };
    }

    const output = options.output ?? defaultOutputPath(input, ".mjkmsg");
    const published = await writeAtomicFile(
      output,
      parsedInput.binaryBytes,
      Boolean(options.overwrite),
    );
    return {
      ok: true,
      command: "convert",
      message: "Wrote the canonical MJKMSG binary representation.",
      format: "mjkmsg",
      output: published,
      bytes: parsedInput.binaryBytes.byteLength,
    };
  } finally {
    parsedInput.binaryBytes.fill(0);
  }
}

/** List runtime handlers and the protocol suites authorized for writing. */
export async function runAlgorithms(): Promise<CliResult> {
  return {
    ok: true,
    command: "algorithms",
    message: "Cryptographic handlers and approved MJKMSG V1 KEM/X25519 suites.",
    algorithms: {
      kem: KEM_HANDLER_REGISTRY.list().map((handler) => handler.keyId),
      encryption: ENCRYPTION_HANDLER_REGISTRY.list().map((handler) => handler.id),
      kdf: KEY_DERIVATION_HANDLER_REGISTRY.list().map((handler) => handler.id),
      hashes: HASH_HANDLER_REGISTRY.list().map((handler) => handler.id),
      compression: COMPRESSION_CODEC_REGISTRY.list().map((handler) => handler.alg),
      suites: MJKMSG_V1_CRYPTO_SUITE_REGISTRY.list().map((suite) => suite.id),
      defaultSuite: MJKMSG_V1_DEFAULT_SUITE.id,
      keyAgreement: [KeyId.X25519],
      distributionModes: ["shared", "per-recipient"],
      writableProtocolVersions: [1],
      readableProtocolVersions: [1, 3],
    },
  };
}
