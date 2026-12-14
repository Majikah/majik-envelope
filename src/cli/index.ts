#!/usr/bin/env node
/**
 * Node.js CLI for the MJKMSG file and scanner-string representations.
 * This module is intentionally outside the browser-compatible protocol core.
 */
import { parseArgs } from "node:util";
import { KeyId } from "@majikah/majik-key";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { CliError, UsageError } from "../cli-core/errors.js";
import {
  runAlgorithms,
  runConvert,
  runDecrypt,
  runEncrypt,
  runInspect,
  runValidate,
} from "../cli-core/operations.js";
import type { CommandOptions, CliResult } from "../cli-core/operations.js";

const HELP = "Majik Envelope — MJKMSG V1\n\n" +
  "Usage:\n" +
  "  mjkmsg encrypt <input> --recipient <key-file> [options]\n" +
  "  mjkmsg decrypt <input> --key <key-file> [options]\n" +
  "  mjkmsg inspect <input> [--json]\n" +
  "  mjkmsg validate <input> [--json]\n" +
  "  mjkmsg convert <input> --to scanner|mjkmsg [options]\n" +
  "  mjkmsg algorithms [--json]\n\n" +
  "Commands:\n" +
  "  encrypt      Encrypt a file into a MJKMSG V1 envelope.\n" +
  "  decrypt      Authenticate and decrypt a MJKMSG V1 or legacy V3 envelope.\n" +
  "  inspect      Show public metadata; does not authenticate ciphertext.\n" +
  "  validate     Validate the envelope structure; does not authenticate ciphertext.\n" +
  "  convert      Convert between canonical binary and scanner-string representations.\n" +
  "  algorithms   List the registered MJKMSG algorithms and suite.\n\n" +
  "Encrypt options:\n" +
  "  --recipient <path>       Majik Key JSON or .mjkkey recipient; repeatable.\n" +
  "  --kem <KeyId>            pq:ml-kem-512, pq:ml-kem-768, or pq:ml-kem-1024 (default pq:ml-kem-768).\n" +
  "  --distribution <mode>    shared (default) or per-recipient.\n" +
  "  --sender-key <path>      Optional sender identity metadata; not a signature.\n" +
  "  --content-type <type>    Content type (default application/octet-stream).\n" +
  "  --utf8                   Mark plaintext as UTF-8 and validate it before encryption.\n" +
  "  --compress               Opt in to Zstandard compression (kept only when smaller).\n" +
  "  -o, --output <path>      Output .mjkmsg file or per-recipient output directory.\n" +
  "  --overwrite              Permit replacing existing output.\n\n" +
  "  --max-bytes <count>      Apply a stricter plaintext input limit.\n\n" +
  "Decrypt options:\n" +
  "  --key <path>             Recipient Majik Key JSON or .mjkkey account.\n" +
  "  -o, --output <path>      Plaintext output path.\n" +
  "  --passphrase-stdin       Read the first line of stdin as the account passphrase.\n" +
  "  --max-bytes <count>      Apply a stricter plaintext size limit.\n\n" +
  "  --overwrite              Permit replacing existing output.\n\n" +
  "Convert options:\n" +
  "  --to <format>            scanner or mjkmsg.\n" +
  "  -o, --output <path>      Write the converted representation to a file.\n" +
  "  --overwrite              Permit replacing existing output.\n\n" +
  "Passphrase sources:\n" +
  "  MAJIK_ENVELOPE_PASSPHRASE environment variable\n" +
  "  --passphrase-stdin\n" +
  "  hidden interactive terminal prompt\n\n" +
  "Passphrases are never accepted as command-line arguments.\n" +
  "The --json option is accepted by every command.\n" +
  "Exit codes: 0 success · 1 operation failure · 2 usage error · 130 cancelled.\n";

/** Internal normalized result returned by the strict Node.js argument parser. */
interface ParsedCommandLine {
  readonly command?: string;
  readonly input?: string;
  readonly options: CommandOptions;
  readonly help: boolean;
  readonly version: boolean;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asBoolean(value: unknown): boolean {
  return value === true;
}

function parseMaxBytes(value: unknown): number | undefined {
  const text = asString(value);
  if (text === undefined) return undefined;
  if (!/^[1-9][0-9]*$/.test(text)) {
    throw new UsageError("--max-bytes must be a positive integer.");
  }
  const parsed = Number(text);
  if (!Number.isSafeInteger(parsed)) throw new UsageError("--max-bytes is outside the safe integer range.");
  return parsed;
}

function parseCommandLine(args: readonly string[]): ParsedCommandLine {
  const parsed = parseArgs({
    args: [...args],
    allowPositionals: true,
    strict: true,
    options: {
      recipient: { type: "string", multiple: true },
      kem: { type: "string" },
      distribution: { type: "string" },
      output: { type: "string", short: "o" },
      key: { type: "string" },
      "sender-key": { type: "string" },
      "content-type": { type: "string" },
      utf8: { type: "boolean" },
      compress: { type: "boolean" },
      overwrite: { type: "boolean" },
      "passphrase-stdin": { type: "boolean" },
      to: { type: "string" },
      "max-bytes": { type: "string" },
      json: { type: "boolean" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean" },
    },
  });

  const command = parsed.positionals[0];
  const input = parsed.positionals[1];
  if (parsed.positionals.length > 2) {
    throw new UsageError("Too many positional arguments.");
  }
  const distribution = asString(parsed.values.distribution);
  if (distribution !== undefined && distribution !== "shared" && distribution !== "per-recipient") {
    throw new UsageError("--distribution must be shared or per-recipient.");
  }
  const to = asString(parsed.values.to);
  if (to !== undefined && to !== "scanner" && to !== "mjkmsg") {
    throw new UsageError("--to must be scanner or mjkmsg.");
  }
  const recipients = parsed.values.recipient ?? [];
  const kemKeyId = asString(parsed.values.kem);
  if (
    kemKeyId !== undefined &&
    kemKeyId !== KeyId.ML_KEM_512 &&
    kemKeyId !== KeyId.ML_KEM_768 &&
    kemKeyId !== KeyId.ML_KEM_1024
  ) {
    throw new UsageError("--kem must be pq:ml-kem-512, pq:ml-kem-768, or pq:ml-kem-1024.");
  }
  const maxBytes = parseMaxBytes(parsed.values["max-bytes"]);
  return {
    ...(command ? { command } : {}),
    ...(input ? { input } : {}),
    options: {
      recipients,
      ...(kemKeyId === undefined ? {} : { kemKeyId }),
      ...(distribution === undefined ? {} : { distribution }),
      ...(asString(parsed.values.output) === undefined ? {} : { output: asString(parsed.values.output) }),
      ...(asString(parsed.values.key) === undefined ? {} : { key: asString(parsed.values.key) }),
      ...(asString(parsed.values["sender-key"]) === undefined ? {} : { senderKey: asString(parsed.values["sender-key"]) }),
      ...(asString(parsed.values["content-type"]) === undefined ? {} : { contentType: asString(parsed.values["content-type"]) }),
      utf8: asBoolean(parsed.values.utf8),
      compress: asBoolean(parsed.values.compress),
      overwrite: asBoolean(parsed.values.overwrite),
      passphraseStdin: asBoolean(parsed.values["passphrase-stdin"]),
      ...(to === undefined ? {} : { to }),
      ...(maxBytes === undefined ? {} : { maxBytes }),
      json: asBoolean(parsed.values.json),
    },
    help: asBoolean(parsed.values.help),
    version: asBoolean(parsed.values.version),
  };
}

function printResult(result: CliResult, json: boolean): void {
  if (json) {
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    return;
  }
  if (result.command === "convert" && result.format === "scanner" &&
      typeof result.message === "string" && result.message.startsWith("~*$MJKMSG:")) {
    process.stdout.write(result.message + "\n");
    return;
  }
  process.stdout.write(String(result.message) + "\n");
  if (result.output) process.stdout.write("Output: " + String(result.output) + "\n");
  if (result.outputDirectory) process.stdout.write("Output directory: " + String(result.outputDirectory) + "\n");
  if (result.outputs && Array.isArray(result.outputs)) {
    for (const output of result.outputs) process.stdout.write("Output: " + String(output) + "\n");
  }
  if (result.inspection) process.stdout.write(JSON.stringify(result.inspection, null, 2) + "\n");
  if (result.algorithms) process.stdout.write(JSON.stringify(result.algorithms, null, 2) + "\n");
}

function assertInput(input: string | undefined): string {
  if (!input) throw new UsageError("An input file path is required.");
  return input;
}

/**
 * Execute the mjkmsg command-line application.
 * @param args - Arguments excluding the executable name; defaults to process.argv.
 */
export async function runCli(args: readonly string[] = process.argv.slice(2)): Promise<void> {
  const parsed = parseCommandLine(args);
  if (parsed.version) {
    process.stdout.write("mjkmsg 1.0.0\n");
    return;
  }
  if (parsed.help || !parsed.command) {
    process.stdout.write(HELP);
    return;
  }

  let result: CliResult;
  switch (parsed.command) {
    case "encrypt":
      result = await runEncrypt(assertInput(parsed.input), parsed.options);
      break;
    case "decrypt":
      result = await runDecrypt(assertInput(parsed.input), parsed.options);
      break;
    case "inspect":
      result = await runInspect(assertInput(parsed.input));
      break;
    case "validate":
      result = await runValidate(assertInput(parsed.input));
      break;
    case "convert":
      result = await runConvert(assertInput(parsed.input), parsed.options);
      break;
    case "algorithms":
      result = await runAlgorithms();
      break;
    default:
      throw new UsageError("Unknown command: " + parsed.command + "\n\n" + HELP);
  }
  printResult(result, Boolean(parsed.options.json));
}

/** Render a CLI failure to stderr and set the process exit code. */
export function printFailure(error: unknown): void {
  const message = error instanceof Error ? error.message : "Unexpected CLI failure.";
  const code = error instanceof CliError ? error.exitCode : 1;
  process.stderr.write("mjkmsg: " + message + "\n");
  process.exitCode = code;
}

const invokedPath = process.argv[1];
if (invokedPath && resolve(invokedPath) === fileURLToPath(import.meta.url)) {
  runCli().catch(printFailure);
}
