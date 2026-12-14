import { CliError, UsageError } from "./errors.js";

const ENV_PASSPHRASE = "MAJIK_ENVELOPE_PASSPHRASE";
const MAX_PASSPHRASE_LENGTH = 4096;

/** @internal Read a bounded passphrase line from standard input. */
async function readStdinPassphrase(): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const newline = buffer.indexOf(0x0a);
    const part = newline >= 0 ? buffer.subarray(0, newline) : buffer;
    total += part.byteLength;
    if (total > MAX_PASSPHRASE_LENGTH * 4) {
      throw new CliError("Passphrase input exceeds the configured limit.");
    }
    chunks.push(part);
    if (newline >= 0) break;
  }
  const value = Buffer.concat(chunks, total).toString("utf8").replace(/\r$/, "");
  return validate(value);
}

/** @internal Enforce the non-empty passphrase and character-count bounds. */
function validate(value: string): string {
  if (value.length === 0) throw new UsageError("Passphrase must not be empty.");
  if (value.length > MAX_PASSPHRASE_LENGTH) {
    throw new CliError("Passphrase exceeds the configured character limit.");
  }
  return value;
}

/** @internal Read a passphrase without echoing terminal input. */
function readHidden(prompt: string): Promise<string> {
  const input = process.stdin;
  if (!input.isTTY || typeof input.setRawMode !== "function") {
    throw new CliError(
      "A hidden terminal prompt is unavailable. Set MAJIK_ENVELOPE_PASSPHRASE or use --passphrase-stdin.",
    );
  }
  return new Promise((resolve, reject) => {
    let value = "";
    let finished = false;
    const cleanup = (): void => {
      if (finished) return;
      finished = true;
      input.removeListener("data", onData);
      input.setRawMode(false);
      input.pause();
      process.stderr.write("\n");
    };
    const onData = (chunk: Buffer | string): void => {
      for (const character of chunk.toString("utf8")) {
        if (character === "\u0003") {
          cleanup();
          reject(new CliError("Operation cancelled.", 130));
          return;
        }
        if (character === "\r" || character === "\n" || character === "\u0004") {
          cleanup();
          try { resolve(validate(value)); } catch (error) { reject(error); }
          return;
        }
        if (character === "\u0008" || character === "\u007f") {
          value = value.slice(0, -1);
        } else if (character >= " ") {
          if (value.length >= MAX_PASSPHRASE_LENGTH) {
            cleanup();
            reject(new CliError("Passphrase exceeds the configured character limit."));
            return;
          }
          value += character;
        }
      }
    };
    try {
      input.setRawMode(true);
      input.resume();
      input.on("data", onData);
      process.stderr.write(prompt);
    } catch (error) {
      cleanup();
      reject(error);
    }
  });
}

/**
 * Obtain a passphrase from stdin, the configured environment variable, or a hidden terminal prompt.
 * @param passphraseStdin - When true, read the first line of stdin instead of prompting.
 * @returns A validated passphrase string.
 * @throws {CliError} When no safe input source is available or input exceeds limits.
 */
export async function getPassphrase(passphraseStdin = false): Promise<string> {
  if (passphraseStdin) return readStdinPassphrase();
  const fromEnvironment = process.env[ENV_PASSPHRASE];
  if (fromEnvironment) return validate(fromEnvironment);
  return readHidden("Majik Key passphrase: ");
}
