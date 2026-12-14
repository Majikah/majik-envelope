import { randomUUID } from "node:crypto";
import { link, mkdir, open, rename, rm, stat, unlink } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { CliError } from "./errors.js";

/** Hard upper bound for envelope/scanner input files accepted by the CLI. */
export const MAX_CLI_INPUT_BYTES = 128 * 1024 * 1024;
/** Hard upper bound for key-account files accepted by the CLI. */
export const MAX_CLI_KEY_BYTES = 16 * 1024 * 1024 + 128;
/** Hard upper bound for plaintext processed by one CLI operation. */
export const MAX_CLI_PLAINTEXT_BYTES = 64 * 1024 * 1024;

/** Resolve a non-empty user path against the current working directory. */
export const MAX_CLI_PATH_CHARS = 4096;

export function resolvePath(path: string): string {
  if (typeof path !== "string" || path.length === 0 || path.length > MAX_CLI_PATH_CHARS || path.trim() === "") {
    throw new CliError("A non-empty path is required.", 2);
  }
  return resolve(process.cwd(), path);
}

/**
 * Read a regular file into memory after checking its size and file type.
 * @param path - User-supplied path.
 * @param maximum - Maximum permitted byte length.
 * @returns The file bytes; the caller owns the returned buffer.
 * @throws {CliError} If the file is missing, not regular, or exceeds the bound.
 */
export async function readBoundedFile(path: string, maximum = MAX_CLI_INPUT_BYTES): Promise<Uint8Array> {
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_CLI_INPUT_BYTES) {
    throw new CliError("The configured file size limit is invalid.");
  }
  const absolute = resolvePath(path);
  let handle: FileHandle | undefined;
  try {
    handle = await open(absolute, "r");
    const info = await handle.stat();
    if (!info.isFile()) throw new CliError("Input must be a regular file.");
    if (!Number.isSafeInteger(info.size) || info.size < 0 || info.size > maximum) {
      throw new CliError("Input exceeds the configured " + maximum + "-byte limit.");
    }
    const bytes = new Uint8Array(info.size);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) throw new CliError("Input file changed or was truncated while reading.");
      offset += bytesRead;
    }
    return bytes;
  } catch (error) {
    if (error instanceof CliError) throw error;
    const code = (error as NodeJS.ErrnoException).code;
    throw new CliError(code === "ENOENT" ? "Input file was not found." : "Unable to read input file.", 1, { cause: error });
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

/** Publish a complete output atomically; never replace an existing file without --overwrite. */
export async function writeAtomicFile(
  path: string,
  bytes: Uint8Array,
  overwrite = false,
): Promise<string> {
  if (!(bytes instanceof Uint8Array) || !(bytes.buffer instanceof ArrayBuffer)) {
    throw new CliError("Output must be a non-shared Uint8Array.");
  }
  if (bytes.byteLength > MAX_CLI_INPUT_BYTES) {
    throw new CliError("Output exceeds the configured 128 MiB limit.");
  }
  const absolute = resolvePath(path);
  await mkdir(dirname(absolute), { recursive: true, mode: 0o700 });
  const temporary = resolve(dirname(absolute), ".mjkmsg-" + randomUUID() + ".tmp");
  const snapshot = new Uint8Array(bytes.byteLength);
  for (let index = 0; index < bytes.byteLength; index += 1) snapshot[index] = bytes[index]!;
  let handle: FileHandle | undefined;
  try {
    handle = await open(temporary, "wx", 0o600);
    let offset = 0;
    while (offset < snapshot.byteLength) {
      const { bytesWritten } = await handle.write(snapshot, offset, snapshot.byteLength - offset, null);
      if (bytesWritten <= 0) throw new CliError("Output write made no forward progress.");
      offset += bytesWritten;
    }
    await handle.sync();
    await handle.close();
    handle = undefined;
    if (overwrite) {
      await rename(temporary, absolute);
    } else {
      await link(temporary, absolute);
      await unlink(temporary);
    }
    return absolute;
  } catch (error) {
    await handle?.close().catch(() => undefined);
    await rm(temporary, { force: true }).catch(() => undefined);
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new CliError("Output already exists. Pass --overwrite to replace it.", 1, { cause: error });
    }
    if (error instanceof CliError) throw error;
    throw new CliError("Unable to publish output file.", 1, { cause: error });
  } finally {
    snapshot.fill(0);
  }
}

/** Create a private output directory and return its absolute path. */
export async function ensureDirectory(path: string): Promise<string> {
  const absolute = resolvePath(path);
  await mkdir(absolute, { recursive: true, mode: 0o700 });
  const info = await stat(absolute);
  if (!info.isDirectory()) throw new CliError("Per-recipient output path must be a directory.");
  return absolute;
}

/** Derive a sibling output path from an input path and explicit suffix. */
export function defaultOutputPath(input: string, suffix: string): string {
  return resolve(dirname(resolvePath(input)), basename(input) + suffix);
}

/** Normalize an untrusted identifier into a bounded, filesystem-safe filename part. */
export function safeFilePart(value: string): string {
  const result = value.normalize("NFKD")
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return result || "recipient";
}
