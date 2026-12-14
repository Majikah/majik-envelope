import { randomUUID } from "node:crypto";
import { link, mkdir, open, rename, rm, stat, unlink } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { CliError } from "./errors.js";

export const MAX_CLI_INPUT_BYTES = 128 * 1024 * 1024;
export const MAX_CLI_KEY_BYTES = 16 * 1024 * 1024 + 128;
export const MAX_CLI_PLAINTEXT_BYTES = 64 * 1024 * 1024;

export function resolvePath(path: string): string {
  if (typeof path !== "string" || path.trim() === "") {
    throw new CliError("A non-empty path is required.", 2);
  }
  return resolve(process.cwd(), path);
}

export async function readBoundedFile(path: string, maximum = MAX_CLI_INPUT_BYTES): Promise<Uint8Array> {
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
  if (!(bytes instanceof Uint8Array)) throw new CliError("Output must be a Uint8Array.");
  const absolute = resolvePath(path);
  await mkdir(dirname(absolute), { recursive: true, mode: 0o700 });
  const temporary = resolve(dirname(absolute), ".mjkmsg-" + randomUUID() + ".tmp");
  let handle: FileHandle | undefined;
  try {
    handle = await open(temporary, "wx", 0o600);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesWritten } = await handle.write(bytes, offset, bytes.byteLength - offset, null);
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
  }
}

export async function ensureDirectory(path: string): Promise<string> {
  const absolute = resolvePath(path);
  await mkdir(absolute, { recursive: true, mode: 0o700 });
  const info = await stat(absolute);
  if (!info.isDirectory()) throw new CliError("Per-recipient output path must be a directory.");
  return absolute;
}

export function defaultOutputPath(input: string, suffix: string): string {
  return resolve(dirname(resolvePath(input)), basename(input) + suffix);
}

export function safeFilePart(value: string): string {
  const result = value.normalize("NFKD")
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return result || "recipient";
}
