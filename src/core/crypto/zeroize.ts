/**
 * Best-effort cleanup for sensitive buffers owned by this package.
 * JavaScript runtimes may copy buffers internally, so this is defense-in-depth,
 * not a guarantee of physical memory erasure. Never wipe caller-owned keys.
 */
export function secureFill(buffer: Uint8Array | null | undefined): void {
  if (buffer && buffer.byteLength > 0) buffer.fill(0);
}
/** Best-effort overwrite of one or more owned secret byte buffers. */
export function secureFillMany(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buffer of buffers) secureFill(buffer);
}
/**
 * Execute a synchronous operation and clear the supplied owned secret buffers
 * regardless of whether the operation returns or throws.
 */
export function withZeroize<T>(buffers: Array<Uint8Array | null | undefined>, operation: () => T): T {
  try { return operation(); } finally { secureFillMany(...buffers); }
}
