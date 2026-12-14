/** Shared type contracts for crypto-agile MJKMSG protocol handlers. */
/** Return type for primitive handlers that may be synchronous or asynchronous. */
export type MaybePromise<T> = T | Promise<T>;
/** Exact byte length or inclusive allowed-length range for a key or primitive input. */
export type ByteLengthConstraint = number | { readonly min: number; readonly max: number };
