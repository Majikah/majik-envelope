/** Shared type contracts for crypto-agile MJKMSG protocol handlers. */
export type MaybePromise<T> = T | Promise<T>;
/** Exact byte length or inclusive allowed-length range for a key or primitive input. */
export type ByteLengthConstraint = number | { readonly min: number; readonly max: number };
