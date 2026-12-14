/** Shared type contracts for crypto-agile MJKMSG protocol handlers. */
export type MaybePromise<T> = T | Promise<T>;
export type ByteLengthConstraint = number | { readonly min: number; readonly max: number };
