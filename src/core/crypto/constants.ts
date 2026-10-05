

/**
 * Argon2id parameters.
 *
 * PASSPHRASE (protecting the private key at rest):
 *   m=65536 (64 MB)
 *   t=3  — 3 passes
 *   p=4  — 4 parallel lanes
 *
 */
export const ARGON2_PARAMS = {
  PASSPHRASE: {
    m: 65536, // memory in KB (128 MB)
    t: 3, // time cost (passes)
    p: 4, // parallelism (lanes)
    dkLen: 32, // output length in bytes (256-bit AES key)
  },
  MNEMONIC: {
    m: 65536, // 64 MB
    t: 3,
    p: 2,
    dkLen: 32,
  },
} as const;

export type ARGON2_PARAMS = (typeof ARGON2_PARAMS)[keyof typeof ARGON2_PARAMS];
