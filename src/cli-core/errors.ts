/** Error carrying the stable process exit code used by the mjkmsg executable. */
export class CliError extends Error {
  /** Create a CLI operation error with an optional cause and process exit code. */
  constructor(
    message: string,
    readonly exitCode = 1,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "CliError";
  }
}

/** Error for invalid command syntax or missing/invalid command options. */
export class UsageError extends CliError {
  /** Create a usage error; the executable reports these with exit code 2. */
  constructor(message: string) {
    super(message, 2);
    this.name = "UsageError";
  }
}
