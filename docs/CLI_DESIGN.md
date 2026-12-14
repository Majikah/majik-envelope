# mjkmsg CLI — Design

**Status:** Planned; implementation is scheduled for the CLI/facade PR  
**Executable:** mjkmsg  
**Runtime:** Node.js only  
**Reference:** Majik File's separation of cli/ and cli-core/

## 1. Goals

The CLI exposes the public Majik Envelope API for encrypting, decrypting, inspecting, validating, and converting message envelopes. It is a Node.js application layer and must not cause Node-only modules to enter the browser-compatible encryption core.

## 2. Command surface

| Command | Purpose |
|---|---|
| `mjkmsg encrypt <input>` | Encrypt a bounded plaintext file into a .mjkmsg envelope |
| `mjkmsg decrypt <input>` | Decrypt a .mjkmsg or scanner-string input to a plaintext file |
| `mjkmsg inspect <input>` | Display parsed public metadata without decrypting |
| `mjkmsg validate <input>` | Validate CBOR structure, schema, version, suite, and declared bounds |
| `mjkmsg convert <input>` | Convert between native CBOR and scanner-string representations without decrypting |
| `mjkmsg algorithms` | List registered algorithms and approved writer suites |
| `mjkmsg --version` | Print the installed package version |
| `mjkmsg --help` | Print usage and command help |

There is deliberately no generic verify command. Structural validation does not authenticate encrypted content. Cryptographic authentication is established only during successful decryption with an authorized recipient identity. Sender-authentication verification, if introduced later, must be a separate and explicitly defined operation.

## 3. Planned encryption options

- Repeatable `--recipient <path>` for recipient .mjkkey/account files.
- `--distribution shared|per-recipient`, default shared.
- `--output <path>` for a .mjkmsg output or per-recipient output directory.
- `--format cbor|scanner`, default cbor.
- `--content-type <type>` for explicit content metadata.
- `--compress` to opt into the approved compression profile.
- `--overwrite` to explicitly allow replacing output.
- `--max-bytes <count>` to apply a stricter input limit.
- `--json` for machine-readable result output.

The CLI should not infer recipient secrets from filenames or silently include the sender as a recipient.

## 4. Planned decryption options

- Required recipient `--key <path>`.
- Optional `--output <path>`.
- Optional `--overwrite`.
- Optional `--passphrase-stdin`.
- Optional `--max-bytes <count>`.
- Optional `--json`.

Passphrases are never accepted as command-line arguments. The prompt flow should support a hidden TTY prompt, an explicitly documented environment variable, or the first line of stdin when requested.

## 5. File and scanner conversions

- `mjkmsg convert message.mjkmsg --to scanner` emits the scanner representation.
- `mjkmsg convert message.txt --to cbor` is not an encryption operation and must not be guessed; conversion applies only to already encoded envelope representations.
- Convert must not decrypt, alter metadata, re-encrypt, or change protocol bytes. CBOR-to-scanner and scanner-to-CBOR are byte-preserving transformations.

Plaintext file encryption belongs to encrypt; plaintext file creation belongs to decrypt.

## 6. Safety and filesystem behavior

Follow the relevant Majik File CLI patterns:

- Bounded reads; reject oversized input before full allocation.
- Regular-file validation for path inputs.
- Atomic output staging and commit only after successful completion.
- Refuse overwriting existing files unless explicitly authorized.
- Owner-only POSIX permissions where supported, with accurate Windows ACL caveats.
- Hidden passphrase prompts; never echo secrets.
- Do not print plaintext, private key bytes, CEKs, KEM shared secrets, or derived keys.
- Provide stable machine-readable JSON result shapes.
- Use predictable exit codes for success, operation failure, usage error, and cancellation.
- Ensure malformed input errors do not dump untrusted payload contents.

## 7. Inspection semantics

Inspect and validate are structural operations. They may report version, suite identifier, distribution mode, content type, compression declaration, recipient identifiers, and encoded size after strict parsing.

They must report that cryptographic integrity has not been verified. They must not claim that a recipient wrapper or encrypted content is authentic without successful decryption.

## 8. Source organization

- `src/cli/index.ts`: Commander command definitions and CLI entry point.
- `src/cli-core/operations.ts`: calls the public Majik Envelope facade.
- `src/cli-core/key.ts`: reads and unlocks Majik Key accounts.
- `src/cli-core/io.ts`: bounded file IO and atomic output staging.
- `src/cli-core/prompt.ts`: secure passphrase prompts.
- `src/cli-core/errors.ts`: CLI error and exit-code mapping.
- `src/cli-core/output.ts`: human-readable and JSON result formatting.
- `src/cli-core/types.ts`: CLI option/result contracts.

The package bin is `mjkmsg` and points to `dist/cli/index.js`. The CLI should follow the same minimum supported Node.js runtime selected for the package and Majik File.
