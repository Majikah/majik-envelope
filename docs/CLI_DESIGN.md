# mjkmsg CLI — Design and Implementation

**Status:** Implemented in the V1 facade PR  
**Executable:** `mjkmsg`  
**Runtime:** Node.js only  
**Parser:** Node.js `node:util.parseArgs`; no third-party CLI dependency

## 1. Goals

The CLI exposes the public Majik Envelope API for encrypting, decrypting, inspecting, validating, and converting MJKMSG envelopes. It is a Node.js application layer and must not cause Node-only modules to enter the browser-compatible encryption core.

The message format is whole-buffer and bounded. CLI operations use a 64 MiB plaintext ceiling by default, and callers may choose a stricter `--max-bytes` value for plaintext input or output.

## 2. Command surface

| Command | Purpose |
|---|---|
| `mjkmsg encrypt <input>` | Encrypt a bounded plaintext file into an MJKMSG V1 envelope |
| `mjkmsg decrypt <input>` | Authenticate and decrypt a V1 or legacy V3 envelope |
| `mjkmsg inspect <input>` | Display parsed public metadata without decrypting |
| `mjkmsg validate <input>` | Validate format/schema/resource limits without claiming cryptographic authenticity |
| `mjkmsg convert <input>` | Convert between native MJKMSG bytes and scanner-string representation |
| `mjkmsg algorithms` | List registered handlers and approved writer suites |
| `mjkmsg --version` | Print the package CLI version |
| `mjkmsg --help` | Print usage and command help |

There is deliberately no generic verify command. Structural validation does not authenticate encrypted content. Cryptographic authentication is established only during successful decryption with an authorized recipient identity. Sender-authentication verification, if introduced later, must be a separate and explicitly defined operation.

## 3. Encryption options

- Repeatable `--recipient <path>` for recipient .mjkkey/account files.
- `--distribution shared|per-recipient`, default shared.
- Optional `--sender-key <path>` for sender identity metadata; this does not add the sender as a recipient and is not a signature.
- `--output <path>` for a .mjkmsg output file or per-recipient output directory.
- `--content-type <type>` for explicit content metadata.
- `--utf8` to require and declare UTF-8 plaintext.
- `--compress` to opt into suite-authorized Zstandard; compression is retained only when smaller.
- `--overwrite` to explicitly allow replacing an existing output.
- `--max-bytes <count>` to apply a stricter input limit.
- `--json` for machine-readable result output.

Recipient keys can be encrypted Majik Key JSON or native .mjkkey files. Encryption uses public key material and does not unlock accounts. The CLI must not infer recipients from filenames or silently include the sender as a recipient.

## 4. Decryption options

- Required recipient `--key <path>`.
- Optional `--output <path>`.
- Optional `--overwrite`.
- Optional `--passphrase-stdin`.
- Optional `--max-bytes <count>`.
- Optional `--json`.

Passphrases are never accepted as command-line arguments. Supported sources are the `MAJIK_ENVELOPE_PASSPHRASE` environment variable, the first stdin line when `--passphrase-stdin` is used, or a hidden interactive terminal prompt.

The V1 path verifies identity/key association through the normalized Majik Key account values, authenticates the recipient wrapper and content, and only then returns plaintext. The V3 path delegates to the read-only legacy adapter.

## 5. File and scanner conversions

- `mjkmsg convert message.mjkmsg --to scanner` emits the scanner representation.
- `mjkmsg convert message.txt --to mjkmsg` is not an encryption operation and must not be guessed; conversion applies only to already encoded MJKMSG representations.
- Convert must not decrypt, alter metadata, or re-encrypt. V1 conversion preserves canonical bytes; V3 conversion preserves the original legacy bytes.
- Scanner files are UTF-8 text containing the exact prefix and Base64 payload. Native files contain binary bytes.

Plaintext file encryption belongs to encrypt; plaintext file creation belongs to decrypt.

## 6. Safety and filesystem behavior

- Bounded regular-file reads; reject oversized input before allocation.
- Atomic output staging and publish only after the complete result is available.
- Refuse overwriting existing files unless explicitly authorized.
- Owner-only POSIX permissions where supported; on Windows, access is governed by inherited filesystem ACLs.
- Hidden passphrase prompts; never echo secrets.
- Do not print plaintext, private key bytes, CEKs, KEM shared secrets, or derived wrapping keys.
- Provide stable machine-readable JSON result shapes.
- Use predictable exit codes: 0 success, 1 operation failure, 2 usage error, and 130 cancellation.
- Malformed-input errors must not dump untrusted payload contents.

## 7. Inspection semantics

Inspect and validate are structural operations. They may report protocol version, suite identifier, distribution mode, content type, compression declaration, recipient identifiers, and encoded size after strict parsing.

They must report that cryptographic integrity has not been verified. They must not claim that a recipient wrapper or encrypted content is authentic without successful decryption.

## 8. Source organization

- `src/cli/index.ts`: Node.js argument parsing and executable entry point.
- `src/cli-core/operations.ts`: calls the public Majik Envelope facade.
- `src/cli-core/key.ts`: reads and unlocks Majik Key accounts.
- `src/cli-core/io.ts`: bounded file IO and atomic output publication.
- `src/cli-core/prompt.ts`: hidden passphrase prompts and stdin input.
- `src/cli-core/errors.ts`: CLI error and exit-code mapping.

The package `bin` entry is `mjkmsg` and points to `dist/cli/index.js`. Node APIs are confined to the CLI directories; the protocol and crypto core remain browser-compatible.
