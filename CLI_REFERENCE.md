# Majik Envelope CLI Reference

**Executable:** mjkmsg  
**Package:** @majikah/majik-envelope 1.0.0  
**Runtime:** Node.js  
**Default writer:** MJKMSG V1  
**Readable formats:** MJKMSG V1 and historical V3

The CLI is a Node.js application layer. It uses the public Majik Envelope API and is separate from the browser-compatible protocol core.

## 1. Install and get help

~~~bash
npm install --global @majikah/majik-envelope

mjkmsg --help
mjkmsg --version
~~~

The version command prints mjkmsg 1.0.0. Use --json with supported commands for machine-readable output.

## 2. Command summary

| Command | Syntax | Behavior |
|---|---|---|
| encrypt | mjkmsg encrypt <input> --recipient <key-file> [options] | Encrypt a bounded plaintext file into a V1 envelope. |
| decrypt | mjkmsg decrypt <input> --key <key-file> [options] | Authenticate and decrypt V1 or historical V3 content. |
| inspect | mjkmsg inspect <input> [--json] | Display structural public metadata; does not authenticate ciphertext. |
| validate | mjkmsg validate <input> [--json] | Validate format/schema/limits; does not authenticate ciphertext. |
| convert | mjkmsg convert <input> --to scanner or mjkmsg [options] | Convert an existing envelope representation without decrypting or re-encrypting. |
| algorithms | mjkmsg algorithms [--json] | List registered handlers and the suite currently authorized for writing. |

There is no generic verify command. Structural validation is not cryptographic authentication.

## 3. Encrypt

~~~bash
mjkmsg encrypt ./message.txt \
  --recipient ./alice.mjkkey \
  --kem pq:ml-kem-1024 \
  --utf8 \
  --content-type text/plain
~~~

### Options

| Option | Meaning |
|---|---|
| --recipient <path> | Required and repeatable. Majik Key JSON or native .mjkkey recipient file. |
| --kem <KeyId> | KEM profile used for every recipient: `pq:ml-kem-512`, `pq:ml-kem-768`, or `pq:ml-kem-1024`. Defaults to `pq:ml-kem-768`. |
| --distribution <mode> | shared (default) or per-recipient. |
| --sender-key <path> | Optional sender identity metadata. It does not add the sender as a recipient and is not a signature. |
| --content-type <type> | Content type; defaults to application/octet-stream. |
| --utf8 | Validate plaintext as UTF-8 and declare utf-8 content encoding. |
| --compress | Opt in to suite-authorized Zstandard compression; the compressed form is kept only when smaller. |
| -o, --output <path> | Output .mjkmsg file for shared mode or output directory for per-recipient mode. |
| --overwrite | Permit replacing an existing output. |
| --max-bytes <count> | Apply a stricter positive input byte limit; cannot exceed the CLI plaintext ceiling. |
| --json | Print a machine-readable result. |

Shared mode produces one envelope with the recipient list represented in the envelope. Per-recipient mode creates independent one-recipient envelopes and writes them to an output directory.

The sender is not implicitly a recipient. Supply the sender's key as a recipient too when sender-side decryption is required.

Recipient account files are used for public key material; encryption does not need to unlock the recipient accounts. Each recipient account must contain the selected KEM keypair and its X25519 keypair. ML-KEM-768 and X25519 are part of Majik Key's core account keys; ML-KEM-512 and ML-KEM-1024 must be provisioned as optional account keys before selecting them. Missing keys are rejected rather than silently replaced by ML-KEM-768.

## 4. Decrypt

~~~bash
mjkmsg decrypt ./message.mjkmsg --key ./alice.mjkkey
~~~

### Options

| Option | Meaning |
|---|---|
| --key <path> | Required. Recipient Majik Key JSON or native .mjkkey account file. |
| -o, --output <path> | Plaintext output path. Defaults to an output sibling path. |
| --passphrase-stdin | Read the first line of stdin as the account passphrase. |
| --max-bytes <count> | Apply a stricter decrypted-output byte limit; cannot exceed the CLI plaintext ceiling. |
| --overwrite | Permit replacing an existing output. |
| --json | Print a machine-readable result. |

The recipient account must be unlocked for decryption. V1 authenticates the selected recipient wrapper and content before plaintext is written. Historical V3 messages use the read-only V3 adapter.

### Passphrase sources

Supported sources are checked in this order:

1. --passphrase-stdin, when the option is supplied;
2. MAJIK_ENVELOPE_PASSPHRASE environment variable;
3. hidden interactive terminal prompt.

Passphrases are never accepted as command-line arguments. Avoid exposing them through shell history, logs, process listings, or CI output.

## 5. Inspect and validate

~~~bash
mjkmsg inspect ./message.mjkmsg
mjkmsg validate ./message.mjkmsg --json
~~~

inspect parses the envelope and reports public metadata such as protocol version, suite, distribution mode, recipient identifiers, content type, compression declaration, and encoded sizes.

validate checks format, schema, and declared resource limits. Both operations are structural only. Their output must not be interpreted as proof that the ciphertext is authentic or that a specific sender created it. Authentication occurs during successful decryption.

## 6. Convert

~~~bash
mjkmsg convert ./message.mjkmsg --to scanner
mjkmsg convert ./message.mjkmsg --to mjkmsg -o ./copy.mjkmsg
~~~

The input to convert must already be an encoded MJKMSG native or scanner representation. The operation does not encrypt plaintext files, decrypt envelopes, modify metadata, or re-encrypt. V1 conversion preserves the canonical bytes; V3 conversion preserves the original legacy bytes.

--to accepts scanner or mjkmsg. With --to scanner and no output path, the scanner string is written to stdout. With an output path, the converted representation is written atomically.

## 7. Algorithms

~~~bash
mjkmsg algorithms
mjkmsg algorithms --json
~~~

The result lists available KEM, key-agreement, AEAD, KDF, hash, and compression handlers, followed by the approved suite IDs, the default suite, distribution modes, and readable/writable protocol versions.

The fields have distinct meanings:

| JSON field | Meaning |
|---|---|
| `kem`, `keyAgreement`, `encryption`, `kdf`, `hashes`, `compression` | Primitive handlers compiled into this CLI build. |
| `suites` | Complete cryptographic profiles approved for the V1 writer. |
| `defaultSuite` | Suite selected by `mjkmsg encrypt` when writing V1. |
| `writableProtocolVersions` | Protocol generations this build can create. |
| `readableProtocolVersions` | Protocol generations this build can parse/read. |

The stock 1.0.0 build contains three approved KEM profiles: ML-KEM-512 + X25519, ML-KEM-768 + X25519, and ML-KEM-1024 + X25519. All profiles use HKDF-SHA-256, AES-256-GCM, and SHA-256, with optional Zstandard compression. The `hashes` inventory also includes SHA-384, SHA-512, SHA3-256, and SHA3-512, but the CLI does not expose a switch to create an alternate hash suite.

### Selecting another KEM

Use `--kem` to select a supported profile:

~~~bash
mjkmsg encrypt ./message.txt --recipient ./alice.mjkkey --kem pq:ml-kem-1024 --utf8
~~~

The accepted values are `pq:ml-kem-512`, `pq:ml-kem-768`, and `pq:ml-kem-1024`. When omitted, the CLI uses ML-KEM-768. Every recipient account must contain the selected KEM keypair and X25519. The CLI reads the selected suite from the envelope during decryption, so the decrypt command does not need a `--kem` option.

X25519 is the fixed key-agreement component in all three built-in profiles. AES-256-GCM is also fixed; this release does not expose `--aead`, `--suite`, `--kdf`, or `--hash` overrides. A KEM identifier outside the three listed profiles is rejected. The API and CLI never guess, downgrade, or silently substitute another algorithm.

The suite ID is part of each envelope. A reader must have the matching suite and primitive handlers available; an unknown suite must be rejected rather than guessed or silently substituted.

## 8. File limits and output behavior

- Maximum envelope/scanner input file: 128 MiB.
- Maximum key-account file: 16 MiB plus a small format allowance.
- Maximum plaintext input or decrypted output: 64 MiB.
- Maximum recipients per V1 envelope: 128.
- A stricter --max-bytes value can be selected per operation, but cannot exceed the hard plaintext ceiling.
- Input must be a regular file.
- Outputs are staged and published atomically after completion.
- Existing outputs are not replaced unless --overwrite is specified.
- Newly created files/directories use restrictive POSIX permissions where supported; Windows uses inherited ACLs.

## 9. JSON results and exit codes

Use --json for structured output. Successful operations include ok=true and a command field; additional output fields depend on the command.

| Exit code | Meaning |
|---:|---|
| 0 | Success. |
| 1 | Operation failure. |
| 2 | Usage or invalid command options. |
| 130 | Cancelled. |

Do not parse human-readable terminal output when a stable machine-readable result is available.

## 10. Runtime boundary

The CLI imports Node.js filesystem, path, terminal, and process APIs from src/cli and src/cli-core. Do not import CLI modules into browser applications. Browser integrations should use the package-root cryptographic and parsing APIs directly.
