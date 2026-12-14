# Majik Envelope

**Majik Envelope** implements the MJKMSG encrypted-message format used by the Majikah ecosystem. The current writer is MJKMSG V1: deterministic CBOR, ML-KEM-768 key establishment, HKDF-SHA-256 recipient wrapping-key derivation, and AES-256-GCM authenticated encryption.

MJKMSG V1 supports bounded byte payloads, UTF-8 text, shared multi-recipient distribution, and independent per-recipient envelopes. Optional Zstandard compression is disabled by default.

> **Protocol status:** MJKMSG V1 is the current new-format writer. Historical V3 envelopes remain readable and decryptable through a read-only compatibility adapter. V2 is reserved. An independent cryptographic review is still required before making production-readiness claims.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

## Documentation

- [MJKMSG Specification](./MJKMSG_SPEC.md) — consolidated protocol and file-format specification.
- [MJKMSG V1 Wire Specification](./docs/MJKMSG_V1_WIRE_SPEC.md) — exact deterministic-CBOR maps, transcripts, and limits.
- [Compatibility and Migration](./docs/COMPATIBILITY.md) — V1/V3 parsing and API migration policy.
- [0.3.x to 0.4.0 Migration](./docs/MIGRATION_0.3_TO_0.4.md) — breaking API changes and consumer migration examples.
- [Security Review](./docs/SECURITY_REVIEW.md) — threat model, limitations, and review requirements.
- [CLI Design](./docs/CLI_DESIGN.md) — command behavior and filesystem/passphrase safety.
- [Cryptographic Handler Contracts](./docs/CRYPTO_HANDLER_CONTRACTS.md) — KEM, AEAD, KDF, hash, compression, and suite registries.
- [Masterplan](./MASTERPLAN.md) — architecture and implementation sequence.

## Installation

~~~bash
npm install @majikah/majik-envelope
~~~

The package provides the JavaScript/TypeScript API and a Node.js executable named `mjkmsg`.

## Quick start

The cryptographic core accepts normalized identity fields and raw ML-KEM key bytes. A Majik Key account is the source of those values; an application integrating Majik Key must verify account-to-key ownership before calling the core.

~~~ts
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikEnvelope } from "@majikah/majik-envelope";

const recipientAccount = await MajikKey.fromJSON(recipientAccountJson);

const envelope = await MajikEnvelope.encrypt({
  recipients: [{
    identityFingerprint: recipientAccount.fingerprint,
    identityPublicKey: recipientAccount.publicKeyBase64,
    kemPublicKey: recipientAccount.getPublicKey(KeyId.ML_KEM_768),
  }],
  plaintext: new TextEncoder().encode("Hello from MJKMSG V1."),
  contentType: "text/plain",
  contentEncoding: "utf-8",
});

// Native .mjkmsg bytes: exactly one deterministic-CBOR envelope.
const binary = envelope.toMJKMSG();

// Scanner transport: prefix + Base64 of those exact bytes.
const scanner = envelope.toMJKMSGString();
~~~

The native representation is the canonical MJKMSG V1 byte sequence. The scanner string is a transport wrapper; it is not a second serialization format.

## Decrypt

A recipient account must be unlocked before obtaining its private ML-KEM key. The high-level application should obtain the public and private material from the same validated Majik Key account.

~~~ts
await recipientAccount.unlock(passphrase);

const parsed = MajikEnvelope.fromMJKMSG(binary);
const plaintext = await parsed.decryptText({
  identityFingerprint: recipientAccount.fingerprint,
  identityPublicKey: recipientAccount.publicKeyBase64,
  kemPublicKey: recipientAccount.getPublicKey(KeyId.ML_KEM_768),
  kemSecretKey: recipientAccount.getPrivateKey(KeyId.ML_KEM_768),
});

recipientAccount.lock();
~~~

For arbitrary bytes, use `decrypt()` instead of `decryptText()`. Text decoding is allowed only when the authenticated content descriptor declares UTF-8.

## Shared and per-recipient distribution

**Shared mode** encrypts content once and independently wraps the same CEK for every recipient.

~~~ts
const shared = await MajikEnvelope.encryptShared({
  recipients: [aliceRecipient, bobRecipient],
  plaintext,
});
~~~

**Per-recipient mode** creates independent envelopes. Every output has one recipient, a fresh envelope ID, CEK, KEM encapsulation, wrapper nonce, content nonce, and ciphertext.

~~~ts
const deliveries = await MajikEnvelope.encryptPerRecipient({
  recipients: [aliceRecipient, bobRecipient],
  plaintext,
});
~~~

The sender is not implicitly included as a recipient. Add the sender explicitly when sender-side decryption is required.

## Parse and dispatch

Use the V1-only methods when the caller expects a V1 object:

~~~ts
const envelope = MajikEnvelope.fromMJKMSG(binary);
const scannerEnvelope = MajikEnvelope.fromMJKMSGString(scanner);
~~~

Use the dispatch functions when historical V3 input may also be encountered:

~~~ts
import { parseMJKMSG, parseMJKMSGString } from "@majikah/majik-envelope";

const parsed = parseMJKMSG(binary);

if (parsed.version === 1) {
  // parsed.envelope is MajikEnvelope (V1).
} else {
  // parsed.envelope is MajikEnvelopeV3 (read-only compatibility adapter).
  // It supports decrypt and byte-preserving serialization only.
}
~~~

The dispatcher does not retry another parser after a format, schema, or authentication failure. Legacy V3 is readable; its historical writer is not exposed by the package root API.

## CLI

The Node-only `mjkmsg` executable supports:

~~~bash
# Encrypt to one recipient or repeat --recipient for multiple recipients.
mjkmsg encrypt ./message.txt --recipient ./alice.mjkkey --utf8 --content-type text/plain

# Encrypt once and wrap for multiple recipients.
mjkmsg encrypt ./message.bin --recipient ./alice.mjkkey --recipient ./bob.mjkkey --distribution shared

# Create one independent envelope for each recipient.
mjkmsg encrypt ./message.bin --recipient ./alice.mjkkey --recipient ./bob.mjkkey --distribution per-recipient

# Decrypt an envelope.
mjkmsg decrypt ./message.mjkmsg --key ./alice.mjkkey

# Inspect public metadata without authenticating ciphertext.
mjkmsg inspect ./message.mjkmsg

# Convert native bytes to the scanner representation.
mjkmsg convert ./message.mjkmsg --to scanner

# List registered algorithms and the approved default suite.
mjkmsg algorithms
~~~

For decryption, the CLI accepts the `MAJIK_ENVELOPE_PASSPHRASE` environment variable, `--passphrase-stdin`, or a hidden terminal prompt. It never accepts passphrases as command-line arguments. Outputs are written atomically and existing files are not replaced unless `--overwrite` is explicitly provided.

## Security and compatibility notes

- MJKMSG V1 authenticates encrypted content and recipient wrappers using AES-256-GCM and domain-separated deterministic-CBOR transcripts.
- Sender metadata is a claim, not a signature.
- Shared mode exposes the recipient list.
- V1 does not provide replay protection or forward secrecy against later compromise of a long-term recipient secret key.
- Compression is opt-in because ciphertext length can leak information.
- The core validates identity string shape and binds identity values into transcripts. The higher-level identity adapter is responsible for proving that an account owns the supplied KEM key.
- Passing automated tests is not an independent cryptographic audit.

See [MJKMSG_SPEC.md](./MJKMSG_SPEC.md) for the complete normative format definition.

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

Developed by [Majikah Solutions OPC](https://majikah.solutions).
