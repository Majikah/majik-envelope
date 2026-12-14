# MJKMSG — Majik Message Envelope Specification

**Status:** Draft for architecture and protocol review  
**Protocol generations:** V1 and V2  
**Initial writer target:** V1  
**Legacy compatibility:** Existing V3 reader only  
**Canonical encoding:** Deterministic CBOR  
**File extension:** .mjkmsg  
**Scanner prefix:** `~*$MJKMSG:`

## 1. Purpose and scope

MJKMSG defines a versioned encrypted-envelope format for messages and plaintext payloads in the Majikah ecosystem. It is optimized for bounded whole-message content, including UTF-8 text, JSON supplied explicitly by the caller, and arbitrary byte payloads.

MJKMSG is not a file-container format. It does not define file manifests, chunked streaming, file metadata workflows, or multi-gigabyte file encryption. Those concerns remain in Majik File.

The protocol separates the logical encrypted envelope from its external representation. A native .mjkmsg file and the scanner string are two representations of exactly the same canonical CBOR bytes.

## 2. Protocol version policy

- **V1:** first crypto-agile protocol; the initial default writer.
- **V2:** reserved for a future protocol revision with its own wire specification and compatibility tests.
- **Legacy V3:** the existing Majik Envelope 0.3.x binary format. It is not a new-generation protocol and must be isolated in a read-only compatibility handler.

V1 and V2 are the only planned new protocol generations. Shared and per-recipient distribution are modes within V1, not separate protocol versions.

A decoder selects exactly one reader from the declared protocol version. It must not retry another version after a parse, validation, authentication, decompression, or key error. It must not silently substitute another algorithm.

## 3. External representations

### 3.1 Native CBOR file

A .mjkmsg file consists of the complete deterministic-CBOR encoding of one MJKMSG envelope. There is no JSON wrapper and no additional binary trailer.

### 3.2 Scanner string

The scanner representation is:

`~*$MJKMSG:<standard-padded-base64-of-cbor>`

The Base64-decoded bytes must be byte-for-byte identical to the contents of the .mjkmsg file. The existing prefix is retained for scanner and Majik Message integration.

The string form is a transport representation, not a second protocol version or a separate payload schema.

### 3.3 Canonical serialization APIs

The planned public API is:

- `toCBOR()` / `fromCBOR(bytes)`
- `toMJKMSGString()` / `fromMJKMSGString(value)`

The old `toScannerString()` name is replaced by `toMJKMSGString()` in the new API. Compatibility aliases, if temporarily required by downstream consumers, must be explicitly deprecated and removed on a documented schedule.

## 4. Content model

The logical plaintext is a byte sequence. High-level string methods encode and decode UTF-8 explicitly.

The content descriptor identifies:

- Content type (for example, text/plain; charset=utf-8 or application/json).
- Content encoding (UTF-8 text or opaque bytes).
- Optional compression algorithm and original uncompressed byte length.

The core must not automatically parse decrypted JSON or reinterpret arbitrary bytes as text. Callers choose the content type and decoding API.

Compression is optional and disabled by default. The writer must only mark compression as applied when it actually emits the declared codec format. The reader must use the declared codec, enforce output limits, and never guess a codec from ciphertext or arbitrary plaintext bytes.

## 5. Cryptographic architecture

V1 uses a reviewed crypto suite rather than selecting algorithms from untrusted envelope fields independently.

The initial suite target is:

| Role | Initial algorithm | Identifier |
|---|---|---|
| KEM | ML-KEM-768 (FIPS 203) | Majik Key KeyId |
| KDF | HKDF-SHA-256 (RFC 5869) | kdf:hkdf-sha256 |
| AEAD | AES-256-GCM | aead:aes-256-gcm |
| Hash | SHA-256 | hash:sha-256 |
| Optional compression | Zstandard | compression:zstd |

Proposed suite identifier:

`suite:mjkmsg-v1-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-v1`

The identifier and every suite field must be frozen alongside the wire specification. The suite registry must validate all dependencies at initialization. An available handler does not automatically become an approved writer suite.

Majik Key is the authoritative source for KEM KeyId definitions, purpose, implementation status, maturity, and cryptographic KEM primitives. Majik Envelope owns its own KEM handler adapter and registry.

Majik Envelope implements its own hash subsystem, adapted from the applicable Majik Signature contracts and backed by @noble/hashes. It must not import @majikah/majik-signature.

## 6. Key and encryption flow

1. Validate the plaintext bytes, selected suite, sender metadata, and recipient set.
2. Optionally compress plaintext according to an explicit registered codec. Compression is disabled by default.
3. Generate a fresh random 32-byte content-encryption key (CEK) and a fresh content nonce.
4. For each recipient, perform KEM encapsulation using the public key identified by the selected suite.
5. Feed the KEM shared secret into HKDF-SHA-256 with envelope-specific salt and recipient-specific, domain-separated info. Never use a KEM shared secret directly as an AEAD key.
6. Encrypt the CEK using the derived wrapping key and a fresh wrapping nonce. Each recipient wrapper is independently authenticated with recipient-specific AAD.
7. Construct the complete metadata, including all recipient wrappers.
8. Deterministically encode the metadata-without-content-ciphertext to form content AAD.
9. Encrypt the (optionally compressed) plaintext bytes with the CEK and selected content AEAD.
10. Serialize one complete envelope as deterministic CBOR. Clear CEKs, KEM shared secrets, and derived wrapping keys on a best-effort basis in finally blocks.

The reader validates the schema and limits, selects the declared suite, finds the recipient entry by identity, derives the same wrapping key, authenticates and unwraps the CEK, and authenticates the content ciphertext and metadata before returning plaintext.

## 7. Recipient distribution

### 7.1 Shared mode

Shared mode encrypts the content once under one fresh CEK. Every recipient receives an independent KEM encapsulation and authenticated CEK wrapper.

The recipient list is visible to a reader who can inspect the envelope. This mode is efficient for group messages and shared storage.

### 7.2 Per-recipient mode

Per-recipient mode produces an independent envelope per recipient. Each output has its own envelope ID, CEK, content nonce, KEM encapsulation, wrapper nonce, and ciphertext. An output contains only the intended recipient entry.

Per-recipient mode is an API-level distribution operation that returns multiple complete MJKMSG V1 envelopes. It is not a new wire protocol version.

### 7.3 Sender participation

Sender identity metadata is not a recipient grant. The sender is not automatically included in the recipient array. Callers must explicitly include the sender's own public identity as a recipient when they require the sender to decrypt the result.

## 8. Identity model

Each recipient entry binds:

- The existing Majik Key account identity fingerprint.
- The canonical public identity/address string where available.
- The selected KEM KeyId.
- A domain-separated fingerprint of the actual KEM public key.
- The KEM encapsulation.
- The authenticated CEK wrapper.

The account identity fingerprint and KEM public-key fingerprint are different values and must never be interchanged.

The public core accepts normalized identity inputs. Majik Contact conversion belongs in an adapter or downstream application; the core must not require a MajikContact instance.

A sender field may carry account fingerprint and public identity metadata, but those fields alone do not prove authorship. Sender authentication requires a separately specified signature and verification flow.

## 9. Authentication and transcript binding

V1 uses domain-separated, deterministic transcript encodings.

Recipient wrapper AAD binds at least the protocol and schema versions, envelope ID, distribution mode, suite ID, sender metadata, recipient account identity, KEM KeyId, KEM public-key fingerprint, and encapsulation.

Content AAD binds the complete envelope metadata, including the sender field, content descriptor, recipient identities, KEM encapsulations, and the complete authenticated recipient wrappers. It excludes only the content ciphertext field itself to avoid circular construction.

The exact field ordering and byte encoding are normative in MJKMSG_V1_WIRE_SPEC.md. The same canonical encoding function must be used by writer and reader.

Authentication failure must return an error and release no plaintext.

## 10. Resource limits

The first implementation is a bounded whole-message protocol. The following are draft ceilings to be reviewed and frozen before implementation:

| Resource | Draft ceiling |
|---|---:|
| Recipients in a shared envelope | 128 |
| Encoded metadata | 1 MiB |
| Plaintext before compression | 64 MiB |
| Encrypted content | 64 MiB + AEAD tag |
| Content type UTF-8 length | 255 bytes |
| Sender/recipient identity strings | 256 UTF-8 bytes per field |

Implementations may offer lower caller-configurable limits, but must not silently raise protocol safety ceilings. Validate sizes before large allocations. Decompression must be bounded by both the declared original length and an implementation-enforced maximum.

These values remain draft until reviewed against real Majik Message usage and implementation costs.

## 11. Extensibility

V1 is a closed schema. Unknown required fields, unknown suite identifiers, unknown KEM identifiers, and unsupported compression identifiers are rejected.

New algorithm handlers do not change V1 wire behavior by themselves. A new suite may be added only when its exact identifiers, sizes, KDF contexts, transcript/AAD behavior, and interoperability vectors are specified and reviewed.

Changes that alter required field semantics, canonical transcript construction, nonce rules, or authentication behavior require a new protocol generation or schema explicitly authorized by the V1 specification. V2 must have a separate specification before implementation.

## 12. Security properties and limitations

V1 is designed to provide confidentiality and integrity of the encrypted content and authenticated envelope metadata for an authorized recipient, assuming secure endpoint key storage and correct primitive implementations.

The protocol does not by itself provide:

- Sender authentication or non-repudiation.
- Replay prevention across separate message submissions.
- Forward secrecy against later compromise of a recipient's long-term KEM secret key.
- Hiding of shared-mode recipient lists.
- Traffic-analysis or message-length confidentiality.
- Protection after plaintext is released to a compromised endpoint.

These limitations must be reflected accurately in product documentation.

## 13. Implementation boundary

The first generation uses whole-message encryption with strict size limits. File streaming, chunk framing, and file-container manifests belong to Majik File and are out of scope.

The CLI is a Node.js-only consumer of the public API. The core library must remain usable in browser-compatible runtimes and must not import Node filesystem or terminal APIs.

## 14. Related documents

- [MJKMSG V1 Wire Specification](./MJKMSG_V1_WIRE_SPEC.md)
- [Cryptographic Handler Contracts](./CRYPTO_HANDLER_CONTRACTS.md)
- [Compatibility and Migration](./COMPATIBILITY.md)
- [Security Review](./SECURITY_REVIEW.md)
- [Implementation Checklist](../IMPLEMENTATION_CHECKLIST.md)
- [Masterplan](../MASTERPLAN.md)
