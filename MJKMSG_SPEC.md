# MJKMSG — Majik Message Envelope Format

**File Extension:** \`.mjkmsg\`  
**Scanner Prefix:** \`~*$MJKMSG:\`  
**Specification Version:** 1.0  
**Current New-Format Protocol:** MJKMSG V1  
**Current Payload Schema:** 1  
**Status:** Implementation-aligned; V1 is the current writer  
**Primary Suite:** ML-KEM-768 + X25519 + HKDF-SHA-256 + AES-256-GCM + SHA-256

---

## Contents

- [1. Overview](#1-overview)
- [2. Scope and Terminology](#2-scope-and-terminology)
- [3. Format Identification and Versioning](#3-format-identification-and-versioning)
- [4. Representations](#4-representations)
- [5. MJKMSG V1 Cryptographic Model](#5-mjkmsg-v1-cryptographic-model)
- [6. V1 Envelope Structure](#6-v1-envelope-structure)
- [7. Recipient and Distribution Model](#7-recipient-and-distribution-model)
- [8. V1 Key Schedule and Recipient Wrapping](#8-v1-key-schedule-and-recipient-wrapping)
- [9. Authentication Transcripts](#9-authentication-transcripts)
- [10. Content Encoding and Compression](#10-content-encoding-and-compression)
- [11. Encryption, Parsing, and Decryption](#11-encryption-parsing-and-decryption)
- [12. Legacy V3 Compatibility](#12-legacy-v3-compatibility)
- [13. Public API and CLI](#13-public-api-and-cli)
- [14. Security Considerations](#14-security-considerations)
- [15. Resource Limits](#15-resource-limits)
- [16. Conformance and Interoperability](#16-conformance-and-interoperability)
- [17. Non-Goals](#17-non-goals)
- [18. Reference Documents](#18-reference-documents)

---

## 1. Overview

**MJKMSG (Majik Message Envelope)** is a versioned encrypted-message format for bounded plaintext messages and byte payloads. An MJKMSG envelope carries its protocol and schema versions, public identity metadata, recipient key-establishment material, authenticated recipient key wrappers, content metadata, and encrypted content.

The current new-format protocol, **MJKMSG V1**, uses one of three registered hybrid key-establishment profiles:

- ML-KEM-512, ML-KEM-768, or ML-KEM-1024 for post-quantum encapsulation;
- X25519 for a fresh ephemeral-to-static key-agreement contribution for each recipient;
- HKDF-SHA-256 over the ordered concatenation of both 32-byte shared secrets to derive the recipient CEK-wrapping key;
- AES-256-GCM for authenticated encryption of recipient CEKs and message content;
- SHA-256 for KEM public-key fingerprints;
- restricted deterministic CBOR for the canonical wire representation;
- optional Zstandard compression, disabled by default.

The default profile is ML-KEM-768 + X25519 + HKDF-SHA-256 + AES-256-GCM + SHA-256. The KEM can be selected from the three built-in ML-KEM profiles. X25519 and AES-256-GCM are fixed in this release.

The same canonical MJKMSG V1 bytes are represented in two transports:

1. a native \`.mjkmsg\` file containing deterministic-CBOR bytes directly; and
2. a scanner string using the prefix \`~*$MJKMSG:\` followed by standard padded Base64 of those exact bytes.

The scanner representation is not a second envelope format. Decoding its Base64 payload MUST yield exactly the bytes stored in the native file.

MJKMSG evolved from a historical V3 message envelope. That legacy format used a one-byte version selector, a fixed identity fingerprint, and a JSON payload. It remains readable and decryptable through an isolated compatibility adapter, but it is no longer a writer format exposed by the package root API. V1 is the only new-format writer. V2 is reserved.

### 1.1 Design Objectives

MJKMSG is designed to provide:

- **Confidentiality:** message content is recoverable only by a recipient holding the matching private KEM key.
- **Authenticated encryption:** AES-GCM detects modification of the encrypted content and its authenticated metadata.
- **Post-quantum key establishment:** the initial suite uses ML-KEM-768 as standardized in FIPS 203.
- **Multi-recipient distribution:** one encrypted content payload can be shared with multiple recipients, or independent one-recipient envelopes can be created.
- **Self-description:** the wire payload identifies the protocol version, schema, suite, content type, encoding, and recipient metadata.
- **Canonical representation:** one deterministic-CBOR encoding is used for storage, scanners, transcripts, and interoperability.
- **Bounded processing:** V1 defines strict message, recipient, metadata, CBOR, and decompression ceilings.
- **Explicit compatibility:** legacy V3 can be read without reinterpreting malformed V1 input or silently rewriting historical data.

### 1.2 Normative Language

The terms **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are normative requirements when describing format behavior.

A conforming implementation MUST validate the declared protocol and schema versions. A reader MUST NOT reinterpret a malformed envelope as another protocol generation, suite, algorithm, or encoding.

---

## 2. Scope and Terminology

### 2.1 Protocol Version Versus Payload Schema Version

The **protocol version** identifies the cryptographic protocol generation and its processing rules. MJKMSG V1 uses protocol version 1.

The **schema version** identifies the structure of the V1 deterministic-CBOR map. The current V1 schema version is 1.

The protocol and schema versions are separate fields. A parser MUST validate both. A future schema revision that remains compatible with the V1 cryptographic protocol requires an explicitly specified schema version and reader policy. A protocol-level change to cryptographic processing, transcript construction, or interpretation requires a new protocol generation.

V2 is reserved for a future protocol generation. It is not an alternate encoding of V1, a distribution mode, or an automatic fallback.

### 2.2 Core Terms

| Term | Meaning |
|---|---|
| Envelope | The complete MJKMSG binary object. |
| Native representation | The deterministic-CBOR bytes stored in a \`.mjkmsg\` file. |
| Scanner representation | The fixed text prefix followed by Base64 of the native bytes. |
| Recipient | An identity authorized to recover the content-encryption key. |
| KEM | Key-encapsulation mechanism; V1 supports ML-KEM-512, ML-KEM-768, or ML-KEM-1024, selected by the suite. |
| Key agreement | V1 uses X25519 with a fresh ephemeral sender key and the recipient's static X25519 public key. |
| Hybrid shared secret | The 32-byte ML-KEM shared secret concatenated with the 32-byte X25519 shared secret, in that order, as HKDF input key material. |
| KEM shared secret | Secret output from ML-KEM encapsulation or decapsulation; used only as HKDF input keying material. |
| CEK | Content-encryption key used to encrypt the message payload. |
| Wrapping key | A per-recipient symmetric key derived with HKDF and used to encrypt the CEK. |
| Wrapper | The authenticated encryption structure carrying one recipient's encrypted CEK. |
| Transcript | A deterministic-CBOR encoding of domain-separated protocol context used as HKDF info or AEAD associated data. |
| Shared mode | One envelope containing one encrypted content payload and multiple independently wrapped CEKs. |
| Per-recipient mode | A set of independent one-recipient envelopes, one for each destination. |
| Sender claim | Caller-supplied sender identity metadata; it is not a digital signature. |

### 2.3 Public and Private Information

The public envelope may reveal:

- the protocol and schema versions;
- the suite identifier;
- the envelope ID;
- sender metadata, when provided;
- recipient identity fingerprints and public identity strings;
- KEM key identifiers, public-key fingerprints, and encapsulation bytes;
- recipient static X25519 public keys and per-envelope ephemeral X25519 public keys;
- content type, content encoding, and compression metadata;
- ciphertext lengths and the selected distribution mode.

The envelope MUST NOT contain:

- plaintext;
- a KEM private/secret key;
- a KEM shared secret;
- the CEK in cleartext;
- a derived recipient wrapping key;
- a passphrase or account unlock secret.

Recipient identifiers are visible in the shared distribution mode. MJKMSG V1 does not hide the recipient list or ciphertext length.

### 2.4 Whole-Message Scope

MJKMSG V1 is a bounded whole-message format. It does not define chunk framing, streaming records, multipart containers, or multi-gigabyte file processing. The complete content ciphertext is held as one AEAD payload and is subject to the V1 64 MiB content ceiling.

Applications that need file-oriented chunk streaming MUST use a format designed for that purpose, such as Majik File, rather than splitting or concatenating V1 MJKMSG envelopes.

---

## 3. Format Identification and Versioning

### 3.1 MJKMSG V1 Identification

A native MJKMSG V1 binary envelope is exactly one deterministic-CBOR top-level map. The map contains the text magic value \`MJKMSG\` and protocol version 1.

There is no external V1 magic prefix, fixed binary header, version byte, or length prefix outside the CBOR object. The canonical CBOR map is the complete binary representation.

The current top-level map has ten entries, so its canonical CBOR initial byte is the map-length encoding for ten entries. This byte is not a standalone version selector; the parser MUST decode the complete canonical CBOR structure and validate the magic and declared versions.

### 3.2 Legacy V3 Identification

Historical V3 binary envelopes begin with a single byte whose value is 3, followed by a 32-byte fingerprint and a UTF-8 JSON payload. The legacy parser is selected only for this exact leading version byte.

A legacy V3 parse or authentication failure MUST NOT trigger V1 parsing.

### 3.3 Version Policy

| Operation | MJKMSG V1 | Legacy V3 | MJKMSG V2 |
|---|---|---|---|
| Create a new envelope | Supported; default writer | Not exposed by the package root API | Not specified |
| Parse or inspect | Supported | Supported by read-only adapter | Rejected |
| Decrypt | Supported | Supported by read-only adapter | Rejected |
| Automatic downgrade/fallback | Forbidden | Forbidden | Forbidden |
| Automatic migration during read | Forbidden | Forbidden | Not applicable |

The public root \`MajikEnvelope\` class writes and reads V1 only. A separate dispatch function selects V1 or legacy V3 based on the unambiguous binary representation. It does not retry another parser after failure.

---

## 4. Representations

### 4.1 Native File

The native file extension is:

~~~text
.mjkmsg
~~~

A V1 file MUST contain exactly one deterministic-CBOR envelope and no leading bytes, trailing bytes, concatenated CBOR items, text wrapper, or external version header.

A reader MUST reject an empty file, a truncated CBOR item, trailing bytes, and an encoded object exceeding the V1 resource ceiling.

### 4.2 Scanner String

The scanner prefix is:

~~~text
~*$MJKMSG:
~~~

The complete V1 scanner string is:

~~~text
~*$MJKMSG:<standard-padded-base64>
~~~

The Base64 payload MUST decode to exactly the canonical native MJKMSG V1 bytes. The Base64 representation MUST use the standard alphabet and canonical padding. A parser MUST reject malformed or non-canonical Base64.

The scanner string is a transport representation. It MUST NOT alter, omit, normalize, or reconstruct any field in the binary envelope.

### 4.3 Byte-Preserving Conversion

Conversion between native and scanner representations MUST preserve the underlying envelope bytes:

- native to scanner: Base64-encode the complete native bytes and prepend the fixed prefix;
- scanner to native: validate the prefix and Base64, then return the decoded bytes.

For V1, a parse-and-reserialize operation MUST also reproduce the same deterministic-CBOR bytes. For legacy V3, the read-only adapter retains and returns the original V3 bytes without converting them into V1.

### 4.4 Media Type

This specification defines the \`.mjkmsg\` extension and scanner prefix. A registered IANA media type is not asserted by this document. Applications SHOULD identify a MJKMSG file using its extension and validated content rather than inventing an unregistered media type.

---

## 5. MJKMSG V1 Cryptographic Model

### 5.1 Approved Suite Profiles

The stock V1 writer supports three immutable suite profiles:

| Profile | Suite identifier |
|---|---|
| ML-KEM-512 + X25519 (optional account key) | `suite:mjkmsg-v1-ml-kem-512-x25519-hkdf-sha256-aes-256-gcm-sha-256-v1` |
| ML-KEM-768 + X25519 (default) | `suite:mjkmsg-v1-ml-kem-768-x25519-hkdf-sha256-aes-256-gcm-sha-256-v1` |
| ML-KEM-1024 + X25519 (optional account key) | `suite:mjkmsg-v1-ml-kem-1024-x25519-hkdf-sha256-aes-256-gcm-sha-256-v1` |

Every built-in profile fixes the following components:

| Role | Identifier / primitive |
|---|---|
| KEM | The profile's ML-KEM KeyId |
| Key agreement | `classic:x25519` |
| KDF | `kdf:hkdf-sha256` |
| AEAD | `aead:aes-256-gcm` |
| Hash | `hash:sha-256` |
| Optional compression | `compression:zstd` |

ML-KEM-768 is selected when the caller does not specify a KEM. ML-KEM-512 and ML-KEM-1024 MAY be selected when every recipient account contains the corresponding keypair. X25519 is required by all built-in profiles and is part of Majik Key's core key set. AES-256-GCM is fixed for this release; V1 does not negotiate or select another AEAD.

The suite registry is authoritative for algorithms and parameters. A reader or writer MUST reject an unknown or unapproved suite identifier. Primitive availability alone does not authorize a suite for V1.

The V1 implementation MUST NOT negotiate a different algorithm after an operation fails. There is no implicit KEM fallback, key-agreement fallback, AEAD fallback, KDF fallback, or alternative suite retry.

### 5.2 Key Material

The supported ML-KEM parameter sets have these sizes:

| Value | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---:|---:|---:|
| Public key | 800 bytes | 1,184 bytes | 1,568 bytes |
| Secret key | 1,632 bytes | 2,400 bytes | 3,168 bytes |
| Encapsulation | 768 bytes | 1,088 bytes | 1,568 bytes |
| Shared secret | 32 bytes | 32 bytes | 32 bytes |

The X25519 static and ephemeral public keys are each exactly 32 bytes. The X25519 shared secret is exactly 32 bytes.

The remaining initial-profile values are:

| Value | Size |
|---|---:|
| Hybrid HKDF input key material | 64 bytes (32-byte KEM secret followed by 32-byte X25519 secret) |
| CEK | 32 bytes |
| HKDF-SHA-256 digest | 32 bytes |
| AES-256-GCM nonce | 12 bytes |
| AES-256-GCM tag | 16 bytes |
| Wrapped CEK ciphertext | 48 bytes |

Neither shared-secret contribution MUST be used directly as an AEAD key. The key schedule MUST include both contributions in the specified order. The implementation MUST NOT silently proceed with only one contribution if the other fails.

### 5.3 Majik Key and Identity Inputs

The cryptographic core accepts normalized identity values and raw key bytes. It does not require or retain Majik Contact objects.

A normalized public recipient input contains exactly:

- `identityFingerprint`: non-empty caller-supplied identity fingerprint string;
- `identityPublicKey`: non-empty caller-supplied public identity/address string;
- `kemPublicKey`: raw public key bytes for the selected suite KEM;
- `keyAgreementPublicKey`: the recipient's raw 32-byte X25519 public key.

A normalized decryption input contains the same identity and public-key fields plus:

- `kemSecretKey`: matching private key bytes for the selected KEM;
- `keyAgreementSecretKey`: matching raw 32-byte X25519 private key.

All recipient key material MUST come from the same validated Majik Key account. ML-KEM-512 and ML-KEM-1024 are optional Majik Key account keys and MUST be provisioned before an application selects those profiles. The higher-level integration MUST establish that the identity fields, KEM keys, and X25519 keys belong to the same account. The cryptographic core validates field shape, algorithm sizes, KEM public-key fingerprints, and transcript bindings; it does not prove real-world identity ownership for arbitrary caller-supplied fields.

### 5.4 CEK Lifecycle

Each envelope MUST use a fresh random 32-byte CEK. The CEK MUST be independent from both key-establishment shared secrets and every previously generated envelope key.

A shared-mode envelope uses one CEK for its one content ciphertext. A per-recipient output uses its own independent CEK.

CEKs, KEM shared secrets, X25519 shared secrets, concatenated hybrid input key material, ephemeral X25519 private keys, and derived wrapping keys SHOULD be cleared on every success and failure path as soon as they are no longer needed. Zeroization in managed runtimes is best effort; it does not prove that no copies exist elsewhere.

---

## 6. V1 Envelope Structure

### 6.1 Top-Level Map

The V1 envelope is one deterministic-CBOR map with exactly ten entries. Its unsigned integer keys MUST be encoded in ascending order.

| Key | Name | CBOR type | Required value |
|---:|---|---|---|
| 0 | magic | text | Exactly `MJKMSG` |
| 1 | protocolVersion | unsigned integer | Exactly 1 |
| 2 | schemaVersion | unsigned integer | Exactly 1 |
| 3 | envelopeId | byte string | Exactly 16 bytes |
| 4 | distributionMode | unsigned integer | 0 shared; 1 per-recipient |
| 5 | suiteId | text | Registered V1 suite identifier |
| 6 | sender | null or map | Optional sender claim represented as null when absent |
| 7 | recipients | array | 1–128 recipient maps |
| 8 | content | map | Content descriptor |
| 9 | encryptedPayload | map | Content nonce and ciphertext |

The schema is closed. Unknown or missing top-level keys MUST be rejected. A parser MUST NOT ignore unrecognized fields.

### 6.2 Sender Map

A non-null sender map contains exactly two unsigned integer keys:

| Key | Name | CBOR type |
|---:|---|---|
| 0 | identityFingerprint | Non-empty text; maximum 256 UTF-8 bytes |
| 1 | identityPublicKey | Non-empty text; maximum 256 UTF-8 bytes |

The sender is optional and defaults to null. A sender claim is transcript-bound metadata, not a signature and not proof of authorship.

The sender is not implicitly included in the recipient list. An application that requires the sender to decrypt the message MUST include the sender explicitly as a recipient.

### 6.3 Recipient Map

Each recipient map contains exactly eight unsigned integer keys:

| Key | Name | CBOR type |
|---:|---|---|
| 0 | identityFingerprint | Non-empty text; maximum 256 UTF-8 bytes |
| 1 | identityPublicKey | Non-empty text; maximum 256 UTF-8 bytes |
| 2 | kemKeyId | Text; exactly the selected suite KEM KeyId |
| 3 | kemKeyFingerprint | Byte string; exactly the suite hash output length |
| 4 | encapsulation | Byte string; selected KEM handler's required length |
| 5 | wrapping | Recipient CEK wrapper map |
| 6 | keyAgreementPublicKey | Exactly 32 raw X25519 public-key bytes for the recipient |
| 7 | keyAgreementEphemeralPublicKey | Exactly 32 raw ephemeral X25519 public-key bytes for this recipient and envelope |

The account identity fingerprint and KEM public-key fingerprint are different values and MUST NOT be conflated. The recipient's static X25519 public key is also a distinct field; implementations MUST NOT assume that an application-level identity string is an X25519 public key.

The recipient KEM KeyId MUST equal the KEM KeyId in the selected suite. The encapsulation length is determined by that KEM:

- ML-KEM-512: 768 bytes;
- ML-KEM-768: 1,088 bytes;
- ML-KEM-1024: 1,568 bytes.

The KEM public-key fingerprint is 32 bytes for all three built-in profiles because each selects SHA-256. Both X25519 public-key fields are exactly 32 bytes.

Recipient entries MUST be sorted lexicographically by the UTF-8 byte sequence of `identityFingerprint`. Duplicate identity fingerprints MUST be rejected. A writer sorts before encoding. A reader rejects a recipient array that is not already sorted; it MUST NOT silently sort incoming wire data.

### 6.4 Recipient CEK Wrapper Map

The wrapper map contains exactly three unsigned integer keys:

| Key | Name | CBOR type |
|---:|---|---|
| 0 | algorithm | Text; exactly the selected suite AEAD identifier |
| 1 | nonce | Byte string; exactly the AEAD nonce size |
| 2 | ciphertext | Byte string; wrapped CEK followed by the complete AEAD tag |

For AES-256-GCM, the wrapper nonce is 12 bytes and wrapper ciphertext is exactly 48 bytes (32-byte encrypted CEK plus 16-byte tag).

### 6.5 Content Descriptor Map

The content descriptor contains exactly three unsigned integer keys:

| Key | Name | CBOR type |
|---:|---|---|
| 0 | contentType | Non-empty text; maximum 255 UTF-8 bytes |
| 1 | contentEncoding | Unsigned integer: 0 opaque bytes, 1 UTF-8 text |
| 2 | compression | null or compression descriptor map |

The compression descriptor contains exactly two unsigned integer keys:

| Key | Name | CBOR type |
|---:|---|---|
| 0 | algorithm | Text; suite-authorized compression identifier |
| 1 | uncompressedLength | Unsigned integer; 0–64 MiB |

The compression descriptor is null when content is not compressed. A reader MUST NOT infer compression from content type, ciphertext, file extension, or payload appearance.

### 6.6 Encrypted Payload Map

The encrypted payload map contains exactly two unsigned integer keys:

| Key | Name | CBOR type |
|---:|---|---|
| 0 | nonce | Byte string; exactly the suite AEAD nonce size |
| 1 | ciphertext | Byte string; encrypted content followed by the complete AEAD tag |

For AES-256-GCM, the content nonce is 12 bytes and the tag is 16 bytes. The ciphertext body, excluding the tag, MUST NOT exceed 64 MiB.

---

## 7. Recipient and Distribution Model

### 7.1 Shared Mode

Shared mode uses distribution value 0 and contains between 1 and 128 recipient entries.

For each recipient, the writer MUST:

1. Perform encapsulation using that recipient's public key for the suite-selected ML-KEM algorithm.
2. Generate a fresh ephemeral X25519 keypair.
3. Compute the X25519 shared secret from the ephemeral private key and the recipient's static X25519 public key.
4. Derive an independent wrapping key from both shared-secret contributions.
5. Encrypt the same CEK independently for that recipient using its wrapper nonce and wrapper AAD.

After all wrappers are complete, the writer constructs content AAD using the complete ordered recipient list and encrypts the content exactly once using the CEK and content nonce.

The same content ciphertext is decryptable by every listed recipient that holds both matching private keys. Each recipient receives a distinct ML-KEM encapsulation, ephemeral X25519 public key, and CEK wrapper.

Shared mode exposes the recipient list and both recipient public-key contributions to anyone who can read the envelope.

### 7.2 Per-Recipient Mode

Per-recipient mode uses distribution value 1 and each output envelope MUST contain exactly one recipient.

For each recipient, the writer MUST create an independent envelope with:

- a fresh envelope ID;
- a fresh CEK;
- a fresh ML-KEM encapsulation and KEM shared secret;
- a fresh ephemeral X25519 keypair and X25519 shared secret;
- a fresh derived wrapping key;
- a fresh recipient-wrapper nonce;
- a fresh content nonce;
- a fresh CEK wrapper and content ciphertext.

The writer MUST NOT reuse a CEK, ephemeral X25519 private key, or either AEAD nonce across outputs. One output MUST NOT disclose the other outputs' recipients.

The SDK returns a collection of completed envelopes. If generating one member of the collection fails, the operation MUST fail rather than returning an incomplete result as a successful distribution.

### 7.3 Duplicate Recipients and Sender Inclusion

The writer MUST reject duplicate recipient identity fingerprints. It MUST NOT silently merge entries with conflicting public identity or key material.

Sender metadata is optional and is not automatically treated as a recipient. Applications that need sender-side decryption must include a sender recipient entry explicitly.

---

## 8. V1 Key Schedule and Recipient Wrapping

For each recipient:

1. Resolve the suite's ML-KEM handler and validate the recipient's ML-KEM public key.
2. Validate the recipient's static X25519 public key as exactly 32 bytes.
3. Compute the KEM public-key fingerprint described in `8.1.
4. Perform ML-KEM encapsulation to produce the selected profile's encapsulation and 32-byte KEM shared secret.
5. Generate a fresh ephemeral X25519 keypair and compute the X25519 shared secret using the ephemeral private key and recipient static public key.
6. Construct the recipient wrapping-key HKDF info map described in `8.2. The map binds the suite ID, both algorithm identifiers, the KEM fingerprint, the KEM encapsulation, the recipient static X25519 public key, and the ephemeral X25519 public key.
7. Construct the hybrid input key material as the exact 64-byte concatenation:

   `KEM shared secret (32 bytes) || X25519 shared secret (32 bytes)`

   KEM bytes MUST come first and X25519 bytes MUST come second. Both contributions MUST be present; implementations MUST NOT truncate, XOR, reorder, or omit either contribution.
8. Derive a 32-byte wrapping key using HKDF-SHA-256:
   - input key material: the 64-byte hybrid value defined in step 7;
   - salt: the 16-byte envelope ID;
   - info: the exact deterministic-CBOR bytes from `8.2;
   - output length: 32 bytes.
9. Construct recipient-wrapper AAD as described in `9.2.
10. Generate an independent 12-byte wrapper nonce.
11. Encrypt the 32-byte CEK with AES-256-GCM using the wrapping key, wrapper nonce, and wrapper AAD.
12. Store the KEM encapsulation, recipient X25519 public key, ephemeral X25519 public key, and authenticated wrapper in the recipient entry.
13. Clear the KEM shared secret, X25519 shared secret, hybrid input buffer, ephemeral X25519 private key, and derived wrapping key on a best-effort basis.

KEM and X25519 shared secrets MUST NOT be used directly as AEAD keys. Delimiter-only string concatenation MUST NOT be used in place of the defined fixed-length hybrid input and deterministic-CBOR context transcript.

### 8.1 KEM Public-Key Fingerprint

The KEM public-key fingerprint is the suite hash over the deterministic-CBOR encoding of this map:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/kem-public-key-fingerprint` |
| 1 | KEM KeyId text |
| 2 | Raw KEM public-key byte string |

The public key MUST be validated against the selected KEM handler before encoding. The digest length is exactly the selected hash handler's output length. For all built-in profiles it is 32 bytes.

The KEM key fingerprint identifies the actual KEM public key. It is separate from the account identity fingerprint and MUST be compared with the local key before decapsulation.

### 8.2 HKDF Info Map

The HKDF info value is the deterministic-CBOR encoding of this map:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/recipient-wrap-key` |
| 1 | Protocol version, exactly 1 |
| 2 | Suite identifier |
| 3 | Envelope ID |
| 4 | Recipient identity fingerprint |
| 5 | KEM KeyId |
| 6 | KEM public-key fingerprint |
| 7 | KEM encapsulation bytes |
| 8 | Key-agreement KeyId, exactly `classic:x25519` |
| 9 | Recipient static X25519 public key |
| 10 | Per-envelope ephemeral X25519 public key |

The exact encoded bytes are passed as HKDF `info`. The envelope ID is also the HKDF salt.

---

## 9. Authentication Transcripts

All transcript maps use the same restricted deterministic-CBOR codec as the envelope. Domain identifiers are exact, case-sensitive UTF-8 strings. Map keys are unsigned integers in ascending order.

### 9.1 KEM Fingerprint Transcript

The fingerprint transcript is described in `8.1. It includes the domain string, KEM KeyId, and actual raw public-key bytes. A fingerprint computed for one KEM KeyId MUST NOT be reused for another.

### 9.2 Recipient-Wrapper AAD Map

Recipient-wrapper AAD is the deterministic-CBOR encoding of:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/recipient-wrap-aad` |
| 1 | Magic value |
| 2 | Protocol version |
| 3 | Schema version |
| 4 | Envelope ID |
| 5 | Distribution mode (0 shared, 1 per-recipient) |
| 6 | Suite identifier |
| 7 | Sender map or null |
| 8 | Complete content descriptor |
| 9 | Recipient identity fingerprint |
| 10 | Recipient identity public key |
| 11 | KEM KeyId |
| 12 | KEM public-key fingerprint |
| 13 | KEM encapsulation bytes |
| 14 | Key-agreement KeyId, exactly `classic:x25519` |
| 15 | Recipient static X25519 public key |
| 16 | Per-envelope ephemeral X25519 public key |

The wrapper map is excluded from its own AAD to avoid circular construction. This binds the wrapped CEK to both key-establishment contributions, the recipient, envelope, sender claim, content descriptor, suite, and distribution mode.

### 9.3 Content AAD Map

Content AAD is the deterministic-CBOR encoding of:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/content-aad` |
| 1 | Magic value |
| 2 | Protocol version |
| 3 | Schema version |
| 4 | Envelope ID |
| 5 | Distribution mode (0 shared, 1 per-recipient) |
| 6 | Suite identifier |
| 7 | Sender map or null |
| 8 | Complete ordered recipient array, including every wrapper and both key-establishment public keys |
| 9 | Complete content descriptor |

The encrypted-payload map is excluded because it contains the output being authenticated.

The writer MUST finalize all recipient wrappers before constructing content AAD and encrypting the content. The reader MUST reconstruct the exact same AAD bytes from the validated envelope.

---

## 10. Content Encoding and Compression

### 10.1 Opaque Bytes

Content encoding value 0 means the decrypted payload is opaque bytes. The SDK MUST return bytes and MUST NOT silently interpret them as UTF-8, JSON, or another media format.

The content type remains application metadata. It does not authorize automatic parsing or execution.

### 10.2 UTF-8 Text

Content encoding value 1 means the plaintext is UTF-8 text. The writer MUST reject malformed UTF-8 input. A text convenience method MAY decode the successfully authenticated plaintext with fatal UTF-8 handling.

The raw byte-oriented decrypt method remains available for both content encodings.

### 10.3 Compression

Compression is disabled by default. When explicitly requested:

1. The selected compression algorithm MUST be permitted by the suite and present in the compression registry.
2. The writer compresses the plaintext before content encryption.
3. The writer SHOULD retain the compressed representation only when it is smaller than the original plaintext.
4. The content descriptor records the codec identifier and exact original plaintext byte length.
5. The ciphertext contains the compressed bytes.
6. The reader MUST authenticate the content AEAD before decompressing.
7. The reader MUST use the authenticated expected output length and enforce the V1 output ceiling.
8. The reader MUST reject decompression output that is shorter or longer than the declared length.

The initial optional codec is Zstandard. The registry and suite allow-list are authoritative; readers MUST NOT infer a different codec or attempt a fallback.

Compression can expose information through ciphertext length when attacker-controlled and secret content are compressed together. Applications SHOULD avoid compressing mixed-trust secrets and attacker-controlled data in the same message.

---

## 11. Encryption, Parsing, and Decryption

### 11.1 Encryption

A V1 writer MUST:

1. Validate plaintext type and size.
2. Validate the content type, content encoding, and optional compression request.
3. Normalize sender and recipient identity fields.
4. Validate every recipient KEM public key and compute its KEM public-key fingerprint.
5. Reject duplicate recipients and sort recipient entries by the specified UTF-8 fingerprint order.
6. Generate fresh envelope cryptographic material.
7. Encapsulate to each recipient and derive independent wrapping keys with the suite KDF.
8. Authenticate each CEK wrapper with the recipient-wrapper AAD.
9. Construct content AAD from the final, complete recipient list and content descriptor.
10. Encrypt the content with the fresh CEK and content nonce.
11. Validate the completed logical envelope and encode it as one deterministic-CBOR item.

The sender MUST NOT be silently inserted into the recipient list. A successful encryption returns a completed envelope; failure MUST NOT be represented as a successful partial result.

### 11.2 Parsing

A V1 parser MUST:

- accept exactly one CBOR item;
- validate the restricted deterministic-CBOR encoding;
- reject indefinite lengths, non-shortest integer/length forms, unordered or duplicate map keys, negative integers, tags, floating-point values, unsupported simple values, invalid UTF-8, and trailing bytes;
- enforce CBOR byte, text, item-count, and nesting limits;
- require exactly the top-level and nested keys defined in §6;
- validate the magic, protocol version, schema version, suite, distribution mode, recipient cardinality, recipient order, and duplicate policy;
- validate KEM and AEAD field lengths using the selected handler registries;
- enforce the metadata and ciphertext limits.

Structural parsing does not authenticate the ciphertext. Inspect and validate operations MUST NOT claim cryptographic integrity solely because the schema is valid.

### 11.3 Decryption

A V1 decryptor MUST:

1. Parse and validate the declared V1 envelope without attempting another protocol generation.
2. Resolve the declared suite and its registered handlers.
3. Normalize the local recipient identity and key material.
4. Find the recipient entry using the identity fingerprint and require the public identity value to match.
5. Compute the fingerprint of the supplied local KEM public key and compare it with the recipient entry before decapsulation.
6. Decapsulate the recipient's KEM encapsulation using the matching secret key.
7. Reconstruct the recipient HKDF info and wrapper AAD and derive the wrapping key.
8. Authenticate and decrypt the wrapped CEK. An absent or invalid CEK MUST fail closed.
9. Reconstruct content AAD from the entire ordered recipient set and authenticated wrappers.
10. Authenticate and decrypt the content ciphertext.
11. Only after successful content authentication, decompress when the authenticated descriptor specifies compression.
12. Enforce the exact expected decompressed length and V1 plaintext limit.
13. Validate UTF-8 when the content encoding is declared UTF-8.
14. Return the plaintext bytes or explicitly requested text result.

The implementation MUST NOT release unauthenticated plaintext. Wrapper authentication failure, wrong recipient identity, mismatched KEM key fingerprint, content tag failure, or decompression failure MUST produce a decryption failure without fallback.

### 11.4 Secret Cleanup

CEKs, KEM shared secrets, derived wrapping keys, and temporary decrypted/compressed buffers SHOULD be cleared in \`finally\` paths. The implementation MUST NOT mutate a private key buffer owned by a Majik Key account; the account's lock operation is responsible for clearing its key store.

Zeroization in a garbage-collected runtime is best effort and is not a formal guarantee that copies are absent.

---

## 12. Legacy V3 Compatibility

### 12.1 Historical V3 Layout

Legacy V3 binary envelopes use:

1. one version byte with value 3;
2. a fixed 32-byte fingerprint;
3. a UTF-8 JSON payload.

The historical scanner representation uses the same \`~*$MJKMSG:\` prefix followed by Base64 of that legacy binary object.

V3 used a historical whole-message AES-GCM design with ML-KEM-768 recipient key establishment. It is not the V1 wire schema or V1 key schedule.

### 12.2 Read-Only Policy

The package root exposes \`MajikEnvelopeV3\` as a read-only compatibility adapter. It supports legacy V3 parsing, metadata inspection, byte-preserving serialization, and decryption. It does not expose the legacy V3 encryption writer.

The new \`MajikEnvelope\` class writes and reads V1 only. Applications that must accept both formats use \`parseMJKMSG()\` or \`parseMJKMSGString()\`, which return a discriminated version result.

### 12.3 No Implicit Migration

Reading or decrypting a V3 message MUST NOT silently convert it into V1. An explicit migration operation, if added in the future, must decrypt the source and create an entirely new V1 envelope with new cryptographic material. The application must make that operation visible to the caller.

---

## 13. Public API and CLI

### 13.1 V1 SDK API

The public V1 class is \`MajikEnvelope\`.

| API | Purpose |
|---|---|
| \`MajikEnvelope.encrypt(options)\` | Create a shared-mode V1 envelope |
| \`MajikEnvelope.encryptShared(options)\` | Explicit shared-mode alias |
| \`MajikEnvelope.encryptPerRecipient(options)\` | Create independent one-recipient envelopes |
| \`envelope.decrypt(recipient)\` | Return authenticated plaintext bytes |
| \`envelope.decryptText(recipient)\` | Return authenticated UTF-8 text when declared |
| \`envelope.toMJKMSG()\` | Return canonical native binary bytes |
| \`MajikEnvelope.fromMJKMSG(bytes)\` | Parse exactly one V1 native envelope |
| \`envelope.toMJKMSGString()\` | Return the scanner representation |
| \`MajikEnvelope.fromMJKMSGString(value)\` | Parse exactly one V1 scanner string |
| \`parseMJKMSG(bytes)\` | Dispatch binary V1 or legacy V3 input |
| \`parseMJKMSGString(value)\` | Dispatch scanner V1 or legacy V3 input |

There are intentionally no public \`toCBOR()\` or \`fromCBOR()\` methods. The API names identify the MJKMSG format, not its underlying serialization primitive.

The core API accepts normalized identity fields and raw KEM bytes. Higher-level identity integrations are responsible for proving the association between account identity and KEM key material.

### 13.2 CLI

The Node-only executable is \`mjkmsg\`. It provides:

- \`encrypt\` — encrypt bounded plaintext files;
- \`decrypt\` — decrypt V1 or legacy V3 files/scanner representations;
- \`inspect\` — show public envelope metadata without authentication;
- \`validate\` — validate format/schema/resource limits without authentication;
- \`convert\` — convert native/scanner representations without decrypting;
- \`algorithms\` — list registered handlers and approved suites.

CLI file operations MUST use bounded reads, atomic output publication, explicit overwrite authorization, and secure passphrase input. Node-only modules MUST remain under the CLI directories and MUST NOT be imported by the browser-compatible protocol core.

---

## 14. Security Considerations

### 14.1 Sender Authentication

A sender identity fingerprint or public identity string in the envelope is a claim. It is not a digital signature and does not prove authorship.

Sender authentication requires a separately specified signing and verification mechanism with a defined identity trust policy.

### 14.2 Replay Prevention

MJKMSG V1 does not prevent an application or server from delivering the same valid envelope more than once. Replay prevention belongs to the messaging application or a separately specified protocol extension.

### 14.3 Forward Secrecy

Encrypting to a recipient's long-term ML-KEM key does not provide forward secrecy against later compromise of the matching long-term secret key. V1 does not define ephemeral forward-secret recipient key agreement.

### 14.4 Recipient Privacy

Shared mode exposes the complete recipient list. Per-recipient mode limits the envelope to one recipient per output, but does not provide traffic-analysis resistance or conceal the fact that separate deliveries exist outside the envelope.

### 14.5 Length and Metadata Leakage

The format exposes ciphertext length, content type, content encoding, recipient identities, distribution mode, and optional compression metadata. It does not provide padding or message-length hiding.

### 14.6 Compression Side Channels

Compression can reveal information through ciphertext length. It is disabled by default and should not be used with mixed-trust attacker-controlled and secret content unless the application has assessed the leakage.

### 14.7 Identity Ownership

The V1 core validates identity string shape and binds those strings into KDF/AAD transcripts. It does not independently prove that an identity fingerprint/public identity belongs to the supplied KEM keypair. The higher-level Majik identity adapter MUST verify account-to-key ownership before supplying normalized inputs.

### 14.8 Endpoint and Memory Security

Once plaintext is returned to the application, confidentiality depends on endpoint memory handling, logs, backups, device security, and application behavior. Best-effort zeroization does not protect a compromised endpoint.

### 14.9 Security Claims

Do not describe MJKMSG V1 as unbreakable, quantum-proof, forward-secret, sender-authenticated, replay-proof, anonymous, or recipient-private. ML-KEM-768 is the standardized post-quantum KEM in the initial suite; overall security also depends on symmetric encryption, key lifecycle, transcript correctness, implementation, and endpoints.

The implementation has not received an independent cryptographic audit merely by passing its automated tests. Production-readiness claims require independent review.

---

## 15. Resource Limits

The normative V1 resource ceilings are:

| Resource | Maximum / rule |
|---|---:|
| Recipient entries | 1–128 |
| Encoded metadata | 1 MiB |
| Plaintext before compression | 64 MiB |
| Compressed content bytes | 64 MiB |
| Declared uncompressed length | 64 MiB |
| Content ciphertext including initial-suite tag | 64 MiB + 16 bytes |
| Complete encoded envelope | 68,157,456 bytes |
| Content type | 255 UTF-8 bytes |
| Identity fingerprint/public identity field | 256 UTF-8 bytes each |
| Suite/algorithm identifier | 128 UTF-8 bytes |
| Envelope ID | Exactly 16 bytes |
| ML-KEM-768 encapsulation | Exactly 1,088 bytes |
| KEM public-key fingerprint | Exactly 32 bytes |
| AES-GCM nonce | Exactly 12 bytes |
| Wrapped CEK ciphertext | Exactly 48 bytes |
| CBOR nesting depth | 4 |
| CBOR item count | 4,096 |

Metadata accounting is the complete encoded-CBOR length minus the raw byte length of the encrypted-payload ciphertext byte string. CBOR headers and all other fields, including the ciphertext byte-string length header, count toward the metadata ceiling.

Implementations MAY enforce stricter per-operation limits. They MUST NOT exceed the V1 maxima. Lengths and collection cardinality MUST be checked before large copies or allocations. Decompression MUST be bounded by the authenticated expected length and the V1 ceiling.

---

## 16. Conformance and Interoperability

A conforming implementation must reproduce the exact V1 field assignments, integer map keys, transcript domains, HKDF inputs, AAD bytes, and resource limits in this specification, including Appendix A.

The repository conformance corpus is stored under \`test/fixtures/mjkmsg-v1/\`. It includes synthetic known-answer byte lengths and SHA-256 digests for a complete envelope and the main transcript constructions.

Tests cover:

- deterministic-CBOR canonical encoding and malformed CBOR rejection;
- closed top-level and nested schemas;
- suite, KEM, AEAD, and compression identifier validation;
- recipient sorting and duplicate rejection;
- KEM public-key fingerprint construction;
- HKDF info, recipient-wrapper AAD, and content AAD known-answer vectors;
- real ML-KEM-768 encryption/decryption round trips;
- shared and per-recipient distribution;
- wrong keys and tampering;
- compression and authenticated output lengths;
- V1 and legacy V3 parser dispatch.

The in-repository tests do not substitute for independent, cross-implementation conformance testing. Independent implementations must compare exact bytes, not merely compare decoded logical objects.

---

## 17. Non-Goals

MJKMSG V1 does not define:

- streaming/chunked message encryption;
- multi-gigabyte payloads;
- hidden recipient lists or length-hiding padding;
- sender digital signatures;
- replay protection;
- forward-secret ephemeral recipient key agreement;
- automatic algorithm negotiation or protocol fallback;
- automatic V3-to-V1 migration;
- plaintext or private-key storage inside serialized envelopes;
- an IANA media-type registration.

---

## Appendix A — MJKMSG V1 deterministic-CBOR wire profile

The following tables are normative for V1. The logical TypeScript interfaces are defined in src/protocol/v1/types.ts; the canonical encoder and parser are implemented in src/protocol/v1/wire.ts.

## 1. Complete-envelope encoding

A \`.mjkmsg\` file is exactly one deterministic-CBOR top-level map. It has no external binary header, JSON wrapper, or trailing data. The binary CBOR bytes are the canonical representation.

The top-level map uses unsigned integer keys:

| Key | Name | Type | Required |
|---:|---|---|---|
| 0 | magic | text string, exactly \`MJKMSG\` | Yes |
| 1 | protocolVersion | unsigned integer, exactly 1 | Yes |
| 2 | schemaVersion | unsigned integer, exactly 1 | Yes |
| 3 | envelopeId | 16-byte byte string | Yes |
| 4 | distributionMode | unsigned integer: 0 shared, 1 per-recipient | Yes |
| 5 | suiteId | registered suite text identifier | Yes |
| 6 | sender | null or sender map | Yes |
| 7 | recipients | array of 1–128 recipient maps | Yes |
| 8 | content | content descriptor map | Yes |
| 9 | encryptedPayload | encrypted payload map | Yes |

The top-level schema is closed. Missing keys, unknown keys, extra fields, wrong types, invalid lengths, unsupported versions, unsupported suites, and trailing data are rejected. No plaintext, CEK, private key, KEM shared secret, or derived wrapping key is a field in this schema.

A parser must not infer a version from ciphertext shape, try another version after failure, or downgrade after an authentication error.

## 2. Sender map

A non-null sender map uses exactly these keys:

| Key | Name | Type |
|---:|---|---|
| 0 | identityFingerprint | non-empty text, at most 256 UTF-8 bytes |
| 1 | identityPublicKey | non-empty text, at most 256 UTF-8 bytes |

The sender map is optional and may be null. Identity strings must be valid UTF-8 and have no leading or trailing whitespace. The envelope core enforces the closed shape and byte limits and binds these caller-supplied identity claims into the transcripts. The higher-level Majik identity adapter must verify that the identity fingerprint and public identity/address correspond to the account and KEM key being used before passing them to the core. The wire or encryption layer does not independently prove account-to-KEM-key ownership.

The sender map is an identity claim bound to the authentication transcript. It is not a digital signature and does not independently establish authorship.

## 3. Recipient map

Each recipient is encoded with exactly these keys:

| Key | Name | Type |
|---:|---|---|
| 0 | identityFingerprint | non-empty text, at most 256 UTF-8 bytes |
| 1 | identityPublicKey | non-empty text, at most 256 UTF-8 bytes |
| 2 | kemKeyId | registered Majik Key KeyId text, at most 128 UTF-8 bytes |
| 3 | kemKeyFingerprint | byte string of the suite hash output length |
| 4 | encapsulation | byte string with the selected KEM handler's exact/bounded length |
| 5 | wrapping | recipient CEK wrapper map |

The wrapping map uses exactly these keys:

| Key | Name | Type |
|---:|---|---|
| 0 | algorithm | the selected suite AEAD identifier |
| 1 | nonce | byte string of exactly the AEAD nonce size |
| 2 | ciphertext | wrapped CEK followed by the complete AEAD authentication tag |

For the initial suite, the selected KEM is ML-KEM-768. Its encapsulation is 1,088 bytes; the KEM public-key fingerprint is 32 bytes. The selected AEAD is AES-256-GCM, with a 12-byte nonce, 32-byte CEK, and 16-byte authentication tag. The wrapped CEK ciphertext is therefore exactly 48 bytes.

The account identity fingerprint is an identity/lookup anchor. The KEM public-key fingerprint identifies the actual KEM public key used for encapsulation. They are distinct values and must never be substituted for each other. A recipient KEM KeyId must equal the KEM KeyId declared by the selected suite.

Recipient entries are sorted lexicographically by the UTF-8 bytes of \`identityFingerprint\`. Duplicate identity fingerprints are rejected. An encoder sorts the recipient entries before serialization; a decoder rejects a wire array that is not already in this order. The encoder must not silently deduplicate entries with conflicting identity or key material.

### Distribution mode cardinality

- **Shared (0):** one envelope contains between 1 and 128 recipients. The content is encrypted once and the same CEK is wrapped independently for every listed recipient.
- **Per-recipient (1):** each output envelope contains exactly one recipient. The application creates a separate envelope for each recipient, with a fresh envelope ID, CEK, KEM encapsulation, wrapper nonce, content nonce, and content ciphertext.

Per-recipient outputs must not disclose other outputs' recipients or reuse CEKs between outputs.

## 4. Content descriptor

The content map uses exactly these keys:

| Key | Name | Type |
|---:|---|---|
| 0 | contentType | non-empty UTF-8 text, maximum 255 bytes |
| 1 | contentEncoding | unsigned integer: 0 opaque bytes, 1 UTF-8 text |
| 2 | compression | null or compression map |

The compression map uses exactly these keys:

| Key | Name | Type |
|---:|---|---|
| 0 | algorithm | registered compression identifier, at most 128 UTF-8 bytes |
| 1 | uncompressedLength | unsigned integer from 0 through 64 MiB |

The encrypted payload contains the compressed byte sequence when compression is enabled. The reader decompresses only after successful AEAD authentication, and only when the descriptor names a codec permitted by the selected suite. The authenticated \`uncompressedLength\` is the exact expected output length.

Compression is disabled by default. An implementation that elects to compress should retain the uncompressed representation when compression does not make the payload smaller. The initial registered codec is Zstandard; the suite permits it but does not require it.

## 5. Encrypted payload map

The \`encryptedPayload\` map uses exactly these keys:

| Key | Name | Type |
|---:|---|---|
| 0 | nonce | byte string of exactly the selected AEAD nonce size |
| 1 | ciphertext | byte string containing ciphertext and the complete AEAD tag |

For the initial suite, the nonce is 12 bytes and the tag is 16 bytes. The ciphertext body (excluding the tag) is at most 64 MiB.

The CEK is generated independently for every envelope and is never serialized in cleartext. Shared mode encrypts the content once. Per-recipient mode creates independent envelopes and independent content ciphertexts.

## 6. Initial suite descriptor

The initial reviewed suite identifier is:

\`suite:mjkmsg-v1-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-v1\`

| Role | Identifier |
|---|---|
| KEM | \`pq:ml-kem-768\` (Majik Key KeyId) |
| KDF | \`kdf:hkdf-sha256\` |
| AEAD | \`aead:aes-256-gcm\` |
| Hash | \`hash:sha-256\` |
| Compression | \`compression:zstd\` (optional codec) |

The suite registry, not the envelope, is authoritative for algorithms and parameters. The decoder must reject a suite ID that is not registered and approved. Primitive availability does not automatically authorize suite selection.

## 7. KEM public-key fingerprint

The KEM public-key fingerprint is computed with the hash algorithm selected by the suite over the deterministic-CBOR encoding of this map:

| Key | Value |
|---:|---|
| 0 | \`MajikEnvelope/MJKMSG/V1/kem-public-key-fingerprint\` |
| 1 | KEM KeyId text |
| 2 | raw KEM public-key byte string |

The raw public key is validated against the selected Majik Key KEM handler before encoding. The result is exactly the selected hash handler's digest length. It is distinct from the account identity fingerprint.

## 8. KDF info and recipient wrapping

For each recipient:

1. Run the suite KEM encapsulation operation against that recipient's public KEM key.
2. Obtain the KEM shared secret and encapsulation bytes.
3. Compute the KEM public-key fingerprint as specified above.
4. Construct the HKDF \`info\` value as deterministic CBOR of this map:

| Key | Value |
|---:|---|
| 0 | \`MajikEnvelope/MJKMSG/V1/recipient-wrap-key\` |
| 1 | protocol version (1) |
| 2 | suite ID |
| 3 | envelopeId |
| 4 | recipient identityFingerprint |
| 5 | KEM KeyId |
| 6 | KEM public-key fingerprint |
| 7 | KEM encapsulation bytes |

5. Derive a 32-byte wrapping key using HKDF-SHA-256 with the KEM shared secret as input key material, \`envelopeId\` as salt, and the exact encoded map above as \`info\`.
6. Generate an independent nonce of the selected wrapping AEAD's required length.
7. Encrypt the 32-byte CEK with the derived wrapping key, recipient-wrapper AAD, and nonce.
8. Clear the KEM shared secret and derived wrapping key on a best-effort basis.

No delimiter-only string concatenation is permitted for KDF context construction. KEM shared secrets are never passed directly to an AEAD as keys.

## 9. Recipient-wrapper AAD

Recipient-wrapper AAD is the deterministic-CBOR encoding of this context map:

| Key | Value |
|---:|---|
| 0 | \`MajikEnvelope/MJKMSG/V1/recipient-wrap-aad\` |
| 1 | magic |
| 2 | protocolVersion |
| 3 | schemaVersion |
| 4 | envelopeId |
| 5 | distributionMode (0 shared, 1 per-recipient) |
| 6 | suiteId |
| 7 | sender map or null |
| 8 | content descriptor |
| 9 | recipient identityFingerprint |
| 10 | recipient identityPublicKey |
| 11 | KEM KeyId |
| 12 | KEM public-key fingerprint |
| 13 | KEM encapsulation bytes |

The wrapping map is excluded from its own AAD to avoid circular construction. This binds the wrapped CEK to the exact recipient, key, envelope, sender claim, and content descriptor.

## 10. Content AAD

Content AAD is the deterministic-CBOR encoding of this context map:

| Key | Value |
|---:|---|
| 0 | \`MajikEnvelope/MJKMSG/V1/content-aad\` |
| 1 | magic |
| 2 | protocolVersion |
| 3 | schemaVersion |
| 4 | envelopeId |
| 5 | distributionMode (0 shared, 1 per-recipient) |
| 6 | suiteId |
| 7 | sender map or null |
| 8 | complete ordered recipient array, including all wrapping maps |
| 9 | content descriptor |

This binds the encrypted content to the protocol version, schema, envelope ID, distribution mode, suite, sender claim, complete recipient set, encapsulations, authenticated wrappers, and content descriptor. The \`encryptedPayload\` map is excluded.

The writer finalizes all recipient wrappers before computing content AAD and encrypting the content. The reader reconstructs exactly the same canonical AAD bytes.

## 11. Deterministic CBOR profile

The encoder and decoder implement the same restricted deterministic CBOR profile:

- Definite-length byte strings, text strings, arrays, and maps only.
- Unsigned integers only; negative integers are forbidden.
- Shortest-form integer and length encodings only.
- Maps have unsigned integer keys, unique and in ascending deterministic order. Since V1 map keys are unsigned integers, this is ascending numeric order.
- No floating-point values, tags, undefined values, or unsupported simple values. Boolean and null values are allowed where the V1 schema specifies them.
- Text strings must be well-formed UTF-8; no replacement decoding is permitted.
- No trailing bytes or multiple concatenated top-level CBOR items.
- The decoder rejects duplicate or unordered map keys, non-shortest encodings, invalid UTF-8, indefinite lengths, unsupported types, and unknown V1 fields.
- The codec enforces encoded-byte, individual byte-string, text-string, nesting-depth, and item-count bounds. A container and each map key/value count as CBOR data items.

V1 parser limits are a maximum nesting depth of 4 and a maximum of 4,096 CBOR items. The encoder and decoder must not accept a non-canonical representation merely because it decodes to the same logical values.

## 12. Frozen resource ceilings

| Resource | Maximum / rule |
|---|---:|
| Recipient entries | 1–128 |
| Encoded metadata | 1 MiB |
| Plaintext body before compression | 64 MiB |
| Compressed plaintext body | 64 MiB |
| Uncompressed length declared in compression map | 64 MiB |
| Encrypted content ciphertext | 64 MiB + 16-byte initial-suite tag |
| Content-type text | 255 UTF-8 bytes |
| Sender/recipient identity fields | 256 UTF-8 bytes each |
| Suite and algorithm identifiers | 128 UTF-8 bytes |
| Envelope ID | Exactly 16 bytes |
| Initial-suite KEM encapsulation | Exactly 1,088 bytes |
| Initial-suite KEM public-key fingerprint | Exactly 32 bytes |
| Initial-suite AES-GCM nonce | Exactly 12 bytes |
| Initial-suite wrapped CEK ciphertext | Exactly 48 bytes |
| CBOR nesting depth | 4 |
| CBOR item count | 4,096 |
| Complete encoded envelope | 68,157,456 bytes |

**Metadata accounting:** encoded metadata is the complete deterministic-CBOR envelope length minus the raw byte length of the \`encryptedPayload.ciphertext\` byte-string value. CBOR headers and every other field, including the ciphertext byte-string length header, count toward the 1 MiB metadata ceiling.

The complete-envelope ceiling is 1 MiB metadata + 64 MiB ciphertext body + 16-byte AES-GCM tag. Implementations may apply stricter per-operation limits, but must not exceed these V1 maxima. Lengths are checked before allocating decoded collections or output buffers.


## 18. Reference Documents

- [API Reference](./API_REFERENCE.md) — supported package-root classes, types, methods, registries, and examples.
- [Security](./SECURITY.md) — security model, identity trust boundary, known limitations, and independent-review requirements.
- [CLI Reference](./CLI_REFERENCE.md) — Node.js command syntax, options, file handling, and passphrase behavior.
- [Conformance fixtures](./test/fixtures/mjkmsg-v1/README.md) — fixture provenance and vector layout.



## Legacy V3 compatibility resource limits

The read-only V3 compatibility reader accepts at most 128 MiB of encoded envelope input. Its ciphertext field is bounded to 90 MiB including the GCM tag to accommodate the historical Base64 compression wrapper; recipient metadata is limited to 128 entries. Historical `mjkcmp` compressed inputs and decompressed outputs are each capped at 64 MiB. Legacy JSON compression also rejects getters, cycles, custom prototypes, sparse arrays, and unsupported values; its object sanitizer enforces maximum nesting of 32, a 100,000-node budget, 9 MiB aggregate source-text budget, and 64 MiB serialized output ceiling. The enclosing binary JSON representation remains within 128 MiB. These limits are applied before Base64 decoding and incrementally during decompression. V3 remains a compatibility reader and must not be selected as a fallback after a V1 parse or authentication error.
