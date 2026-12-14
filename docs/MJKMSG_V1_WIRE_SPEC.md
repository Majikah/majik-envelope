# MJKMSG V1 — Deterministic CBOR Wire Specification

**Status:** Frozen and implementation-aligned for V1  
**Encoding:** Restricted deterministic CBOR (RFC 8949 core deterministic profile)  
**Protocol version:** 1  
**Schema version:** 1  
**Magic value:** \`MJKMSG\`

This document freezes the V1 wire field assignments, suite binding, transcript domains, canonical encoding rules, and resource ceilings. Changes to these semantics require a new schema version or protocol version; a V1 implementation must not silently reinterpret a field.

The logical TypeScript interfaces are defined in \`src/protocol/v1/types.ts\`. The canonical encoder and parser are implemented in \`src/protocol/v1/wire.ts\`.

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

## 13. Conformance vectors

The frozen test corpus is in \`test/fixtures/mjkmsg-v1/\`. It includes known-answer byte lengths and SHA-256 digests for:

- a shared envelope with one recipient;
- KDF info and recipient-wrapper AAD;
- content AAD;
- an ML-KEM-768 public-key fingerprint input;
- a minimal canonical-CBOR map.

The synthetic fixture recipe and provenance are recorded with the vectors. Tests also cover non-canonical/invalid CBOR, wrong schema shapes, unknown suites and compression identifiers, duplicate and unordered recipients, malformed key sizes, and transcript-binding changes.

Future implementations must reproduce the same encoded bytes and digest vectors. Additional multi-recipient, per-recipient, compressed, and cross-implementation vectors are required as the writer/reader functionality is completed. Do not create a claimed historical V3 fixture by changing a V1 version field.

## 14. Security interpretation

- A sender identity map is metadata, not proof of authorship.
- Shared-mode recipient identities are visible in the envelope.
- Per-recipient mode creates isolated one-recipient outputs but does not by itself add replay protection.
- Encryption to a long-term KEM public key does not provide forward secrecy against later compromise of the matching long-term secret key.
- Compression is opt-in and can leak information through ciphertext length when attacker-controlled and secret data are compressed together.
- Wire parsing and deterministic encoding do not replace identity validation, cryptographic authentication, endpoint security, or independent cryptographic review.
