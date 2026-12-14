# MJKMSG V1 — Deterministic CBOR Wire Specification

**Status:** Draft; not frozen for implementation  
**Encoding:** Deterministic CBOR  
**Protocol version:** 1  
**Schema version:** 1  
**Magic value:** MJKMSG

This document defines the proposed canonical binary representation for MJKMSG V1. It is intended to be reviewed and frozen before implementation. All CBOR field numbers, limits, domain strings, and transcript rules in this draft are subject to approval.

## 1. Complete-envelope encoding

A .mjkmsg file is exactly one deterministic-CBOR top-level map. It has no external binary header, JSON wrapper, or trailing data.

The top-level map uses unsigned integer keys:

| Key | Name | Type | Required |
|---:|---|---|---|
| 0 | magic | text string, exactly MJKMSG | Yes |
| 1 | protocolVersion | unsigned integer, exactly 1 | Yes |
| 2 | schemaVersion | unsigned integer, exactly 1 | Yes |
| 3 | envelopeId | 16-byte byte string | Yes |
| 4 | distributionMode | unsigned integer: 0 shared, 1 per-recipient | Yes |
| 5 | suiteId | registered suite text identifier | Yes |
| 6 | sender | null or sender map | Yes |
| 7 | recipients | non-empty array of recipient maps | Yes |
| 8 | content | content descriptor map | Yes |
| 9 | encryptedPayload | encrypted payload map | Yes |

The decoder rejects duplicate keys, unknown top-level keys, missing required keys, wrong CBOR types, invalid lengths, and trailing bytes. This closed schema prevents a V1 decoder from silently assigning semantics to fields it does not understand.

## 2. Sender map

A non-null sender map uses:

| Key | Name | Type |
|---:|---|---|
| 0 | identityFingerprint | existing canonical Majik Key identity fingerprint text, bounded |
| 1 | identityPublicKey | canonical Majik Key public identity/address text, bounded |

The sender map is optional and may be null. It represents an identity claim that is bound to the envelope authentication transcript. It is not a digital signature and does not independently establish authorship.

## 3. Recipient map

Each recipient is encoded as:

| Key | Name | Type |
|---:|---|---|
| 0 | identityFingerprint | existing canonical Majik Key identity fingerprint text, bounded |
| 1 | identityPublicKey | canonical Majik Key public identity/address text, bounded |
| 2 | kemKeyId | registered Majik Key KeyId text |
| 3 | kemKeyFingerprint | byte string using the suite hash length |
| 4 | encapsulation | KEM handler-defined byte string |
| 5 | wrapping | recipient CEK wrapper map |

The wrapping map uses:

| Key | Name | Type |
|---:|---|---|
| 0 | algorithm | registered AEAD identifier |
| 1 | nonce | AEAD nonce byte string |
| 2 | ciphertext | wrapped CEK plus AEAD authentication tag |

The account identity fingerprint is a lookup/identity anchor. The KEM public-key fingerprint identifies the actual public key used for encapsulation. They are not interchangeable. The KEM KeyId in a recipient entry must match the KEM declared by the selected suite.

Recipient entries are sorted lexicographically by the UTF-8 bytes of identityFingerprint before CBOR encoding. Duplicate identity fingerprints are rejected. The writer must not silently deduplicate two entries with conflicting identity or key material.

## 4. Content descriptor

The content map uses:

| Key | Name | Type |
|---:|---|---|
| 0 | contentType | non-empty UTF-8 text, maximum 255 bytes |
| 1 | contentEncoding | unsigned integer: 0 opaque bytes, 1 UTF-8 text |
| 2 | compression | null or compression map |

The compression map uses:

| Key | Name | Type |
|---:|---|---|
| 0 | algorithm | registered compression identifier |
| 1 | uncompressedLength | unsigned integer bounded by the V1 plaintext limit |

The compressed bytes are the bytes encrypted in encryptedPayload. The reader decompresses only after successful AEAD authentication and only when an explicit supported compression algorithm is present.

Compression is disabled by default. The writer should avoid storing a compressed representation when it is not smaller than the original plaintext.

## 5. Encrypted payload map

The encryptedPayload map uses:

| Key | Name | Type |
|---:|---|---|
| 0 | nonce | byte string of exactly the selected AEAD nonce size |
| 1 | ciphertext | byte string containing ciphertext and the complete AEAD tag |

The CEK is generated independently for every envelope and is never serialized in cleartext. The content ciphertext is encrypted once in shared mode. Per-recipient distribution creates independent envelopes and independent content ciphertexts.

## 6. Initial suite descriptor

Proposed suite identifier:

`suite:mjkmsg-v1-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-v1`

| Role | Identifier |
|---|---|
| KEM | pq:ml-kem-768 (Majik Key KeyId) |
| KDF | kdf:hkdf-sha256 |
| AEAD | aead:aes-256-gcm |
| Hash | hash:sha-256 |
| Compression | compression:zstd (optional codec) |

The suite registry, not the envelope, is authoritative for the selected algorithms and their parameters. The decoder must reject a suite ID that is not registered and approved.

## 7. KEM public-key fingerprint

The KEM public-key fingerprint is computed using the hash algorithm selected by the suite over the deterministic-CBOR encoding of this map:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/kem-public-key-fingerprint` |
| 1 | KEM KeyId text |
| 2 | raw KEM public-key byte string |

The output is exactly the selected hash handler's digest length. It is distinct from the account identity fingerprint. The raw KEM public key is validated against the selected KEM handler before fingerprint calculation.

## 8. KDF info and recipient wrapping

For each recipient:

1. Run the suite KEM encapsulation operation against that recipient's public KEM key.
2. Obtain the KEM shared secret and encapsulation bytes.
3. Compute the KEM public-key fingerprint as specified above.
4. Construct KDF info as deterministic CBOR of the following map:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/recipient-wrap-key` |
| 1 | protocol version (1) |
| 2 | suite ID |
| 3 | envelopeId |
| 4 | recipient identityFingerprint |
| 5 | KEM KeyId |
| 6 | KEM public-key fingerprint |
| 7 | KEM encapsulation bytes |

5. Derive a 32-byte wrapping key using HKDF-SHA-256 with envelopeId as salt and the KEM shared secret as input key material.
6. Generate an independent nonce of the selected wrapping AEAD's required length.
7. Encrypt the 32-byte CEK with the derived wrapping key, recipient-wrapper AAD, and nonce.
8. Clear the KEM shared secret and derived wrapping key on a best-effort basis.

No delimiter-only string concatenation is permitted for KDF context construction.

## 9. Recipient-wrapper AAD

Recipient-wrapper AAD is the deterministic-CBOR encoding of this context map:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/recipient-wrap-aad` |
| 1 | magic |
| 2 | protocolVersion |
| 3 | schemaVersion |
| 4 | envelopeId |
| 5 | distributionMode |
| 6 | suiteId |
| 7 | sender map or null |
| 8 | content descriptor |
| 9 | recipient identityFingerprint |
| 10 | recipient identityPublicKey |
| 11 | KEM KeyId |
| 12 | KEM public-key fingerprint |
| 13 | KEM encapsulation bytes |

The wrapping map is excluded from its own AAD. This prevents circular construction while binding the wrapped CEK to the exact recipient, key, and envelope context.

## 10. Content AAD

Content AAD is the deterministic-CBOR encoding of this context map:

| Key | Value |
|---:|---|
| 0 | `MajikEnvelope/MJKMSG/V1/content-aad` |
| 1 | magic |
| 2 | protocolVersion |
| 3 | schemaVersion |
| 4 | envelopeId |
| 5 | distributionMode |
| 6 | suiteId |
| 7 | sender map or null |
| 8 | complete recipient array, including all wrapping maps |
| 9 | content descriptor |

This binds the encrypted content to the protocol version, schema, envelope ID, distribution mode, suite, sender claim, recipient set, encapsulations, authenticated wrappers, and content descriptor. The encryptedPayload map is excluded.

The writer must finalize all recipient wrappers before computing content AAD and encrypting the content. The reader must reconstruct exactly the same canonical AAD bytes.

## 11. Per-recipient distribution

Per-recipient distribution invokes the V1 writer independently for each recipient:

- one fresh envelopeId per output;
- one fresh CEK per output;
- one KEM encapsulation per output;
- one wrapping nonce and content nonce per output;
- one-recipient recipient array per output;
- independently encrypted content per output.

No field in one output should disclose the other recipients or reuse CEKs between outputs.

## 12. Deterministic CBOR profile

The encoder and decoder must implement the same deterministic CBOR profile:

- Definite-length byte strings, text strings, arrays, and maps only.
- Shortest-form integer and length encodings.
- No floating-point values, tags, undefined values, or indefinite-length items.
- Map keys are unsigned integers and are encoded according to RFC 8949 deterministic encoding order.
- Duplicate map keys are rejected.
- Text strings must be valid UTF-8 and comply with field-specific byte limits.
- No trailing bytes or multiple concatenated top-level CBOR items.
- Decoders enforce nesting, collection-count, and byte-length limits before large allocations.

The test corpus must include byte-exact known-answer vectors.

## 13. Draft resource ceilings

| Resource | Maximum |
|---|---:|
| Recipient entries | 128 |
| Encoded metadata | 1 MiB |
| Plaintext before compression | 64 MiB |
| Encrypted content | 64 MiB plus the selected AEAD tag |
| Content-type text | 255 UTF-8 bytes |
| Sender/recipient identity fields | 256 UTF-8 bytes each |
| Envelope ID | Exactly 16 bytes |

These limits are draft review targets. The implementation must not exceed them, and may expose stricter per-operation limits. The final values must be frozen before V1 implementation.

## 14. Required conformance vectors

The V1 implementation PR must add frozen vectors for:

- canonical encoding of a minimal valid envelope;
- shared envelope with one recipient;
- shared envelope with multiple recipients;
- per-recipient envelope;
- each declared content encoding;
- compressed and uncompressed content;
- KEM public-key fingerprint;
- recipient KDF info and wrapping AAD;
- content AAD;
- content ciphertext and recipient wrapper;
- invalid/non-canonical CBOR;
- duplicate recipient identities;
- unknown suite and algorithm identifiers;
- altered sender, recipient, wrapper, content descriptor, and ciphertext.

Vectors must record the generating implementation/version and exact bytes. Never create a claimed historical V3 fixture by changing a V1/V4 version field.
