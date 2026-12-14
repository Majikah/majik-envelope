# MJKMSG Compatibility and Migration

**Status:** Implemented V1 public facade and read-only V3 compatibility adapter  
**New protocol writer:** V1 only  
**Reserved new protocol:** V2  
**Legacy boundary:** V3 is readable/decryptable but no longer writable through the package root API

## 1. Protocol matrix

| Format | Package-root writer | Package-root reader | Notes |
|---|---|---|---|
| Legacy V3 (0.3.x) | No; the old writer is no longer exported from the root API | Yes, through `MajikEnvelopeV3` | One-byte version 3 + 32-byte fingerprint + JSON payload |
| MJKMSG V1 | Yes; the default writer | Yes; strict deterministic-CBOR parser | Canonical .mjkmsg bytes |
| MJKMSG V2 | No | No until specified | Reserved for a future protocol generation |

V1 and V2 are the only planned new protocol generations. Legacy V3 is compatibility code, not a third active generation.

## 2. V3 legacy behavior

The historical 0.3.x implementation wrote a scanner string with the MJKMSG prefix followed by Base64 of a binary envelope containing:

- one protocol version byte (value 3);
- a fixed 32-byte fingerprint field;
- a JSON payload containing the AES-GCM nonce, ciphertext, and ML-KEM recipient encapsulation/wrapping data.

The V3 implementation remains isolated under `src/protocol/legacy/v3/`. The package root no longer exports its historical writer. The public `MajikEnvelopeV3` compatibility adapter exposes only V3 parsing, metadata inspection, byte-preserving serialization, and decryption.

The current repository's V3 tests generate legacy envelopes at runtime. These tests are useful, but they are not provenance-backed binary artifacts from an archived published package build. A historical fixture should be added only when its exact source release, generation path, byte length, digest, and successful decrypt identity can be recorded.

Never fabricate a historical V3 fixture by changing the version byte of a V1 envelope or another protocol.

## 3. Dispatch rules

1. Scanner input is prefix-validated and decoded as canonical padded Base64 under a size bound.
2. A binary input whose first byte is 0x03 is routed to the legacy V3 parser.
3. Other binary input is parsed only as the MJKMSG V1 deterministic-CBOR representation. The V1 parser checks its magic, protocol version, schema version, and closed schema.
4. Legacy versions 1 and 2 and unknown/new versions are rejected.
5. Parse, key, authentication, content validation, or decompression failure is returned to the caller. It never triggers a retry under another protocol.

A malformed V1 envelope must never be retried as legacy V3. A V3 decrypt failure must never cause a V1 interpretation.

## 4. Serialization compatibility

The canonical V1 native representation is exactly one deterministic-CBOR map and is stored directly in a `.mjkmsg` file. Its scanner representation is `~*$MJKMSG:<standard-padded-base64>`, where the decoded bytes are exactly the native MJKMSG bytes.

The V1 facade methods are:

- `toMJKMSG()` / `MajikEnvelope.fromMJKMSG(bytes)` for native binary bytes;
- `toMJKMSGString()` / `MajikEnvelope.fromMJKMSGString(value)` for V1 scanner strings.

There are deliberately no public `toCBOR()` or `fromCBOR()` methods. CBOR is the underlying encoding, while MJKMSG is the application format.

For code that must read both generations, use `parseMJKMSG()` or `parseMJKMSGString()`. These return a discriminated result with version 1 or version 3 and do not downgrade after a selected parser fails.

Encrypted-envelope serialization never includes plaintext, KEM secret keys, KEM shared secrets, CEKs, or derived wrapping keys. Legacy V3 plaintext caches are not exposed through the read-only adapter.

## 5. Majik Message migration

Majik Message should:

- move recipient and decryption identity construction to normalized Majik Key-compatible V1 input types;
- replace old scanner serialization calls with `toMJKMSGString()`;
- use `parseMJKMSG()` / `parseMJKMSGString()` when both V1 and stored V3 messages must be supported;
- use `MajikEnvelope.fromMJKMSG()` when the caller requires V1-only parsing;
- update envelope caches to store complete MJKMSG bytes and metadata without plaintext;
- retain V3 decryption for historical scanned/stored messages;
- test both old and new message representations;
- avoid silently rewriting saved envelopes during ordinary parsing.

A future migration operation may decrypt a legacy V3 message and re-encrypt it as V1, but it must be an explicit caller action and must report that it creates a new envelope with new cryptographic material.

## 6. Compatibility evidence

Tests should distinguish:

- archived, provenance-backed fixtures from released package versions;
- test-generated compatibility vectors;
- current writer/reader round trips.

Generated vectors validate current implementation paths but do not independently prove compatibility with historical application data. Fixture manifests should record protocol version, generating package and source commit, exact bytes and digest, test identity identifiers, and successful decryption before acceptance.

## 7. Public API policy

The public root `MajikEnvelope` class always creates MJKMSG V1 envelopes. The old V3 writer is not part of the supported root API. Direct imports from internal implementation paths are not a compatibility contract.

`MajikEnvelopeV3` is a read-only compatibility adapter. It does not expose `encrypt()`, mutable payload access, or plaintext serialization.

Structural parsing and `inspect()` do not authenticate ciphertext. Only successful decryption under the appropriate recipient key material establishes envelope AEAD authentication. Neither V1 nor V3 sender metadata is proof of authorship.
