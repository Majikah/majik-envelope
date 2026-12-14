# MJKMSG Compatibility and Migration

**Status:** Compatibility policy for the modernization  
**New protocol writers:** V1 only  
**Reserved new protocol:** V2  
**Legacy boundary:** Existing V3 isolated; becomes read-only at the V1 facade cutover

## 1. Protocol matrix

| Format | Current writer | New SDK reader | Notes |
|---|---|---|---|
| Legacy V3 (0.3.x) | Yes through the transitional 0.3.x facade; no after V1 cutover | Yes, through isolated adapter | Existing 1-byte version + 32-byte fingerprint + JSON payload layout |
| MJKMSG V1 | Yes | Yes | Canonical deterministic-CBOR envelope |
| MJKMSG V2 | No | No until specified | Reserved for a future protocol generation |

V1 and V2 are the only planned new protocol generations. The legacy V3 adapter is compatibility code, not a third active generation.

## 2. V3 legacy behavior

The existing 0.3.x implementation writes the legacy scanner prefix followed by Base64 of a binary envelope containing:

- one protocol version byte (value 3);
- a fixed 32-byte fingerprint field;
- a JSON payload containing the AES-GCM nonce, ciphertext, and ML-KEM recipient encapsulation/wrapping data.

The current 0.3.x public facade continues to expose the existing V3 writer during the migration window. That implementation is now physically isolated under protocol/legacy/v3 and is not a foundation for new protocol work. When the V1 writer becomes the public default, the V3 writer is retired and only V3 parsing/decryption remains available in the legacy handler. V3 is not modified to accommodate V1 semantics.

The current repository tests generate legacy V3 envelopes at runtime. These tests are valuable, but they are not provenance-backed binary artifacts from an archived published package build. A real historical fixture should be added only when its exact source release, generation path, byte length, digest, and successful decrypt identity can be recorded.

Never fabricate a historical V3 fixture by changing the version byte of a V1 envelope or another protocol.

## 3. Dispatch rules

1. Scanner input is prefix-validated and Base64-decoded under strict size bounds.
2. Native .mjkmsg input is parsed as exactly one deterministic-CBOR envelope.
3. The canonical parser validates the magic and reads the declared protocol version.
4. The dispatcher selects one handler for that version.
5. Parse, key, authentication, content validation, or decompression failure is returned to the caller. It does not trigger a retry under another protocol.
6. Unknown versions and unknown suites fail closed.

A V1 parse failure must never be retried as legacy V3. A V3 decrypt failure must never cause a V1 interpretation.

## 4. Serialization compatibility

The V1 scanner string is a standard padded Base64 representation of the exact V1 CBOR bytes. The .mjkmsg file stores those bytes directly.

The new facade provides toCBOR/fromCBOR and toMJKMSGString/fromMJKMSGString. The old toScannerString method is not the canonical new API. If a deprecated alias is temporarily retained for application migration, it must delegate to the new method without changing the wire bytes and have a documented removal version.

Encrypted-envelope JSON serialization must not contain plaintext, secret keys, or unwrapped CEKs. Legacy V3 JSON representations are handled only by the compatibility adapter and must be validated as untrusted input.

## 5. Majik Message migration

Majik Message currently consumes MajikEnvelope, MessageEnvelope, the legacy scanner string, binary blobs, and serialized JSON in different code paths.

The downstream migration must:

- move recipient and identity construction to normalized Majik Key-compatible input types;
- replace toScannerString with toMJKMSGString;
- use the new canonical CBOR parser for native .mjkmsg and scanner representations;
- update the envelope cache to store complete CBOR bytes and metadata without plaintext;
- keep V3 decryption available for existing stored/scanned messages;
- test both old and new message representations;
- avoid silently rewriting or migrating saved envelopes during ordinary parsing.

A future explicit migration operation may decrypt a legacy V3 message and re-encrypt it as V1, but it must be an explicit caller action and must report that it creates a new envelope with new cryptographic material.

## 6. Compatibility evidence

Tests should distinguish:

- archived, provenance-backed fixtures from released package versions;
- test-generated compatibility vectors;
- current writer/reader round trips.

Generated vectors validate current implementation paths but do not independently prove compatibility with historic application data. Fixture manifests should record protocol version, generating package and source commit, exact bytes and digest, test identity identifiers, and successful decryption before acceptance.

## 7. Public API migration

The new API is centered on MajikEnvelope. The serializer names are:

- toCBOR / fromCBOR;
- toMJKMSGString / fromMJKMSGString.

Do not preserve unrelated old parser aliases or duplicate wrapper classes solely for naming continuity. Any temporary source-compatibility alias should be small, deprecated, covered by tests, and removed on the declared major-version schedule.
