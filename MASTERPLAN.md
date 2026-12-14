# Majik Envelope Modernization Masterplan

**Status:** MJKMSG V1 wire profile frozen; encryption and distribution implementation submitted in PR #5.  
**Target package release:** 1.0.0  
**Current package baseline:** 0.3.0  
**Primary reference architecture:** [Majik File](https://github.com/Majikah/majik-file)

## 1. Vision

Majik Envelope is the message and plaintext counterpart to Majik File. It provides versioned, cryptographically agile encryption for text, structured plaintext, and bounded byte payloads.

The library will adopt Majik File's engineering organization and cryptographic handler architecture without copying file-container concerns such as file manifests, chunk-stream framing, or file migration machinery.

The canonical encrypted envelope is deterministic CBOR. The same serialized bytes are presented either as a native .mjkmsg file or as a Base64 scanner string prefixed by `~*$MJKMSG:`.

## 2. Non-negotiable architectural decisions

1. **Protocol generations:** V1 is the first new protocol and default writer. V2 is reserved for a future, separately specified protocol. Existing V3 code is isolated under protocol/legacy; the current 0.3.x facade remains available during the transition, and V3 becomes read-only when the V1 facade replaces it.
2. **One canonical representation:** deterministic CBOR is the canonical binary representation. .mjkmsg contains those bytes directly. The scanner string is the standard Base64 encoding of exactly those bytes.
3. **Distribution is not versioning:** shared and per-recipient are distribution modes within V1, not separate protocol generations.
4. **Majik Key is authoritative for key algorithms:** import Majik Key directly at runtime and validate KEM handlers against its algorithm registry and KeyId definitions.
5. **Independent hash subsystem:** implement the applicable Majik Signature hash contracts locally, backed by @noble/hashes. Do not add @majikah/majik-signature as a dependency.
6. **Reviewed suites only:** registering a primitive must not automatically enable it for new encryption. Writers use an explicit, reviewed suite.
7. **Fail closed:** readers select one protocol handler from the declared version. Parsing, authentication, or algorithm failure must never cause fallback to another version or algorithm.
8. **No plaintext in serialized encrypted envelopes:** decrypted plaintext is returned from explicit decrypt operations and is never included in envelope JSON/CBOR serialization.
9. **Message-oriented scope:** the initial protocol handles bounded whole-message payloads. File streaming/chunked container framing is out of scope.

## 3. Target source organization

The source tree should mirror the architectural boundaries used by Majik File:

- `src/cli/` and `src/cli-core/`: Node.js CLI only; keep Node APIs out of the browser-compatible core.
- `src/core/cbor/`: deterministic CBOR codec and versioned payload schema.
- `src/core/crypto/kem/`: KEM contracts, implementations, and registry.
- `src/core/crypto/encryption/`: AEAD contracts, implementations, and registry.
- `src/core/crypto/kdf/`: KDF contracts, implementations, and registry.
- `src/core/crypto/hash/`: independent MajikHash, handlers, registry, and validation.
- `src/core/crypto/compression/`: compression contracts, implementations, and registry.
- `src/core/crypto/suites/`: immutable, reviewed version-scoped suite definitions.
- `src/core/crypto/transcripts/`: domain separation, AAD, and transcript encodings.
- `src/protocol/`: version dispatch and version-specific readers/writers.
- `src/majik-envelope.ts`: public facade.
- `src/index.ts`: deliberate public exports only.

The target tree is a design reference, not a requirement to create empty directories or placeholder modules. Add files when they contain real contracts, implementation, or documentation.

## 4. V1 product contract

### Transport representations

- Native file: `.mjkmsg`, containing one complete deterministic-CBOR envelope.
- Scanner representation: `~*$MJKMSG:<standard-base64>`, where the decoded bytes are exactly the native CBOR file bytes.
- There is one canonical serializer and parser underneath both transport helpers.

### Content model

- UTF-8 text is the convenient high-level API.
- Byte-oriented APIs support arbitrary bounded plaintext bytes.
- Content type and content encoding are explicit metadata.
- JSON is a caller-selected content type; the core library does not silently parse arbitrary plaintext as JSON.
- Compression is optional, explicitly identified, and disabled by default to reduce compression side-channel risk.

### Distribution model

- **Shared:** encrypt the content once under a fresh content-encryption key (CEK); wrap that CEK independently for each recipient. The recipient list is visible to readers of the envelope.
- **Per-recipient:** create one independent envelope per recipient, each with its own envelope ID, CEK, KEM encapsulation, wrapper, nonce, and ciphertext. Each output identifies only its intended recipient.

The sender is not implicitly a recipient. The caller must include the sender in the recipient set when the sender must be able to decrypt the message.

### Initial suite

The frozen initial suite uses ML-KEM-768, HKDF-SHA-256, AES-256-GCM, and SHA-256. Zstandard is an optional registered compression codec, not a reason to create a separate protocol version. See [MJKMSG V1 Wire Specification](./docs/MJKMSG_V1_WIRE_SPEC.md) for the exact suite identifier, CBOR schema, transcript domains, and resource ceilings.

## 5. Implementation sequence

| PR | Scope | Exit condition |
|---|---|---|
| 1 | Architecture, V1 specification, masterplan, checklist, PR template | Specification and repository workflow baseline reviewed |
| 2 | Majik Key integration and KEM, AEAD, KDF handler contracts/registries | Handler contracts, registry validation, and primitive tests pass |
| 3 | Independent hash and compression subsystems; suite registry | Hash vectors, incremental tests, compression bounds, and suite validation pass |
| 4 | Deterministic CBOR, V1 schema, transcript, header, and conformance vectors | Canonical encoding and negative vectors pass |
| 5 | V1 encryption/decryption and shared/per-recipient distribution | Real-primitive round trips and recipient-isolation tests pass |
| 6 | Public facade, V3 legacy reader, serialization APIs, and mjkmsg CLI | API, CLI, compatibility, security, and release checks pass |
| 7 | Package 0.4.0 release boundary and V3 JSON compatibility | Breaking V1 API is versioned, migration guidance is published, and legacy V3 JSON cache payloads remain readable |
| 8 | Majik Message integration and application release preparation | Consumer integration passes against the published 0.4.0 package; independent review remains a release gate |

PRs may be split further if a change becomes too large. Do not collapse cryptographic implementation, wire-format definition, and consumer migration into one unreviewable change.

## 6. V1 release gates

Before V1 becomes the default writer:

- The wire specification is frozen and has known-answer/conformance vectors.
- Deterministic CBOR rejects non-canonical and malformed encodings.
- Every KEM, KDF, AEAD, hash, and compression handler validates inputs and outputs.
- The suite registry rejects unknown, unsupported, unimplemented, or unapproved algorithms.
- Recipient wrappers are authenticated and transcript-bound.
- Content AEAD authenticates the envelope metadata and all recipient wrappers.
- Shared and per-recipient recipient-isolation tests pass.
- Limits are enforced before large allocations and decompression.
- Decryption releases no plaintext before AEAD authentication succeeds.
- V3 legacy behavior is tested with provenance-backed fixtures where available.
- Typecheck, build, tests, package dry-run, and CLI tests pass.
- An independent cryptographic review is completed before claiming production readiness.

## 7. Out of scope for the first generation

- File-container streaming, chunk framing, and multi-gigabyte payloads.
- Automatic algorithm negotiation or silent fallback.
- Automatic conversion of V3 into V1 during parsing.
- Sender identity claims treated as proof of authorship.
- Mutable registries that can change protocol behavior after initialization.
- V2 wire-format design before a concrete requirement exists.

## 8. Related repositories

- [Majik File](https://github.com/Majikah/majik-file) — source organization, handler contracts, immutable registries, CLI patterns, and compatibility practices.
- [Majik Key](https://github.com/Majikah/majik-key) — KeyId, KEY_ALGORITHMS, and cryptographic KEM primitives.
- [Majik Signature](https://github.com/Majikah/majik-signature) — reference implementation for the hash contracts and MajikHash value-object behavior to be independently adapted.
- [Majik Contact](https://github.com/Majikah/majik-contact) — source of algorithm-indexed public contact keys; the envelope core should still accept normalized identity inputs rather than depend on contact objects.
- [Majik Message](https://github.com/Majikah/majik-message) — downstream consumer to migrate after the new facade is ready.
