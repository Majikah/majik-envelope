# Majik Envelope Implementation Checklist

This checklist is the execution tracker for [MASTERPLAN.md](./MASTERPLAN.md). Check an item only when its implementation and required tests are complete.

## PR 1 — Architecture and V1 specification

- [x] Confirm V1/V2 protocol-generation strategy.
- [x] Move the existing V3 implementation under protocol/legacy and keep a transitional root API alias until V1 is ready.
- [x] Document the V3 read-only cutover requirement for the 1.0.0 V1 facade.
- [x] Define .mjkmsg and scanner-string serialization relationship.
- [x] Define shared and per-recipient distribution semantics.
- [x] Define the draft V1 CBOR schema and cryptographic transcript boundaries.
- [x] Document the target source organization and PR sequence.
- [x] Add the reusable pull-request template.
- [x] Review and freeze V1 wire semantics.
- [x] Agree final implementation resource limits and validation rules.

## PR 2 — Majik Key integration and primitive handlers

- [x] Move @majikah/majik-key into runtime dependencies and upgrade to 1.4.x.
- [x] Remove direct @noble/post-quantum ML-KEM use from the envelope package.
- [x] Add shared handler types and byte-length validation helpers.
- [x] Add the immutable handler-registry base.
- [x] Implement KEMHandler and KEMHandlerRegistry.
- [x] Implement the ML-KEM-768 adapter using Majik Key primitives.
- [x] Validate KeyId purpose, implementation status, and maturity against KEY_ALGORITHMS.
- [x] Implement EncryptionHandler and EncryptionHandlerRegistry.
- [x] Implement AES-256-GCM with mandatory AAD.
- [x] Implement KeyDerivationHandler and KeyDerivationHandlerRegistry.
- [x] Implement HKDF-SHA-256 with explicit salt, info, and output length.
- [x] Add best-effort secret cleanup utilities and cleanup coverage.
- [x] Add handler validation, real-primitive, malformed-input, and negative tests.

## PR 3 — Hash, compression, and suites

- [x] Implement IncrementalHasher and HashHandler contracts.
- [x] Implement MajikHashHandler and HashHandlerRegistry.
- [x] Implement HashValidator.
- [x] Implement immutable MajikHash with defensive copies.
- [x] Register SHA-256, SHA-384, SHA-512, SHA3-256, and SHA3-512.
- [x] Implement canonical lowercase-hex JSON and native-byte-string CBOR forms.
- [x] Add one-shot and incremental known-answer tests.
- [x] Implement CompressionCodec and CompressionCodecRegistry.
- [x] Add the Zstandard adapter and decompression limits.
- [x] Ensure compression is optional and off by default.
- [x] Implement a version-scoped immutable crypto-suite registry.
- [x] Reject suites that reference unavailable or unapproved handlers.

## PR 4 — CBOR and V1 wire implementation

- [x] Implement deterministic CBOR encoding and strict decoding.
- [x] Reject non-canonical encoding, duplicate keys, indefinite-length items, and unsupported value types.
- [x] Implement the closed V1 top-level map and recipient/content sub-schemas.
- [x] Enforce metadata, recipient, content, and text-length limits before copying large payload buffers.
- [x] Implement KEM public-key fingerprint calculation.
- [x] Implement domain-separated V1 transcript construction.
- [x] Implement recipient-wrapper AAD and content AAD.
- [x] Add frozen wire vectors and malformed-input vectors.
- [ ] Verify that CBOR bytes round-trip identically across independent implementations.

## PR 5 — Encryption and distribution

- [x] Normalize sender, recipient, and decryption identity inputs at the protocol boundary.
- [x] Reject duplicate recipient identities and malformed public/secret key sizes.
- [x] Generate a fresh random CEK, envelope ID, and independent wrapper/content nonces for every envelope.
- [x] Derive recipient wrapping keys with HKDF-SHA-256; KEM shared secrets are never used directly as AEAD keys.
- [x] Authenticate each wrapped CEK with AES-256-GCM and recipient-wrapper AAD.
- [x] Authenticate content metadata and the full ordered recipient-wrapper set as content AAD.
- [x] Implement shared-mode multi-recipient encryption and decryption.
- [x] Implement independent per-recipient envelope generation with independent key material and ciphertext.
- [x] Keep sender metadata explicit; the sender is not silently added as a recipient.
- [x] Release no plaintext before content AEAD authentication succeeds.
- [x] Decompress only after authentication and enforce the authenticated output length and V1 size ceiling.
- [x] Best-effort zeroize CEKs, KEM shared secrets, and derived wrapping keys in cleanup paths.
- [x] Test real Majik Key ML-KEM round trips, recipient isolation, wrong keys, wrapper/content tampering, duplicate identities, malformed keys, UTF-8 validation, and compression.
- [x] Validate with CI on Node 20 and Node 22 (10 test files, 78 tests; typecheck, lint, and build pass).

## PR 6 — Facade, legacy reader, and CLI

- [ ] Implement MajikEnvelope public facade around protocol dispatch.
- [ ] Add encrypt, decrypt, encryptShared, and encryptPerRecipient APIs as appropriate to the final public contract.
- [ ] Add toCBOR/fromCBOR.
- [ ] Add toMJKMSGString/fromMJKMSGString.
- [ ] Ensure serialization never includes cached plaintext or secret material.
- [ ] Isolate the existing V3 implementation as a read-only compatibility adapter.
- [ ] Add protocol version dispatch with no downgrade or algorithm fallback.
- [ ] Implement the Node-only mjkmsg CLI and cli-core operations.
- [ ] Add encrypt, decrypt, inspect, validate, convert, algorithms, and help commands.
- [ ] Add hidden passphrase input, bounded IO, atomic writes, safe overwrite rules, JSON output, and exit-code tests.
- [ ] Add release:check and npm pack dry-run.

## PR 7 — Majik Message and release

- [ ] Update Majik Message to the new identity and recipient input contracts.
- [ ] Replace MessageEnvelope with the new parser/inspection facade.
- [ ] Update envelope cache serialization and restore behavior.
- [ ] Update scanner-string call sites to toMJKMSGString.
- [ ] Add .mjkmsg import/export integration tests.
- [ ] Verify old stored V3 messages remain decryptable.
- [ ] Update README and API reference.
- [ ] Review published package exports and dependency graph.
- [ ] Complete independent cryptographic review.
- [ ] Prepare version 1.0.0 release notes and migration guide.

## Cross-cutting release gates

- [x] TypeScript typecheck and production build pass.
- [x] Unit and integration suites pass on supported Node.js versions (Node 20 and 22).
- [ ] Browser-compatible core imports do not depend on Node-only modules.
- [ ] No plaintext or secret keys are serialized, logged, or included in error messages.
- [x] Resource limits and decompression-bomb protections are tested (V1 Zstandard 64 MiB ceilings, authenticated output length, and expansion-ratio guard).
- [x] Protocol version, suite, and handler selection fail closed with no downgrade or fallback.
- [x] Wire specification, implementation tracker, and security review match the wire-layer implementation.
