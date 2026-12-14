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

- [x] Implement the public MJKMSG V1 `MajikEnvelope` facade around explicit protocol dispatch.
- [x] Add `encrypt`, `encryptShared`, `encryptPerRecipient`, `decrypt`, and UTF-8 text convenience APIs.
- [x] Add `toMJKMSG` / `fromMJKMSG` for canonical native envelope bytes; do not expose `toCBOR` / `fromCBOR`.
- [x] Add `toMJKMSGString` / `fromMJKMSGString` for scanner representations.
- [x] Ensure V1 envelope serialization never includes cached plaintext or private/derived key material.
- [x] Isolate V3 as a read-only compatibility adapter with parsing, inspection, byte-preserving serialization, and decryption only.
- [x] Add explicit binary/scanner dispatch for V1 and legacy V3 with no downgrade or fallback.
- [x] Implement the Node-only `mjkmsg` CLI and separate cli-core operations.
- [x] Add encrypt, decrypt, inspect, validate, convert, algorithms, help, and version commands.
- [x] Add hidden TTY passphrase prompts, environment/stdin passphrase sources, bounded file IO, atomic writes, and safe overwrite rules.
- [x] Add machine-readable JSON results and stable usage/operation/cancellation exit-code handling.
- [x] Add real-account CLI integration tests for encrypt, inspect, validate, convert, and decrypt.
- [x] Add the consolidated root `MJKMSG_SPEC.md` format specification, alongside the exact V1 wire specification.
- [x] Add package `bin` metadata for `mjkmsg` and a package dry-run CI step.

## PR 7 — Package 0.4.0 release boundary

- [x] Add a V3 JSON compatibility reader for historical cache/chat payloads.
- [x] Ignore the legacy optional cached-plaintext field when restoring V3 JSON.
- [x] Add regression coverage for V3 JSON decryption through the read-only adapter.
- [x] Add the 0.3.x to 0.4.0 breaking API migration guide.
- [x] Bump package and lockfile versions to 0.4.0.
- [ ] Run release checks and verify package contents.
- [ ] Merge and publish the package as 0.4.0 before updating Majik Message.

## PR 8 — Majik Message and application release

- [ ] Update Majik Message to the new identity and recipient input contracts.
- [ ] Replace MessageEnvelope with the new parser/inspection facade.
- [ ] Update envelope cache serialization and restore behavior.
- [ ] Update scanner-string call sites to toMJKMSGString.
- [ ] Add .mjkmsg import/export integration tests.
- [ ] Verify old stored V3 binary, scanner, and JSON messages remain decryptable.
- [ ] Update README and API reference.
- [ ] Review published package exports and dependency graph.
- [ ] Complete independent cryptographic review before production-readiness claims.

## Cross-cutting release gates

- [x] TypeScript typecheck and production build pass.
- [x] Unit and integration suites pass on supported Node.js versions (Node 20 and 22).
- [ ] Browser-compatible core imports do not depend on Node-only modules.
- [ ] No plaintext or secret keys are serialized, logged, or included in error messages.
- [x] Resource limits and decompression-bomb protections are tested (V1 Zstandard 64 MiB ceilings, authenticated output length, and expansion-ratio guard).
- [x] Protocol version, suite, and handler selection fail closed with no downgrade or fallback.
- [x] Wire specification, implementation tracker, and security review match the wire-layer implementation.
