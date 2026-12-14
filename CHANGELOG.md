# Changelog

All notable package changes are documented here.

## 1.0.0 — 2026-12-14

First stable major release of Majik Envelope and the MJKMSG V1 public API.

### Protocol and API

- Make MJKMSG V1 the default and only new-format writer.
- Add deterministic-CBOR native .mjkmsg serialization and the canonical scanner transport through toMJKMSG(), fromMJKMSG(), toMJKMSGString(), and fromMJKMSGString().
- Add shared and per-recipient delivery modes using ML-KEM-768, HKDF-SHA-256, AES-256-GCM, and SHA-256.
- Accept normalized recipient identity/key inputs and Uint8Array plaintext; UTF-8 is explicitly declared in the authenticated content descriptor.
- Add strict version dispatch and the read-only MajikEnvelopeV3 adapter.
- Preserve legacy V3 binary and scanner reading/decryption and add historical V3 JSON cache restoration through MajikEnvelopeV3.fromJSON().
- Ignore the historical optional cached-plaintext field during V3 JSON restoration.

### Developer experience and documentation

- Add the consolidated API_REFERENCE.md, SECURITY.md, and CLI_REFERENCE.md.
- Consolidate the normative protocol and exact V1 wire profile in MJKMSG_SPEC.md.
- Improve source JSDoc for public classes, types, interfaces, handlers, registries, and methods.
- Update the Node.js mjkmsg CLI version output to 1.0.0.

### Compatibility and security

- The 1.0.0 package root writes MJKMSG V1; historical V3 is read-only.
- Unknown versions, suites, and malformed input fail closed; there is no parser fallback or downgrade.
- Structural inspection is not cryptographic authentication.
- An independent cryptographic review remains required before production-readiness claims.
