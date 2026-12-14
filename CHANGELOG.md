# Changelog

All notable changes to Majik Envelope are documented here.

## 0.4.0 — 2026-12-14

### Breaking changes

- Replace the previous legacy V3-writing root API with the MJKMSG V1 deterministic-CBOR facade.
- Replace legacy binary/scanner serializer names with `toMJKMSG()`, `fromMJKMSG()`, `toMJKMSGString()`, and `fromMJKMSGString()`.
- V1 encryption now accepts normalized identity/public-key data and `Uint8Array` plaintext. Text callers must declare `contentEncoding: "utf-8"`.
- Move historical V3 handling to the read-only `MajikEnvelopeV3` compatibility adapter and the `parseMJKMSG*` dispatch functions.

### Added

- Shared and per-recipient V1 distribution, deterministic CBOR serialization, and the Node-only `mjkmsg` CLI.
- Read-only V3 JSON restoration through `MajikEnvelopeV3.fromJSON()`, in addition to binary and scanner parsing.
- V3 JSON restoration intentionally ignores the historical optional cached-plaintext property and requires decryption from the stored ciphertext.

### Compatibility and security

- Historical V3 binary and scanner envelopes remain readable and decryptable.
- V3 JSON cache/chat payloads can be restored with `MajikEnvelopeV3.fromJSON()`.
- V1 and V3 remain separate formats; malformed V1 data is never retried as V3.
- Automated test success is not an independent cryptographic audit. Complete independent review before making production-readiness claims.

