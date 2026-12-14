# MJKMSG V1 Conformance Vectors

These fixtures freeze deterministic-CBOR envelope and transcript bytes for the V1 wire profile.

All keys, fingerprints, encapsulations, nonces, and ciphertexts are synthetic public test material. They are not production credentials, real messages, or historical V3 fixtures.

The vector corpus includes:
- A complete shared-mode, one-recipient envelope.
- HKDF recipient-wrap info.
- Recipient-wrapper AAD.
- Content AAD, including the full recipient wrapper.
- An ML-KEM-768 public-key fingerprint input and its expected SHA-256 digest.
- A small canonical-CBOR map encoding.

The complete byte vectors are Base64 encoded in `conformance-vectors.json`; the SHA-256 checksums and expected byte lengths provide compact independent checks. The KEM test public key is generated deterministically with byte[i] = i modulo 256. The vectors are test-only and must never be used for actual encryption or key establishment.
