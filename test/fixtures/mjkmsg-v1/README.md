# MJKMSG V1 Conformance Vectors

These fixtures freeze deterministic-CBOR wire and transcript outputs for the V1 implementation baseline.

All keys, fingerprints, encapsulations, nonces, and ciphertexts are synthetic public test material. They are not production credentials, real messages, or historical V3 fixtures.

The corpus records expected byte lengths and SHA-256 known-answer digests for a shared one-recipient envelope, HKDF recipient-wrap info, recipient-wrapper AAD, content AAD, and an ML-KEM-768 public-key fingerprint input. A small canonical map is also frozen as an exact hexadecimal vector.

The fixture recipe is explicit in `conformance-vectors.json`: the test KEM public key is generated deterministically with byte[i] = i modulo 256, and all other byte strings use the listed repeated-byte values or fixed envelope ID. The complete expected-byte digest provides a compact, byte-exact regression anchor. These vectors are test-only and must never be used for actual encryption or key establishment.
