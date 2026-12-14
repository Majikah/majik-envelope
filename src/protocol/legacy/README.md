# Legacy Protocol Boundary

This directory contains the isolated compatibility implementation for previously generated Majik Envelope data.

- message-envelope.ts is a deprecated low-level legacy binary/scanner inspection wrapper. New integrations should use parseMJKMSG(), parseMJKMSGString(), or parseMJKMSGInput().
- v3/ contains the historical V3 payload implementation and primitive adapters. It is retained only to preserve decryption compatibility and to support compatibility tests.
- The package-root MajikEnvelopeV3 adapter is read-only. It exposes parsing, metadata inspection, byte-preserving serialization, and decryption, but no V3 writer operation.
- MajikEnvelopeV3.fromJSON() accepts the historical V3 JSON cache shape and ignores its optional plaintext property.

Do not add new protocol features, algorithms, or payload fields here. MJKMSG V1 is the only new-format writer; new behavior belongs under src/protocol/v1/ and must follow the normative MJKMSG_SPEC.md.

Internal modules under v3/ are not a supported package-root API. Their historical writer is retained for regression tests and compatibility implementation only.
