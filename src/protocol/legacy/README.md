# Legacy Protocol Boundary

This directory contains only compatibility code required to keep previously generated Majik Envelope data readable during the MJKMSG modernization.

- `message-envelope.ts` is the legacy scanner/binary inspection wrapper used by existing Majik Message integrations.
- `v3/` contains the existing version-3 writer/reader implementation and its historical dependencies.

The V3 writer remains available through the transitional root `MajikEnvelope` export while the package is migrated. Once the MJKMSG V1 facade is implemented and becomes the public default, V3 must be read-only. Do not add new protocol features, algorithms, or payload fields here.

New encryption behavior belongs under `src/protocol/v1/` and must use the handler and suite architecture described in the MJKMSG specifications.
