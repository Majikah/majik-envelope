## Summary

<!-- Explain what this PR changes and why. Link the relevant section of MASTERPLAN.md. -->

## Scope

- [ ] Protocol specification
- [ ] Cryptographic handler or registry
- [ ] Serialization / CBOR
- [ ] Protocol reader or writer
- [ ] Recipient distribution
- [ ] Public API
- [ ] CLI
- [ ] Compatibility / migration
- [ ] Documentation / maintenance

## Implementation checklist

- [ ] Change is within the stated PR scope.
- [ ] No unrelated refactors or generated files are included.
- [ ] Public APIs and exported types are documented.
- [ ] Tests cover success, invalid input, malformed data, and failure paths.
- [ ] Resource limits are enforced before large allocations.
- [ ] No plaintext, private keys, CEKs, or ephemeral secrets are logged or serialized.
- [ ] Secret cleanup is performed on a best-effort basis.
- [ ] Browser-compatible core code has no Node-only imports.
- [ ] Documentation and examples match the implementation.

## Protocol and cryptography review

Complete this section for any wire-format, protocol, or cryptographic change.

- [ ] Protocol version and schema impact are documented.
- [ ] Algorithm identifiers come from the appropriate authority.
- [ ] No silent algorithm or protocol fallback is introduced.
- [ ] AAD and transcript inputs are specified byte-for-byte.
- [ ] Canonical encoding and field validation are tested.
- [ ] Known-answer or conformance vectors are added or updated.
- [ ] Recipient binding and key lifecycle effects are reviewed.
- [ ] Security limitations and assumptions are documented.
- [ ] Independent review is requested where the change affects cryptographic security.

## Compatibility

- [ ] V1/V2 behavior is unchanged or the version impact is documented.
- [ ] Legacy V3 behavior remains isolated and read-only.
- [ ] Existing scanner-string and .mjkmsg handling is covered where applicable.
- [ ] Any breaking public API change has a migration note.
- [ ] Historical fixtures are provenance-backed; no fixture was fabricated by changing a version field.

## Validation

- [ ] Typecheck
- [ ] Build
- [ ] Unit tests
- [ ] Integration tests
- [ ] CLI tests, if applicable
- [ ] Compatibility tests, if applicable
- [ ] Package dry-run / release check, if applicable

**Commands and results:**

<!-- Record exact commands and relevant output. Do not claim a check passed if it was not run. -->

## Documentation

- [ ] README / API reference updated.
- [ ] MJKMSG specification updated if wire behavior changed.
- [ ] MASTERPLAN.md and IMPLEMENTATION_CHECKLIST.md updated.
- [ ] Compatibility and security documentation updated where needed.

## Risks and follow-up

<!-- List unresolved questions, assumptions, risks, or follow-up PRs. -->
