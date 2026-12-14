# Majik Envelope Security Review

**Status:** Initial threat model and review checklist  
**V1 status:** Wire profile frozen for implementation; wire-layer checks are being validated. Not independently reviewed or production-approved.

This document records the security properties, assumptions, known limitations, and review work required before MJKMSG V1 can be described as production-ready.

## 1. Assets

- Plaintext message bytes and content metadata.
- Recipient private KEM keys.
- KEM shared secrets.
- Content-encryption keys (CEKs).
- Derived recipient wrapping keys.
- Sender and recipient identity metadata.
- Envelope ciphertext and recipient distribution metadata.

## 2. Adversaries and trust boundaries

Assume an attacker may:

- Read, copy, delay, replay, reorder, or modify an envelope.
- Supply malformed CBOR, excessive lengths, duplicate recipients, unknown algorithms, and decompression bombs.
- Replace sender or recipient metadata.
- Submit a valid-length but invalid KEM encapsulation.
- Attempt to make a recipient process an envelope for the wrong identity or suite.
- Observe envelope sizes, timing, recipient metadata, and scanner strings.

The recipient endpoint, runtime, key store, and user device are trusted for the purpose of the cryptographic protocol. Endpoint compromise can expose plaintext and private keys and is outside the protection of envelope encryption.

## 3. Required security properties

- Confidentiality of encrypted content against parties without an authorized recipient secret key.
- AEAD authentication of ciphertext and its associated metadata.
- Independent, authenticated wrapping of the CEK for each recipient.
- Binding of recipient identity, KEM algorithm, KEM key fingerprint, encapsulation, suite, and envelope context.
- Strict version and algorithm dispatch with no fallback.
- Strict canonical serialization and bounded parsing.
- No plaintext release before content AEAD authentication succeeds.
- Best-effort cleanup of ephemeral key material.
- No plaintext or secret key material in serialized envelopes, logs, or error messages.

## 4. Known limitations

### Sender authentication

A sender fingerprint or public key stored in envelope metadata is only a claim. It is not proof of who created the message. Sender authentication requires a separately specified signing operation and verification policy.

### Replay prevention

MJKMSG encryption does not, by itself, stop an application or server from delivering the same valid envelope more than once. Replay policy belongs to the messaging application or a separately specified protocol feature.

### Forward secrecy

Encrypting to a recipient's long-term KEM public key does not provide forward secrecy against later compromise of that recipient's corresponding long-term secret key. Key rotation and recipient-key lifecycle policy are external dependencies unless a future protocol explicitly adds ephemeral recipient key agreements.

### Recipient-list privacy

Shared distribution exposes the recipient list to readers of the shared envelope. Per-recipient distribution isolates each output to one recipient and does not reveal the other outputs' recipients through the envelope.

### Length and traffic analysis

Encryption does not hide ciphertext length, timing, delivery patterns, or scanner/file transport metadata. Compression can reveal information through output lengths when attacker-controlled and secret content are compressed together. For this reason compression is disabled by default.

### Endpoint compromise

Once plaintext is returned to the application, its security depends on application memory handling, operating-system protections, screen capture, logging, backups, and device integrity.

## 5. Cryptographic review requirements

Before V1 writer enablement, review:

- KEM handler contract and implicit-rejection behavior.
- KEM shared-secret use exclusively as HKDF input key material.
- HKDF salt, info framing, and domain separation.
- CEK generation and independent nonce generation.
- AEAD nonce uniqueness requirements and tag validation.
- Recipient-wrapper AAD and content AAD byte-for-byte definitions.
- Whether all security-relevant metadata is authenticated.
- KEM public-key fingerprint construction and algorithm binding.
- Recipient ordering and duplicate rejection.
- CBOR deterministic profile and parser resource limits.
- Compression ordering, output bounds, and side-channel implications.
- Error behavior and plaintext-release boundaries.
- Secret lifecycle and best-effort zeroization.
- Cross-implementation conformance and malformed-input handling.

## 6. Implementation hardening checklist

- Reject wrong key, nonce, tag, encapsulation, and ciphertext sizes.
- Reject unknown suite, KEM, AEAD, KDF, hash, and compression identifiers.
- Reject malformed/non-canonical CBOR and duplicate map keys.
- Reject duplicate recipient identity fingerprints.
- Enforce recipient, metadata, plaintext, and content limits before allocation.
- Enforce decompression output and ratio limits.
- Authenticate wrapper metadata before accepting a CEK.
- Authenticate content metadata before releasing plaintext.
- Never fall back to a different protocol version or algorithm on failure.
- Clear CEKs, shared secrets, and derived keys in finally blocks where practical.
- Ensure logs and errors do not include plaintext or secret material.
- Use independent security review before production claims.

## 7. Current implementation boundary

The V1 wire layer implements deterministic-CBOR encoding/decoding, closed-schema validation, suite and primitive-size checks, KEM public-key fingerprints, and domain-separated KDF/AAD transcript encodings.

It does not yet implement the complete encryption/decryption writer, recipient-key normalization, or the public facade. Those belong to subsequent implementation stages. Passing wire-layer tests is not evidence of end-to-end cryptographic security and does not constitute an independent security review.

## 8. Release language

Do not claim that the protocol is quantum-proof, unbreakable, forward-secret, sender-authenticated, or replay-proof unless a specific, independently reviewed mechanism supports that claim.

ML-KEM-768 is the initial standardized post-quantum KEM choice. Security claims must also account for the symmetric encryption, KDF, implementation, key storage, protocol transcript, endpoint, and operational threat model.
