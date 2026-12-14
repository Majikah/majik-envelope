# Majik Envelope Security

**Package release:** 1.0.0  
**Current writer:** MJKMSG V1  
**Legacy reader:** MJKMSG V3 (read-only)  
**Security review status:** The protocol implementation and automated checks are not an independent cryptographic audit. Do not claim production-readiness until an independent review has been completed.

This document describes the format's intended properties, trust boundaries, current limitations, and operational requirements. It is not a security certification.

## 1. Security model and assets

MJKMSG protects bounded message bytes for one or more recipients. Sensitive assets include plaintext content, recipient private KEM keys, recipient static X25519 private keys, KEM and X25519 shared secrets, ephemeral X25519 private keys, content-encryption keys (CEKs), derived wrapping keys, and application identity metadata.

Assume an attacker may read, copy, delay, replay, reorder, or modify envelopes; submit malformed CBOR or excessive lengths; supply duplicate recipients or unknown algorithms; replace sender metadata; submit invalid KEM encapsulations; and observe ciphertext lengths, timing, delivery patterns, and recipient metadata.

The protocol does not protect plaintext after a recipient application has decrypted it. Endpoint, operating-system, key-store, backup, logging, and application security remain critical.

## 2. MJKMSG V1 cryptographic profile

The built-in V1 profiles combine one of ML-KEM-512, ML-KEM-768, or ML-KEM-1024 with X25519 key agreement. ML-KEM-768 is the default; ML-KEM-512 and ML-KEM-1024 require the optional keypair to exist in each recipient's Majik Key account.

Each profile uses:

- the selected FIPS 203 ML-KEM parameter set for post-quantum encapsulation;
- X25519 using a fresh ephemeral sender key and the recipient's static X25519 public key;
- HKDF-SHA-256 over the ordered concatenation of the 32-byte ML-KEM shared secret and 32-byte X25519 shared secret;
- AES-256-GCM for recipient CEK wrappers and message content;
- SHA-256 for KEM public-key fingerprinting;
- restricted deterministic CBOR for canonical envelope encoding;
- optional Zstandard compression, disabled unless explicitly requested.

AES-256-GCM and X25519 are fixed across the built-in V1 profiles. The KEM is selected by the immutable suite ID and may be chosen from the three supported profiles. The suite registry is authoritative. An available primitive does not automatically become an authorized writer suite. Unknown suites, handlers, algorithms, protocol versions, and schema versions fail closed. No algorithm substitution or downgrade is attempted.

Each recipient receives a fresh X25519 ephemeral public key and a separately derived CEK-wrapping key. Recipient and content AEAD operations authenticate domain-separated transcript data containing both key-establishment components. The content is not released until authentication succeeds.

## 3. Identity and key ownership boundary

The V1 core accepts normalized identity strings, raw selected-KEM public/private key bytes, and raw X25519 public/private key bytes. It validates their structure and binds the identity values, KEM public-key fingerprint, recipient static X25519 public key, and ephemeral X25519 public key into the protocol transcripts.

The core does not independently prove that an identity fingerprint or public identity belongs to the supplied KEM keypair or to a real-world person. The integrating application MUST resolve recipient data from a trusted identity/account source and ensure that the identity fields and KEM key material belong to the same account.

For Majik Key integration, obtain the public identity, selected KEM key, and X25519 key from the same validated account. Obtain private KEM and X25519 material only after the account has been unlocked. ML-KEM-512 and ML-KEM-1024 are optional keypairs; verify their presence before encryption. Do not mix identity data or key material from different accounts.

Sender metadata is a claim included in the envelope. It is not a signature, a proof of authorship, or a trusted certificate.

## 4. Authentication and serialization

A successful V1 decrypt authenticates the selected recipient wrapper and the content ciphertext under AES-256-GCM. The wrapper transcript binds the selected ML-KEM profile and both static/ephemeral X25519 public keys. A successful V3 decrypt authenticates its legacy AES-GCM content under the legacy reader.

Parsing, deterministic-CBOR validation, inspect(), and CLI validate/inspect are structural operations. They do not prove ciphertext authenticity. Applications must not equate a well-formed envelope with an authenticated message.

The canonical native V1 representation is deterministic-CBOR bytes. The scanner string is a prefix plus standard padded Base64 of those exact bytes. Strict parsing rejects malformed Base64, malformed CBOR, wrong schema types, duplicate or unordered recipient structures, unknown suites, invalid sizes, and trailing bytes.

V1 and V3 are kept separate. A selected parser's failure is final; the implementation never retries malformed V1 as V3 or vice versa.

## 5. Known limitations

### Sender authentication

Sender identity metadata is not signed. MJKMSG V1 does not provide sender authentication. Use a separately specified and verified signature workflow when message authorship must be established.

### Replay protection

The envelope format does not provide replay prevention. Applications must implement delivery identifiers, expiry, replay caches, or other application-level controls where required.

### Forward secrecy

Each envelope uses a fresh ephemeral X25519 sender key, but the resulting shared secret is combined with a static recipient X25519 key and the recipient's long-term ML-KEM key. Decryption therefore still relies on long-term recipient private keys; later compromise of the corresponding key material can expose recorded envelopes. This is not full forward secrecy. Recipient key rotation and lifecycle policy remain application responsibilities.

### Recipient privacy

Shared distribution exposes the recipient list to readers of the envelope. Per-recipient distribution creates independent one-recipient envelopes and does not disclose other recipients through each individual envelope.

### Length and traffic analysis

MJKMSG does not hide ciphertext length, message timing, delivery patterns, or scanner/file transport metadata. These can reveal information even when content encryption is sound.

### Compression side channels

Compression can leak information through output lengths when attacker-controlled and secret data are compressed together. Compression is disabled by default and should be enabled only after assessing the application's content and trust model. The writer retains compression only when it reduces the payload size.

### Endpoint compromise

A compromised endpoint can expose decrypted plaintext, private keys, or passphrases. Envelope encryption does not protect a recipient device after plaintext is returned to the application.

## 6. Resource bounds and parser safety

V1 imposes hard limits, including 128 recipients, 64 MiB plaintext, 1 MiB encoded metadata, 64 MiB compressed content, 64 MiB declared decompressed output, a 68,157,456-byte complete-envelope ceiling, a maximum built-in ML-KEM encapsulation of 1,568 bytes, 32-byte static and ephemeral X25519 public keys, CBOR depth 4, and 4,096 CBOR items. The complete normative table is in MJKMSG_SPEC.md.

Lengths and collection cardinality must be checked before large allocations. Decompression must obey the authenticated expected output length, maximum output size, and configured expansion-ratio limits. Do not bypass these bounds for untrusted input.

## 7. Secret lifecycle

CEKs, KEM shared secrets, X25519 shared secrets, ephemeral X25519 private keys, concatenated hybrid KDF input, KDF intermediates, and derived wrapping keys are cleared in finally blocks where practical. Plaintext buffers returned by decrypt() are owned by the caller and should be cleared after use where practical. CLI operations clear their transient plaintext and derived byte buffers after completion.

JavaScript runtimes, garbage collection, WebAssembly/native libraries, and internal copies prevent a hard guarantee that every copy has been erased. This is best-effort zeroization, not guaranteed memory erasure.

Never log or serialize plaintext, private keys, CEKs, KEM shared secrets, or derived wrapping keys. Error messages should not disclose secret material or dump attacker-controlled payloads.

## 8. CLI operational safety

The Node.js CLI applies bounded regular-file reads, rejects oversized input before reading the whole file, writes output atomically, and refuses to replace existing files unless --overwrite is supplied. On POSIX systems, newly created output files and directories use restrictive permissions; on Windows, access depends on inherited filesystem ACLs.

Passphrases are accepted only through --passphrase-stdin, the MAJIK_ENVELOPE_PASSPHRASE environment variable, or a hidden interactive terminal prompt. When --passphrase-stdin is selected it takes precedence; otherwise the environment variable is used before prompting. They are never accepted as command-line arguments. Avoid exposing secrets in process listings, shell history, logs, or CI output.

CLI inspect and validate commands report structural validity only. They do not authenticate ciphertext.

## 9. Release and audit requirements

Before representing MJKMSG V1 as independently reviewed or production-ready, obtain an independent cryptographic review covering at least:

- ML-KEM-512/768/1024 handler semantics, invalid encapsulation behavior, and key-size validation;
- X25519 ephemeral key generation, low-order/all-zero shared-secret rejection, and static/ephemeral public-key binding;
- the fixed-order hybrid shared-secret combiner and transcript domain separation;
- HKDF salt, info framing, and domain separation;
- AEAD nonce generation, associated-data construction, tag handling, and plaintext release;
- deterministic-CBOR canonicalization, closed schema enforcement, and parser bounds;
- shared and per-recipient recipient isolation;
- compression and decompression bounds, including expansion behavior;
- secret lifetime and best-effort cleanup;
- browser and Node runtime boundaries;
- cross-implementation conformance vectors and historical V3 compatibility evidence.

Automated tests, CodeQL, dependency scanning, type checking, and package dry-runs are valuable checks, but none of them is a substitute for a cryptographic audit.

## 10. Security claim guidance

Do not describe Majik Envelope as unbreakable, quantum-proof, forward-secret, sender-authenticated, replay-proof, anonymous, or recipient-private. Prefer precise claims: MJKMSG V1 uses a hybrid ML-KEM-512/768/1024 plus X25519 key-establishment profile (ML-KEM-768 by default) and AES-256-GCM authenticated encryption under immutable suites, with strict parsing and bounded resource limits.

The overall security depends on cryptographic algorithms, implementation correctness, identity binding, key lifecycle, application policy, and endpoint security.


## Final compatibility-reader hardening controls

The historical V3 reader now enforces canonical Base64 and exact primitive lengths for fingerprints, ML-KEM ciphertexts, AES-GCM nonces, wrapped keys, and authentication-tagged ciphertext. V3 group recipient collections are dense, bounded, and duplicate-free. JSON inputs must use plain objects with own enumerable data properties; getters, custom prototypes, sparse arrays, and undeclared payload fields are rejected. The optional historical plaintext cache is ignored. The legacy V3 ciphertext field is capped at 90 MiB including the GCM tag so its Base64-wrapped representation remains within the 128 MiB envelope ceiling. Legacy Zstandard and GZIP decompression are streamed and stop as soon as output would exceed 64 MiB. Legacy JSON compression accepts only plain data objects/arrays, rejects getters, cycles, custom prototypes, sparse arrays, and unsupported JSON values, and enforces a 32-level nesting ceiling, 100,000-node budget, 9 MiB aggregate source-text budget, and 64 MiB serialized output ceiling. Caller-owned plaintext, key, and compression buffers are snapshotted before asynchronous cryptographic work where required.


## Deterministic CBOR and CLI boundary hardening

The public CBOR codec accepts only plain limit objects with own data properties. Callers may tighten, but cannot raise, protocol resource ceilings. Encoding rejects sparse/accessor-backed arrays, custom array prototypes/properties, Map subclasses or expando properties, and SharedArrayBuffer-backed byte strings; decoding snapshots bounded non-shared input before parsing. CLI path length, file-size policies, regular-file inputs, and output byte buffers are bounded before expensive filesystem work.
