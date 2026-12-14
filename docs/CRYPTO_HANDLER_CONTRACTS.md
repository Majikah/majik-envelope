# Cryptographic Handler Contracts and Architecture

**Status:** Design contract for the Majik Envelope modernization  
**Reference:** [Majik File cryptographic contracts](https://github.com/Majikah/majik-file/blob/main/docs/CRYPTO_HANDLER_CONTRACTS.md)

## 1. Contract boundaries

| Concern | Contract | Identifier authority |
|---|---|---|
| Key encapsulation | KEMHandler | Majik Key KeyId / KEY_ALGORITHMS |
| Authenticated encryption | EncryptionHandler | Majik Envelope AEAD namespace |
| Key derivation | KeyDerivationHandler | Majik Envelope KDF namespace |
| Content and transcript hashing | HashHandler / MajikHash | Majik Envelope's independent hash registry |
| Compression | CompressionCodec | Majik Envelope compression registry |
| Algorithm combination | CryptoSuiteV1 | MJKMSG V1 suite registry |
| Wire parsing and encryption | ProtocolHandler | MJKMSG protocol version |

Handlers are stateless adapters. They receive caller-owned input bytes per operation and must not retain private keys, CEKs, shared secrets, or derived wrapping keys on handler instances.

A handler being registered means the implementation is available. It does not mean a protocol writer is authorized to use it. New writers must use an explicitly approved version-scoped suite.

## 2. KEMHandler

The KEM contract exposes:

- permanent Majik Key KeyId;
- name, standard, maturity status, and implementation sizes;
- encapsulate(publicKey) returning encapsulation and sharedSecret;
- decapsulate(encapsulation, secretKey) returning sharedSecret.

The sizes contract declares public-key, secret-key, encapsulation, and shared-secret byte-length constraints. Protocol code must never assume every KEM has a 32-byte shared-secret output.

A KEM handler may be registered only when Majik Key recognizes the identifier, its purpose is kem, it is implemented, and its maturity status is allowed. Signature-purpose, key-agreement-purpose, reserved, unsupported, or unimplemented identifiers must not be accepted as KEMs.

The first adapter is ML-KEM-768 and must call Majik Key's exported ML-KEM primitives. The envelope package must not create a duplicate ML-KEM implementation.

Some KEMs use implicit rejection: a correctly sized but invalid encapsulation may produce a pseudorandom shared secret instead of throwing. Authentication of the derived CEK wrapper and content must detect this before plaintext release.

## 3. EncryptionHandler

The AEAD contract declares:

- stable namespaced identifier;
- name and standard;
- key, nonce, and tag lengths;
- encrypt(key, nonce, plaintext, associatedData);
- decrypt(key, nonce, ciphertext, associatedData), returning null or a defined authentication error on authentication failure.

AAD is mandatory. When a protocol context is logically empty, it must pass an explicit empty byte array rather than omit the parameter.

Ciphertext includes the primitive's complete authentication tag. A decrypt operation must never return unauthenticated plaintext. The initial implementation is AES-256-GCM with a 32-byte key, 12-byte nonce, and 16-byte authentication tag.

Each operation must validate inputs and avoid retaining caller keys. Primitive state should be cleaned up where the implementation supports it.

## 4. KeyDerivationHandler

The KDF contract exposes a namespaced identifier and a derive operation with:

- input key material;
- salt;
- info/context;
- requested output length.

The initial implementation is HKDF-SHA-256 (RFC 5869). KEM shared-secret bytes are input key material and are never used directly as an AEAD key.

The protocol constructs structured, domain-separated info contexts for recipient wrapping. Output lengths must be validated against the KDF's supported limits. Temporary PRKs and other intermediate key material should be cleared on a best-effort basis.

## 5. Hash subsystem

Majik Envelope implements its own hash subsystem rather than importing Majik Signature.

Adapt the applicable contracts and behavior:

- IncrementalHasher;
- HashHandler;
- MajikHashHandler;
- HashHandlerRegistry;
- HashValidator;
- immutable MajikHash value object.

Initial registry entries:

| Identifier | Algorithm | Digest bytes |
|---|---|---:|
| hash:sha-256 | SHA-256 | 32 |
| hash:sha-384 | SHA-384 | 48 |
| hash:sha-512 | SHA-512 | 64 |
| hash:sha3-256 | SHA3-256 | 32 |
| hash:sha3-512 | SHA3-512 | 64 |

The implementation uses @noble/hashes. Internal storage is raw bytes. JSON and canonical human-readable forms use lowercase hexadecimal. CBOR uses native byte strings. Base64 is an explicit interoperability representation, not the canonical JSON form.

MajikHash must validate algorithm identifiers and digest lengths, make defensive copies, prevent mutation through exposed buffers, and support one-shot and incremental hashing. Registry entries are immutable and duplicate identifiers are rejected.

## 6. CompressionCodec

The compression contract exposes a stable namespaced identifier, name, asynchronous or synchronous compression, and bounded decompression.

The initial codec is `compression:zstd`, backed by `@structured-world/structured-zstd` 0.4.4. It is independent of the isolated V3 compressor. Compression is not enabled by default; callers opt in, and the V1 writer must retain the uncompressed representation when the compressed result is not smaller.

The decompression contract requires the authenticated `expectedOutputBytes` from the V1 content descriptor. It also accepts `maxInputBytes`, `maxOutputBytes`, and an optional `maxExpansionRatio`. The Zstandard adapter caps compressed and uncompressed input at 64 MiB, allocates only the declared output length, feeds the decoder bounded compressed chunks, verifies the Zstandard frame checksum, and rejects output overrun, underrun, malformed frames, and truncated frames. The output-length metadata is authenticated by the envelope AEAD before decompression is attempted.

The codec registry validates namespaced IDs, unique registrations, and the required compression/decompression operations. It does not enable compression by itself.

## 7. CryptoSuiteV1

CryptoSuiteV1 is a reviewed, immutable combination of:

- protocol version 1;
- Majik Key KEM KeyId;
- KDF identifier;
- AEAD identifier;
- hash identifier;
- explicitly permitted compression codec identifiers.

The suite registry validates each dependency against its corresponding handler registry, rejects duplicate suite IDs, duplicate compression entries, unavailable algorithms, and any protocol version other than V1. An empty compression allow-list means the suite does not permit compression. Registering Zstandard as an available codec does not mean every suite or message must use it.

The initial suite is `suite:mjkmsg-v1-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-v1`: ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM + SHA-256, with Zstandard permitted as an optional codec. The writer still leaves compression off by default.

A decoder must fail closed if the suite is unknown or any required handler is unavailable. It must never substitute an algorithm based on key size, ciphertext length, or a failed decrypt attempt.

## 8. Immutable registries

Use the same general design principle as Majik File:

- private backing Map;
- unique identifier validation;
- get(), has(), and immutable list() methods;
- frozen registry instance;
- no public mutation methods.

Registry constructors validate handler shape and metadata before accepting entries. Custom registries may be supplied to tests or controlled application contexts only where the public API explicitly supports them; untrusted envelope data must never register code or handlers.

## 9. Secret lifecycle

CEKs, KEM shared secrets, KDF intermediates, and derived wrapping keys are sensitive ephemeral values. Clean them in finally blocks as soon as practical and avoid unnecessary copies.

JavaScript engines, native/WASM libraries, garbage collection, and runtime copies prevent a hard guarantee that all secret material has been erased. Documentation must describe cleanup as best-effort zeroization and must not promise guaranteed memory erasure.

## 10. Dependency boundaries

Required architectural direction:

- @majikah/majik-key is a runtime dependency for KeyId, algorithm metadata, and KEM primitives.
- @noble/hashes backs the independent hash subsystem and any approved supporting digest operations.
- No runtime import or dependency on @majikah/majik-signature.
- No hard dependency on Majik Contact in the cryptographic core. Normalize contact/key data at the integration boundary.
- Node.js filesystem, readline, and process APIs remain confined to src/cli and src/cli-core.
