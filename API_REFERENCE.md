# Majik Envelope API Reference

**Package:** @majikah/majik-envelope  
**Stable package release:** 1.0.0  
**Protocol writer:** MJKMSG V1  
**Legacy reader:** MJKMSG V3 (read-only)  
**Module format:** ESM with TypeScript declarations

This document describes the supported package-root API. Internal source paths are implementation details and are not a compatibility contract. Use the public package entry point:

~~~ts
import {
  MajikEnvelope,
  MajikEnvelopeV3,
  parseMJKMSG,
  parseMJKMSGString,
} from "@majikah/majik-envelope";
~~~

See [MJKMSG_SPEC.md](./MJKMSG_SPEC.md) for the normative wire format and [SECURITY.md](./SECURITY.md) for trust boundaries and limitations.

## 1. Installation and runtime

~~~bash
npm install @majikah/majik-envelope
~~~

The encryption, parsing, hash, and protocol APIs are browser-compatible and operate on Web Platform byte/text primitives. The command-line executable is Node.js-only and is deliberately separated under the package's CLI entry point. Majik Key is a direct runtime dependency for key identifiers, ML-KEM keypairs, and X25519 key agreement.

Use Node.js 20 or later for the CLI. The package CI currently validates Node.js 20 and 22.

## 2. Core facade: MajikEnvelope

MajikEnvelope is the recommended application API. It creates MJKMSG V1 envelopes and exposes native/scanner serialization without exposing CBOR as the application-level format.

### Encryption

**MajikEnvelope.encrypt(options)**

Creates a shared-mode V1 envelope. The message content is encrypted once, and the content-encryption key is independently wrapped for each recipient.

**MajikEnvelope.encryptShared(options)**

Explicit alias for the default shared-mode operation.

**MajikEnvelope.encryptPerRecipient(options)**

Creates one independent envelope per recipient. Each envelope has its own envelope identifier, CEK, KEM encapsulation, wrapper, content nonce, and ciphertext. The returned list is in canonical identity-fingerprint order rather than necessarily the caller's original input order.

All encryption methods accept the MJKMSGV1EncryptOptions contract described below.

### Decryption

**envelope.decrypt(recipient)**

Authenticates and decrypts the content for the matching recipient using the envelope-selected ML-KEM private key and matching X25519 keypair. It returns a Uint8Array. The caller owns the returned plaintext buffer and should clear it after use when practical.

**envelope.decryptText(recipient)**

Performs authenticated hybrid-key decryption and strict UTF-8 decoding. It rejects envelopes whose authenticated content descriptor does not declare UTF-8. Use decrypt() for arbitrary binary content.

A successful decrypt operation establishes AEAD authentication of the selected recipient wrapper and content. Parsing or inspection alone does not.

### Serialization and parsing

| API | Purpose |
|---|---|
| envelope.toMJKMSG() | Return the canonical native .mjkmsg bytes. |
| MajikEnvelope.fromMJKMSG(bytes) | Parse exactly one MJKMSG V1 native binary envelope. |
| envelope.toMJKMSGString() | Return the scanner prefix plus Base64 of the exact native bytes. |
| MajikEnvelope.fromMJKMSGString(value) | Parse a V1 scanner string. |

The scanner string is a transport wrapper around the same native bytes; it is not a separate serialization format. The public facade intentionally does not expose envelope-level toCBOR() or fromCBOR() methods.

### Read-only properties

| Property | Meaning |
|---|---|
| version | Literal protocol generation 1. |
| protocolVersion | Protocol version 1. |
| schemaVersion | Logical schema version 1. |
| suiteId | Registered V1 cryptographic suite identifier. |
| kemKeyId | KEM identifier selected by the suite. |
| keyAgreementKeyId | Key-agreement identifier selected by the suite (currently `classic:x25519`). |
| distributionMode | shared or per-recipient. |
| recipientCount | Number of recipient records in this envelope. |
| envelopeId | Defensive copy of the 16-byte envelope identifier. |
| data | Deep defensive copy of the validated public envelope data. |

**envelope.inspect()** returns public structural metadata, including recipient identifiers, suite, content descriptor, and encrypted byte count. It always reports authenticated=false because inspection does not perform AEAD verification.

## 3. Encryption input types

### MJKMSGV1RecipientPublicKey

Describes one recipient's public material:

| Field | Type | Meaning |
|---|---|---|
| identityFingerprint | string | Existing Majik Key account fingerprint. |
| identityPublicKey | string | Canonical public identity/address string associated with the account. |
| kemPublicKey | Uint8Array | Raw public key for the KEM selected by the envelope's suite. Every recipient in one envelope uses that same KEM. |
| keyAgreementPublicKey | Uint8Array | The recipient's raw 32-byte X25519 public key. It is combined with a fresh ephemeral X25519 exchange and the KEM secret. |

The higher-level application must ensure the identity strings, selected KEM public key, and X25519 public key belong to the same trusted account. The envelope core binds these values into its transcripts; it does not independently establish real-world identity ownership.

### MJKMSGV1RecipientPrivateKey

Extends MJKMSGV1RecipientPublicKey with:

| Field | Type | Meaning |
|---|---|---|
| kemSecretKey | Uint8Array | Matching private KEM key; must be available only after the account is unlocked. |
| keyAgreementSecretKey | Uint8Array | Matching 32-byte X25519 private key; must be available only after the same account is unlocked. |

Obtain all public and private fields from the same validated Majik Key account. Do not mix identity metadata, a KEM key, or X25519 material from different accounts.

### MJKMSGV1EncryptOptions

| Field | Type | Default / meaning |
|---|---|---|
| recipients | readonly MJKMSGV1RecipientPublicKey[] | Required; 1–128 distinct recipient identities. |
| plaintext | Uint8Array | Required; bounded to the V1 64 MiB plaintext maximum. |
| sender | MJKMSGV1Identity or null | Optional public sender metadata; not a signature. |
| contentType | string | application/octet-stream. |
| contentEncoding | opaque or utf-8 | opaque. |
| compression | false or MJKMSGV1CompressionOptions | false; compression is opt-in. |
| kemKeyId | KeyId | Defaults to `KeyId.ML_KEM_768`. Supports ML-KEM-512, ML-KEM-768, or ML-KEM-1024; the recipient accounts must contain that KEM keypair. |
| suiteId | CryptoSuiteId | Defaults to the approved suite matching `kemKeyId` (or the ML-KEM-768 default). If supplied with `kemKeyId`, both must agree. |
| suites | CryptoSuiteRegistry | Defaults to `MJKMSG_V1_CRYPTO_SUITE_REGISTRY`. Supplies approved suite definitions; it does not dynamically install primitive handlers. |

For UTF-8 text, encode the string using `TextEncoder` and set `contentEncoding` to `utf-8`. For data that the application has already compressed, do not request another compression pass.

### Selecting the V1 KEM profile

The suite is an envelope-wide cryptographic profile, not a collection of independent per-recipient options. Every recipient in one envelope uses the same selected KEM and X25519 key agreement. The default is ML-KEM-768 + X25519.

The stock 1.0.0 package includes three approved V1 profiles:

| KEM profile | Majik Key identifier | KEM public key | KEM secret key | Encapsulation |
|---|---|---:|---:|---:|
| ML-KEM-512 + X25519 | `KeyId.ML_KEM_512` | 800 bytes | 1,632 bytes | 768 bytes |
| ML-KEM-768 + X25519 (default) | `KeyId.ML_KEM_768` | 1,184 bytes | 2,400 bytes | 1,088 bytes |
| ML-KEM-1024 + X25519 | `KeyId.ML_KEM_1024` | 1,568 bytes | 3,168 bytes | 1,568 bytes |

All three profiles use HKDF-SHA-256, AES-256-GCM, and SHA-256. AES-256-GCM is fixed in this release; no per-message AEAD selection is exposed. The X25519 shared secret and selected ML-KEM shared secret are combined as HKDF input key material. A fresh ephemeral X25519 public key and both key-agreement public keys are bound into the authenticated recipient transcripts.

Select a different KEM by setting `kemKeyId`:

~~~ts
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikEnvelope } from "@majikah/majik-envelope";

const recipient = await MajikKey.fromJSON(recipientAccountJson);

// ML-KEM-1024 is optional in Majik Key accounts. Ensure this keypair
// was provisioned when the account was created or added before encrypting.
if (!recipient.hasKey(KeyId.ML_KEM_1024)) {
  throw new Error("Recipient account needs an ML-KEM-1024 keypair.");
}

const envelope = await MajikEnvelope.encrypt({
  recipients: [{
    identityFingerprint: recipient.fingerprint,
    identityPublicKey: recipient.publicKeyBase64,
    kemPublicKey: recipient.getPublicKey(KeyId.ML_KEM_1024),
    keyAgreementPublicKey: recipient.getPublicKey(KeyId.X25519),
  }],
  plaintext,
  kemKeyId: KeyId.ML_KEM_1024,
});
~~~

A new Majik Key account can provision an additional KEM keypair in its create options, for example `keys: [KeyId.ML_KEM_1024]`. Existing accounts can add supported keys with Majik Key's key-management API. The core rejects missing or size-incompatible keys; it never silently falls back to ML-KEM-768.

For decryption, the receiver does not need to select the KEM again. The envelope's registered suite identifies it. Provide the corresponding KEM and X25519 public/private fields from the same unlocked Majik Key account. Unknown or unapproved suite identifiers are rejected.

### MJKMSGV1CompressionOptions

- algorithm: optional registered CompressionAlgorithmId. The V1 Zstandard codec is the built-in option.
- level: optional codec compression level.

Compression is not used unless explicitly requested and is retained only when it makes the content smaller.

### MJKMSGV1DecryptOptions

The low-level V1 decrypt operation accepts an envelope (validated object or native bytes), a matching MJKMSGV1RecipientPrivateKey, and an optional suite registry. Most application code should call the instance method envelope.decrypt() instead.

## 4. MJKMSG V1 wire types and advanced functions

The protocol/v1 exports are available from the package root for advanced tooling and interoperability work. Application code should prefer MajikEnvelope unless it needs direct wire-layer control.

### Logical data types

- **MJKMSGV1Envelope** — validated logical representation of the closed V1 envelope schema.
- **MJKMSGV1Identity** — identity fingerprint and public identity string.
- **MJKMSGV1Recipient** — identity, selected KEM KeyId, KEM public-key fingerprint, KEM encapsulation, static X25519 public key, ephemeral X25519 public key, and CEK wrapper.
- **MJKMSGV1CekWrapper** — wrapping AEAD algorithm, nonce, and wrapped CEK ciphertext.
- **MJKMSGV1ContentDescriptor** — content type, content encoding, and optional compression descriptor.
- **MJKMSGV1EncryptedPayload** — content nonce and ciphertext.
- **MJKMSGV1DistributionMode** — shared or per-recipient.
- **MJKMSGV1ContentEncoding** — opaque or utf-8.
- **MJKMSGV1CompressionDescriptor** — algorithm and expected uncompressed length.

### Wire constants and functions

The advanced wire API exports MJKMSG magic/version/schema constants and resource ceilings, along with:

- **encodeMJKMSGV1Envelope(envelope, options?)** — validate and encode one V1 logical envelope to deterministic-CBOR bytes.
- **decodeMJKMSGV1Envelope(bytes, options?)** — decode exactly one canonical V1 envelope.
- **validateMJKMSGV1Envelope(envelope, options?)** — validate the closed logical V1 structure and suite restrictions.
- **toMJKMSGV1IdentityCBORValue()**, **toMJKMSGV1RecipientCBORValue()**, and **toMJKMSGV1ContentCBORValue()** — convert validated logical records into the corresponding wire-level values.

The V1 encryption layer also exports encryptMJKMSGV1Shared(), encryptMJKMSGV1PerRecipient(), decryptMJKMSGV1(), serializeMJKMSGV1Envelope(), parseMJKMSGV1Envelope(), and encryptMJKMSGV1SharedToMJKMSG(). These are lower-level protocol functions; their direct use requires the same identity-ownership, resource-bound, and secret-lifecycle care as the facade.

## 5. Version dispatch and legacy V3 compatibility

Use the dispatch functions when input may contain current V1 data or historical V3 data.

- **parseMJKMSG(bytes)** — parse native bytes.
- **parseMJKMSGString(value)** — parse a scanner string.
- **parseMJKMSGInput(value)** — parse native bytes, ArrayBuffer, or scanner string.

All return the discriminated ParsedMJKMSG union:

- version 1 contains a MajikEnvelope instance.
- version 3 contains a MajikEnvelopeV3 instance.

Dispatch is fail-closed. A malformed V1 payload is never retried as V3, and a V3 decryption failure never causes the payload to be interpreted as V1.

### MajikEnvelopeV3

MajikEnvelopeV3 is a read-only compatibility adapter. It provides:

- fromMJKMSG(bytes), fromMJKMSGString(value), and fromJSON(value) for historical V3 inputs;
- decrypt(identity) for V3 decryption;
- toMJKMSG() and toMJKMSGString() for byte-preserving serialization;
- inspect() and read-only version, fingerprint, isGroup, and isSingle properties.

It does not expose a V3 encryption API through the package root.

**MajikEnvelopeV3JSON** describes the historical JSON payload shape: version 3, fingerprint, payload, and an optional legacy plaintext property. The reader deliberately ignores that plaintext property. It is an untrusted historical cache field; plaintext must be recovered by decrypting the stored ciphertext.

The legacy types MajikIdentity and MajikRecipient remain exported for V3 decryption and low-level compatibility. New encryption should use the V1 recipient input types.

## 6. Cryptographic primitives and registries

The root API re-exports the built-in handler contracts and immutable registries.

| Area | Main public exports |
|---|---|
| KEM | KEMHandler, KEMHandlerSizes, KEMEncapsulateInput, KEMDecapsulateInput, KEMEncapsulationResult, ML_KEM_512_HANDLER, ML_KEM_768_HANDLER, ML_KEM_1024_HANDLER, KEMHandlerRegistry, KEM_HANDLER_REGISTRY, ML-KEM size constants. |
| AEAD | EncryptionHandler, EncryptionInput, DecryptionInput, EncryptionHandlerSizes, EncryptionAlgorithmId, AES_256_GCM_HANDLER, EncryptionHandlerRegistry, ENCRYPTION_HANDLER_REGISTRY. |
| KDF | KeyDerivationHandler, KeyDerivationInput, KDFAlgorithmId, HKDF_SHA256_HANDLER, KeyDerivationHandlerRegistry, KEY_DERIVATION_HANDLER_REGISTRY. |
| Hash | MajikHash, MajikHashWriter, MajikHashHandler, HashHandler, IncrementalHasher, HashValidator, HashHandlerRegistry, HASH_HANDLER_REGISTRY, HASH_ALGORITHM_ID. |
| Compression | CompressionCodec, CompressionDecompressionOptions, CompressionCodecRegistry, ZSTD_CODEC, COMPRESSION_CODEC_REGISTRY. |
| Suites | CryptoSuiteId, CryptoSuiteV1, CryptoSuiteRegistry, MJKMSG_V1_ML_KEM_512_SUITE, MJKMSG_V1_DEFAULT_SUITE, MJKMSG_V1_ML_KEM_1024_SUITE, MJKMSG_V1_CRYPTO_SUITE_REGISTRY, getMJKMSGV1SuiteForKem(). |

`CryptoSuiteV1` binds `kemKeyId`, `keyAgreementKeyId`, `kdf`, `encryption`, `hash`, and `compressionAlgorithms` into one immutable protocol profile. The stock V1 registry contains the three built-in ML-KEM/X25519 profiles; AES-256-GCM and X25519 are fixed in this release.
| Transcripts | V1 KEM fingerprint, recipient wrap-key info, recipient wrapper AAD, and content AAD encoders. |

Registries are immutable. The built-in V1 suite authorizes only its declared combination; the presence of a primitive in a registry does not authorize arbitrary algorithm negotiation or substitution.

### Current 1.0.0 support boundary

The stock package ships the following handlers and approved V1 profiles:

| Area | Built-in support | Default |
|---|---|---|
| KEM | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | ML-KEM-768 |
| Key agreement | X25519 | X25519 |
| AEAD | AES-256-GCM only | AES-256-GCM |
| KDF | HKDF-SHA-256 | HKDF-SHA-256 |
| Hash | SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512 | SHA-256 |
| Compression | Zstandard | Disabled unless requested |

The KEM registry contains handlers for the three stable ML-KEM parameter sets implemented by the compatible Majik Key release. The X25519 key-agreement component is currently fixed for all built-in profiles. The AEAD registry contains AES-256-GCM only, and the built-in V1 suite profiles all select it.

The selected KEM is declared by `kemKeyId` and encoded into the suite ID. Every recipient in an envelope must provide a public key for that same KEM and an X25519 public key. During decryption the local account must provide both corresponding private keys. ML-KEM-512 and ML-KEM-1024 are optional keys in Majik Key accounts; ML-KEM-768 and X25519 are in the core key set.

Other hash handlers remain available for advanced low-level custom-suite use, but the high-level facade and CLI use the approved built-in profiles. This release does not expose AEAD selection or arbitrary runtime KEM-handler plug-ins. A new KEM beyond the three listed above would require a handler, a reviewed suite profile, and interoperability tests in a maintained package build.

### Using a different built-in hash with the low-level API

A different hash can be selected without adding a new handler because SHA-384, SHA-512, SHA3-256, and SHA3-512 are already present in `HASH_HANDLER_REGISTRY`. The following advanced example creates a distinct suite using SHA-384 while retaining the default ML-KEM-768 + X25519, HKDF-SHA-256, and AES-256-GCM profile.

The high-level `MajikEnvelope` facade and `parseMJKMSG*` dispatch helpers use the package's built-in default suite registry. An application-created registry is not automatically used by those facade/parser methods. Use the low-level encode/decode/encrypt/decrypt functions with the same registry at both ends:

~~~ts
import { KeyId, MajikKey } from "@majikah/majik-key";
import {
  COMPRESSION_CODEC_REGISTRY,
  CryptoSuiteRegistry,
  decodeMJKMSGV1Envelope,
  decryptMJKMSGV1,
  encryptMJKMSGV1SharedToMJKMSG,
  ENCRYPTION_HANDLER_REGISTRY,
  HASH_ALGORITHM_ID,
  HASH_HANDLER_REGISTRY,
  KEM_HANDLER_REGISTRY,
  KEY_DERIVATION_HANDLER_REGISTRY,
  MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
} from "@majikah/majik-envelope";
import type { CryptoSuiteV1 } from "@majikah/majik-envelope";

const defaultSuite = MJKMSG_V1_CRYPTO_SUITE_REGISTRY.require(
  "suite:mjkmsg-v1-ml-kem-768-x25519-hkdf-sha256-aes-256-gcm-sha-256-v1",
);
const sha384Suite: CryptoSuiteV1 = {
  ...defaultSuite,
  id: "suite:mjkmsg-v1-ml-kem-768-x25519-hkdf-sha256-aes-256-gcm-sha-384-v1",
  hash: HASH_ALGORITHM_ID.SHA_384,
};

const suites = new CryptoSuiteRegistry(
  [...MJKMSG_V1_CRYPTO_SUITE_REGISTRY.list(), sha384Suite],
  {
    kems: KEM_HANDLER_REGISTRY,
    encryptions: ENCRYPTION_HANDLER_REGISTRY,
    kdfs: KEY_DERIVATION_HANDLER_REGISTRY,
    hashes: HASH_HANDLER_REGISTRY,
    compressions: COMPRESSION_CODEC_REGISTRY,
  },
);

const recipient = await MajikKey.fromJSON(recipientAccountJson);
const recipientPublic = {
  identityFingerprint: recipient.fingerprint,
  identityPublicKey: recipient.publicKeyBase64,
  kemPublicKey: recipient.getPublicKey(KeyId.ML_KEM_768),
  keyAgreementPublicKey: recipient.getPublicKey(KeyId.X25519),
};

const messageBytes = new TextEncoder().encode("Hello using the SHA-384 suite.");
const encoded = await encryptMJKMSGV1SharedToMJKMSG({
  recipients: [recipientPublic],
  plaintext: messageBytes,
  suiteId: sha384Suite.id,
  suites,
});

await recipient.unlock(passphrase);
try {
  const logicalEnvelope = decodeMJKMSGV1Envelope(encoded, { suites });
  const plaintext = await decryptMJKMSGV1({
    envelope: logicalEnvelope,
    recipient: {
      ...recipientPublic,
      kemSecretKey: recipient.getPrivateKey(KeyId.ML_KEM_768),
      keyAgreementSecretKey: recipient.getPrivateKey(KeyId.X25519),
    },
    suites,
  });
  plaintext.fill(0);
} finally {
  recipient.lock();
  messageBytes.fill(0);
  encoded.fill(0);
}

~~~

The same registry and suite definition must be used for encryption, decoding/validation, and decryption. The stock high-level facade/parser uses only the built-in suite registry; an application-created hash suite is an advanced low-level workflow. AES-256-GCM remains fixed in the stock encryption registry.
### MajikHash

MajikHash is an immutable digest value object. It supports one-shot and incremental hashing, defensive byte access, algorithm-aware equality, and explicit serialization.

Important methods include digest(), createWriter(), algorithms(), fromBytes(), fromHex(), fromBase64(), fromJSON(), fromCBOR(), toBytes(), toHex(), toBase64(), toJSON(), toJSONHex(), toJSONBase64(), toCBOR(), and equals().

The hash object's toCBOR()/fromCBOR() helpers are hash-value serialization helpers; they are not envelope serializers. Envelope serialization is named toMJKMSG()/fromMJKMSG().

Legacy string-hash helpers are deprecated. Prefer MajikHash for new code.

## 7. Errors and deprecated compatibility surface

- **MajikEnvelopeError** is the primary error for V1 parsing, validation, cryptographic operations, and facade calls. Its optional cause retains the underlying failure.
- **MessageEnvelope** and **MessageEnvelopeError** are deprecated legacy binary-wrapper APIs. Prefer parseMJKMSG()/parseMJKMSGString() and the version-specific envelope objects.
- **EnvelopeErrorCode** remains for the deprecated wrapper's stable error categories.

## 8. Complete examples

### Encrypt and decrypt UTF-8 text with Majik Key

~~~ts
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikEnvelope } from "@majikah/majik-envelope";

const recipient = await MajikKey.fromJSON(recipientAccountJson);

const envelope = await MajikEnvelope.encrypt({
  recipients: [{
    identityFingerprint: recipient.fingerprint,
    identityPublicKey: recipient.publicKeyBase64,
    kemPublicKey: recipient.getPublicKey(KeyId.ML_KEM_768),
    keyAgreementPublicKey: recipient.getPublicKey(KeyId.X25519),
  }],
  plaintext: new TextEncoder().encode("Hello from MJKMSG V1."),
  // Optional; ML-KEM-768 is the default.
  kemKeyId: KeyId.ML_KEM_768,
  contentType: "text/plain",
  contentEncoding: "utf-8",
});

await recipient.unlock(passphrase);
try {
  const plaintext = await envelope.decryptText({
    identityFingerprint: recipient.fingerprint,
    identityPublicKey: recipient.publicKeyBase64,
    kemPublicKey: recipient.getPublicKey(KeyId.ML_KEM_768),
    kemSecretKey: recipient.getPrivateKey(KeyId.ML_KEM_768),
    keyAgreementPublicKey: recipient.getPublicKey(KeyId.X25519),
    keyAgreementSecretKey: recipient.getPrivateKey(KeyId.X25519),
  });
  console.log(plaintext);
} finally {
  recipient.lock();
}

const nativeBytes = envelope.toMJKMSG();
const scannerValue = envelope.toMJKMSGString();
~~~

### Parse input that may be V1 or historical V3

~~~ts
import { parseMJKMSGInput } from "@majikah/majik-envelope";

const parsed = parseMJKMSGInput(inputBytesOrScannerText);
if (parsed.version === 1) {
  // Use the V1 MajikEnvelope API.
} else {
  // Use the read-only MajikEnvelopeV3 API for historical messages.
}
~~~

## 9. API policy

- The package root is the supported import surface.
- MJKMSG V1 is the only writer exposed as the current format.
- V3 is read-only compatibility code.
- No automatic protocol fallback or downgrade is performed.
- No plaintext or private/derived secret material is serialized into an envelope.
- Sender metadata is not a signature or proof of authorship.
- See SECURITY.md before designing trust, replay, key lifecycle, or deployment policy.
