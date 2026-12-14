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

The encryption, parsing, hash, and protocol APIs are browser-compatible and operate on Web Platform byte/text primitives. The command-line executable is Node.js-only and is deliberately separated under the package's CLI entry point. Majik Key is a direct runtime dependency for key identifiers and ML-KEM primitives.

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

Authenticates and decrypts the content for the matching recipient, returning a Uint8Array. The caller owns the returned plaintext buffer and should clear it after use when practical.

**envelope.decryptText(recipient)**

Performs authenticated decryption and strict UTF-8 decoding. It rejects envelopes whose authenticated content descriptor does not declare UTF-8. Use decrypt() for arbitrary binary content.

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

The higher-level application must ensure the identity strings and KEM public key belong to the same trusted account. The envelope core binds these values into its transcripts; it does not independently establish real-world identity ownership.

### MJKMSGV1RecipientPrivateKey

Extends MJKMSGV1RecipientPublicKey with:

| Field | Type | Meaning |
|---|---|---|
| kemSecretKey | Uint8Array | Matching private KEM key; must be available only after the account is unlocked. |

Obtain the public and private fields from the same validated Majik Key account. Do not mix public identity metadata from one account with secret key material from another.

### MJKMSGV1EncryptOptions

| Field | Type | Default / meaning |
|---|---|---|
| recipients | readonly MJKMSGV1RecipientPublicKey[] | Required; 1–128 distinct recipient identities. |
| plaintext | Uint8Array | Required; bounded to the V1 64 MiB plaintext maximum. |
| sender | MJKMSGV1Identity or null | Optional public sender metadata; not a signature. |
| contentType | string | application/octet-stream. |
| contentEncoding | opaque or utf-8 | opaque. |
| compression | false or MJKMSGV1CompressionOptions | false; compression is opt-in. |
| suiteId | CryptoSuiteId | Defaults to \`MJKMSG_V1_DEFAULT_SUITE.id\`. Must identify a suite in the resolved registry. |
| suites | CryptoSuiteRegistry | Defaults to \`MJKMSG_V1_CRYPTO_SUITE_REGISTRY\`. Supplies approved suite definitions; it does not dynamically install primitive handlers. |

For UTF-8 text, encode the string using \`TextEncoder\` and set \`contentEncoding\` to \`utf-8\`. For data that the application has already compressed, do not request another compression pass.

### Selecting the V1 suite

The suite is an envelope-wide cryptographic profile, not a collection of independent per-recipient options. The \`suiteId\` is serialized into the envelope and participates in the authenticated protocol context. Every recipient must use key material compatible with the KEM named by that suite.

In the stock 1.0.0 package, \`MJKMSG_V1_CRYPTO_SUITE_REGISTRY\` contains only \`MJKMSG_V1_DEFAULT_SUITE\`:

| Component | Current built-in implementation |
|---|---|
| KEM | \`KeyId.ML_KEM_768\` |
| KDF | HKDF-SHA-256 |
| AEAD | AES-256-GCM |
| Hash | SHA-256 |
| Compression | Zstandard, optional |

You can make the default explicit, although omitting both fields has the same effect:

~~~ts
import {
  MajikEnvelope,
  MJKMSG_V1_DEFAULT_SUITE,
  MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
} from "@majikah/majik-envelope";

const envelope = await MajikEnvelope.encrypt({
  recipients,
  plaintext,
  suiteId: MJKMSG_V1_DEFAULT_SUITE.id,
  suites: MJKMSG_V1_CRYPTO_SUITE_REGISTRY,
});
~~~

This example selects the shipped profile; it does not switch to another KEM or AEAD. Use the custom-suite workflow in Section 6 when maintaining a build with additional handlers.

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
- **MJKMSGV1Recipient** — identity, KEM KeyId, KEM public-key fingerprint, encapsulation, and CEK wrapper.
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
| KEM | KEMHandler, KEMHandlerSizes, KEMEncapsulateInput, KEMDecapsulateInput, KEMEncapsulationResult, ML_KEM_768_HANDLER, KEMHandlerRegistry, KEM_HANDLER_REGISTRY, ML-KEM-768 size constants. |
| AEAD | EncryptionHandler, EncryptionInput, DecryptionInput, EncryptionHandlerSizes, EncryptionAlgorithmId, AES_256_GCM_HANDLER, EncryptionHandlerRegistry, ENCRYPTION_HANDLER_REGISTRY. |
| KDF | KeyDerivationHandler, KeyDerivationInput, KDFAlgorithmId, HKDF_SHA256_HANDLER, KeyDerivationHandlerRegistry, KEY_DERIVATION_HANDLER_REGISTRY. |
| Hash | MajikHash, MajikHashWriter, MajikHashHandler, HashHandler, IncrementalHasher, HashValidator, HashHandlerRegistry, HASH_HANDLER_REGISTRY, HASH_ALGORITHM_ID. |
| Compression | CompressionCodec, CompressionDecompressionOptions, CompressionCodecRegistry, ZSTD_CODEC, COMPRESSION_CODEC_REGISTRY. |
| Suites | CryptoSuiteId, CryptoSuiteV1, CryptoSuiteRegistry, MJKMSG_V1_DEFAULT_SUITE, MJKMSG_V1_CRYPTO_SUITE_REGISTRY. |
| Transcripts | V1 KEM fingerprint, recipient wrap-key info, recipient wrapper AAD, and content AAD encoders. |

Registries are immutable. The built-in V1 suite authorizes only its declared combination; the presence of a primitive in a registry does not authorize arbitrary algorithm negotiation or substitution.

### Current 1.0.0 support boundary

The published package currently ships one V1 suite and one handler in each of the KEM, AEAD, KDF, and hash registries:

| Registry | Built-in handler |
|---|---|
| KEM | ML-KEM-768 (\`KeyId.ML_KEM_768\`) |
| AEAD | AES-256-GCM |
| KDF | HKDF-SHA-256 |
| Hash | SHA-256 |
| Compression | Zstandard |

The existence of \`suiteId\`, \`suites\`, \`CryptoSuiteRegistry\`, and public handler interfaces provides the suite/profile model. It does **not** mean the stock npm package accepts arbitrary handler objects at runtime. The V1 implementation resolves primitive implementations from the package's exported immutable primitive registries. Constructing an application-level \`CryptoSuiteRegistry\` with an algorithm that is absent from those registries will not make that algorithm usable.

### Adding a different AEAD or KEM in a maintained build

A different AEAD or KEM is a new protocol profile. It is not selected by passing an algorithm name to \`MajikEnvelope.encrypt()\`.

1. **Implement the primitive handler.** An AEAD must satisfy \`EncryptionHandler\`; a KEM must satisfy \`KEMHandler\`. A KEM identifier must be a real, implemented KEM \`KeyId\` known to the compatible \`@majikah/majik-key\` version. The KEM registry checks Majik Key's purpose, implementation status, maturity status, declared key/encapsulation/shared-secret sizes, and operation functions.
2. **Include the handler in the package's primitive registry.** Add it to the construction of the relevant immutable registry (for example, \`KEM_HANDLER_REGISTRY\` or \`ENCRYPTION_HANDLER_REGISTRY\`) in a maintained package build. Do the same for any new KDF or hash handler. Merely creating a separate registry in application code is insufficient because V1 resolves these handlers from the package's exported primitive registries.
3. **Define a new suite ID.** Build a \`CryptoSuiteV1\` that names the exact KEM, KDF, AEAD, hash, and permitted compression identifiers. Use a new, stable, \`suite:\` identifier; never reuse the existing suite ID for a different algorithm tuple.
4. **Register the suite.** Construct a \`CryptoSuiteRegistry\` using the package's primitive registries as dependencies and include the new suite. Pass that registry and its suite ID to encryption, parsing/validation, and decryption.
5. **Provision matching recipient keys.** For a different KEM, each recipient account must contain a keypair for the new Majik Key KEM \`KeyId\`. Supply the public key at encryption and the matching public and private key bytes at decryption. Do not relabel ML-KEM-768 bytes as another algorithm's key.
6. **Test interoperability and security.** Validate key sizes, encapsulation/decapsulation, transcript and AAD binding, deterministic wire encoding, wrong-key behavior, tampering, and cross-implementation decryption before distributing the new suite.

The following is the application-side shape after the custom handlers have already been compiled into the package registries. Replace the \`YOUR_*\` placeholders with identifiers exported by that custom build:

~~~ts
import { MajikKey } from "@majikah/majik-key";
import {
  MajikEnvelope,
  CryptoSuiteRegistry,
  MJKMSG_V1_DEFAULT_SUITE,
  KEM_HANDLER_REGISTRY,
  ENCRYPTION_HANDLER_REGISTRY,
  KEY_DERIVATION_HANDLER_REGISTRY,
  HASH_HANDLER_REGISTRY,
  COMPRESSION_CODEC_REGISTRY,
} from "@majikah/majik-envelope";
import type { CryptoSuiteV1 } from "@majikah/majik-envelope";

// These identifiers and their handler implementations must exist in your
// maintained package build before this application code can use them.
const customSuite: CryptoSuiteV1 = {
  id: "suite:example-custom-kem-hkdf-custom-aead-sha-256-v1",
  protocolVersion: 1,
  kemKeyId: YOUR_MAJIK_KEY_KEM_KEY_ID,
  kdf: YOUR_REGISTERED_KDF_ID,
  encryption: YOUR_REGISTERED_AEAD_ID,
  hash: YOUR_REGISTERED_HASH_ID,
  compressionAlgorithms: [],
};

const suites = new CryptoSuiteRegistry(
  [MJKMSG_V1_DEFAULT_SUITE, customSuite],
  {
    kems: KEM_HANDLER_REGISTRY,
    encryptions: ENCRYPTION_HANDLER_REGISTRY,
    kdfs: KEY_DERIVATION_HANDLER_REGISTRY,
    hashes: HASH_HANDLER_REGISTRY,
    compressions: COMPRESSION_CODEC_REGISTRY,
  },
);

const recipientAccount = await MajikKey.fromJSON(recipientAccountJson);
const recipientPublicKey = recipientAccount.getPublicKey(customSuite.kemKeyId);

const envelope = await MajikEnvelope.encrypt({
  recipients: [{
    identityFingerprint: recipientAccount.fingerprint,
    identityPublicKey: recipientAccount.publicKeyBase64,
    kemPublicKey: recipientPublicKey,
  }],
  plaintext,
  suiteId: customSuite.id,
  suites,
});

// The receiver must use the same suite registry and the matching KEM keypair.
await recipientAccount.unlock(passphrase);
try {
  const recovered = await envelope.decrypt({
    identityFingerprint: recipientAccount.fingerprint,
    identityPublicKey: recipientAccount.publicKeyBase64,
    kemPublicKey: recipientAccount.getPublicKey(customSuite.kemKeyId),
    kemSecretKey: recipientAccount.getPrivateKey(customSuite.kemKeyId),
  });
  // Consume recovered bytes, then clear them when no longer needed.
  recovered.fill(0);
} finally {
  recipientAccount.lock();
}
~~~

For an AEAD-only change, retain the existing KEM key ID and public/private KEM key material but register and select a suite with the alternate AEAD. For a KEM change, use a key ID and account keypair for that KEM. In either case the entire suite definition is fixed for the envelope and must be understood by every reader. This is a maintained-build extension workflow, not a plug-in workflow supported by the unmodified 1.0.0 npm package.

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
  }],
  plaintext: new TextEncoder().encode("Hello from MJKMSG V1."),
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
