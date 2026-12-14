# Majik Envelope

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-envelope) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-envelope) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-envelope)](https://badge.socket.dev/npm/package/@majikah/majik-envelope) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKMSG](https://img.shields.io/badge/IANA-vnd.majikah.mjkmsg-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjkmsg)

**Majik Envelope** is the encrypted-message envelope library used by the Majikah ecosystem. Version **1.0.0** is the first stable package release and makes MJKMSG V1 the default writer.

MJKMSG V1 uses a hybrid ML-KEM + X25519 key-establishment profile, HKDF-SHA-256, AES-256-GCM, and SHA-256. The default KEM is ML-KEM-768; callers may select ML-KEM-512 or ML-KEM-1024 when every recipient account contains the corresponding keypair. It supports bounded binary and UTF-8 payloads, shared multi-recipient delivery, and independent per-recipient envelopes. Zstandard compression is optional and disabled by default.

Historical MJKMSG V3 envelopes remain readable and decryptable through a read-only compatibility adapter. V1 is the only new-format writer.


## Need to encrypt a file?

Majik Envelope is designed for encrypted messages and bounded whole-message payloads. MJKMSG V1 can carry arbitrary binary bytes, but it is not a general-purpose file container and does not provide chunked file streaming. Its encrypted content is limited to 64 MiB.

For file encryption—especially larger files or workflows that need bounded-memory streaming—use **[Majik File](https://github.com/Majikah/majik-file)** instead. Majik File creates MJKB V4 containers with chunked encrypted records and an authenticated final manifest, and provides streaming APIs for bounded-memory processing. It also reads existing MJKB V1–V3 files.

![npm](https://img.shields.io/npm/v/@majikah/majik-file) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-file) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-file)](https://badge.socket.dev/npm/package/@majikah/majik-file) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKB](https://img.shields.io/badge/IANA-vnd.majikah.bundle-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.bundle)

Install the library with:

~~~bash
npm install @majikah/majik-file
~~~

The `mjkb` CLI can encrypt and decrypt files directly:

~~~bash
npx mjkb encrypt ./report.pdf --key ./owner.mjkkey
npx mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey
~~~

See the [Majik File README](https://github.com/Majikah/majik-file) and [CLI guide](https://github.com/Majikah/majik-file/blob/main/CLI_README.md) for its API, streaming workflows, and compatibility details.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

---

## Documentation

- [API Reference](./API_REFERENCE.md) — public classes, types, functions, cryptographic registries, compatibility parsing, and examples.
- [MJKMSG Specification](./MJKMSG_SPEC.md) — normative protocol, deterministic-CBOR wire format, transcripts, and resource ceilings.
- [Security](./SECURITY.md) — security model, trust boundaries, limitations, operational safety, and audit requirements.
- [CLI Reference](./CLI_REFERENCE.md) — command syntax, options, passphrase handling, JSON results, and file limits.
- [Changelog](./CHANGELOG.md) — package release history.

## Installation

~~~bash
npm install @majikah/majik-envelope
~~~

The package is ESM and includes TypeScript declarations. The cryptographic and parsing APIs use browser-compatible Web Platform primitives. The executable CLI is Node.js-only and is published as **mjkmsg**.

## Quick start

The core API accepts normalized identity fields, the selected ML-KEM public key, and the recipient's X25519 public key. Resolve all values from one trusted Majik Key account; the integration layer is responsible for ensuring the identity fields and both keypairs belong to that account.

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

// Native .mjkmsg bytes and scanner transport carry the same logical envelope.
const nativeBytes = envelope.toMJKMSG();
const scannerString = envelope.toMJKMSGString();
~~~

For decryption, unlock the same recipient account and provide its matching public identity values, private ML-KEM key, and X25519 keypair:

~~~ts
await recipient.unlock(passphrase);
try {
  const plaintext = await MajikEnvelope.fromMJKMSG(nativeBytes).decryptText({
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
~~~

Use decrypt() for arbitrary binary content. decryptText() accepts only envelopes whose authenticated content descriptor declares UTF-8.

## Multi-recipient delivery

Shared mode encrypts the content once and wraps its CEK for every recipient:

~~~ts
const shared = await MajikEnvelope.encryptShared({
  recipients: [aliceRecipient, bobRecipient],
  plaintext,
});
~~~

Per-recipient mode produces independent one-recipient envelopes:

~~~ts
const deliveries = await MajikEnvelope.encryptPerRecipient({
  recipients: [aliceRecipient, bobRecipient],
  plaintext,
});
~~~

The sender is not implicitly a recipient. Include the sender explicitly when sender-side decryption is required.

## Cryptographic suites and algorithm agility

MJKMSG V1 records one **cryptographic suite ID** in each envelope. The suite binds the selected KEM, X25519 key agreement, KDF, AEAD, and hash. All recipients in one envelope use the same suite and selected KEM.

The built-in V1 profiles are:

| KEM profile | Majik Key ID | Requirement on each recipient account |
|---|---|---|
| ML-KEM-512 + X25519 | `KeyId.ML_KEM_512` | ML-KEM-512 and X25519 keypairs |
| ML-KEM-768 + X25519 | `KeyId.ML_KEM_768` | ML-KEM-768 and X25519 keypairs (default) |
| ML-KEM-1024 + X25519 | `KeyId.ML_KEM_1024` | ML-KEM-1024 and X25519 keypairs |

Every profile uses HKDF-SHA-256, AES-256-GCM, and SHA-256. AES-256-GCM is fixed for this release; callers cannot select a different AEAD. X25519 is a key-agreement component, not a KEM. Each recipient's static X25519 key is combined with a fresh ephemeral X25519 exchange and the selected ML-KEM shared secret before deriving the CEK-wrapping key.

ML-KEM-768 is the default when `kemKeyId` is omitted. ML-KEM-512 and ML-KEM-1024 are opt-in in Majik Key; a recipient account must contain the selected keypair. Create an account with an extra KEM key, or add that key to an existing account before using it. The API rejects a missing key instead of silently falling back to ML-KEM-768.

~~~ts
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

The `suiteId` is serialized and authenticated. A receiver resolves the exact suite from the envelope; it does not guess an algorithm or try a fallback. The CLI provides the same KEM selection through `--kem`. See the [API Reference](./API_REFERENCE.md) and [CLI Reference](./CLI_REFERENCE.md) for complete usage.

## Reading V1 and historical V3

Use the dispatch API when data may contain either generation:

~~~ts
import { parseMJKMSG, parseMJKMSGString } from "@majikah/majik-envelope";

const parsedBinary = parseMJKMSG(nativeBytes);
const parsedScanner = parseMJKMSGString(scannerString);

if (parsedBinary.version === 1) {
  // Current MJKMSG V1 facade.
} else {
  // Read-only historical V3 adapter.
}
~~~

Parsing and inspection are structural operations. Only successful decryption authenticates the encrypted content. The dispatcher does not fall back to another parser after failure.

## CLI

Install globally to use the executable:

~~~bash
npm install --global @majikah/majik-envelope
mjkmsg --help
~~~

The CLI supports encrypt, decrypt, inspect, validate, convert, and algorithms commands. It uses bounded file reads, atomic output writes, explicit overwrite controls, and hidden/stdin/environment passphrase sources. See the [CLI Reference](./CLI_REFERENCE.md).

[![Full CLI guide](https://img.shields.io/badge/Read_the_Full_CLI_Guide-EA7F05?style=for-the-badge)](./CLI_REFERENCE.md)

## Security status

MJKMSG V1 uses standardized cryptographic primitives and authenticated transcripts, but the format does not itself provide sender authentication, replay protection, forward secrecy against later compromise of long-term recipient keys, hidden recipient lists in shared mode, or traffic-analysis resistance. An independent cryptographic review is required before making production-readiness claims.

See [SECURITY.md](./SECURITY.md) for the full security model and safe claim guidance.

## Contributing

If you want to contribute or help extend support to more platforms or file formats, reach out via email. All contributions are welcome!

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-envelope](https://github.com/Majikah/majik-envelope)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)

