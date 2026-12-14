# Majik Envelope

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-envelope) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-envelope) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-envelope)](https://badge.socket.dev/npm/package/@majikah/majik-envelope) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKMSG](https://img.shields.io/badge/IANA-vnd.majikah.mjkmsg-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjkmsg)

**Majik Envelope** is the encrypted-message envelope library used by the Majikah ecosystem. Version **1.0.0** is the first stable package release and makes MJKMSG V1 the default writer.

MJKMSG V1 uses deterministic CBOR, ML-KEM-768, HKDF-SHA-256, AES-256-GCM, and SHA-256. It supports bounded binary and UTF-8 payloads, shared multi-recipient delivery, and independent per-recipient envelopes. Zstandard compression is optional and disabled by default.

Historical MJKMSG V3 envelopes remain readable and decryptable through a read-only compatibility adapter. V1 is the only new-format writer.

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

The core API accepts normalized identity fields and raw ML-KEM key bytes. Resolve these values from one trusted Majik Key account; the integration layer is responsible for ensuring the identity fields and KEM key belong to that account.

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

// Native .mjkmsg bytes and scanner transport carry the same logical envelope.
const nativeBytes = envelope.toMJKMSG();
const scannerString = envelope.toMJKMSGString();
~~~

For decryption, unlock the same recipient account and provide its matching public identity values and private ML-KEM key:

~~~ts
await recipient.unlock(passphrase);
try {
  const plaintext = await MajikEnvelope.fromMJKMSG(nativeBytes).decryptText({
    identityFingerprint: recipient.fingerprint,
    identityPublicKey: recipient.publicKeyBase64,
    kemPublicKey: recipient.getPublicKey(KeyId.ML_KEM_768),
    kemSecretKey: recipient.getPrivateKey(KeyId.ML_KEM_768),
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

MJKMSG V1 records one **cryptographic suite ID** in every envelope. That suite binds the KEM, key-derivation function, authenticated-encryption algorithm, and hash algorithm into one protocol profile. The suite applies to every recipient in the envelope; recipients cannot choose different KEMs independently.

The stock `@majikah/majik-envelope@1.0.0` writer has one approved profile:

| Component | Built-in choice |
|---|---|
| KEM | ML-KEM-768 |
| KDF | HKDF-SHA-256 |
| AEAD | AES-256-GCM |
| Hash | SHA-256 in the default suite; SHA-384, SHA-512, SHA3-256, and SHA3-512 handlers are also available to low-level custom-suite APIs. |
| Optional compression | Zstandard (opt-in; kept only when smaller) |

A registered primitive is not automatically selectable. In particular, setting a different `suiteId` or passing a separately constructed suite registry does not install a new cryptographic implementation. A different KEM or AEAD requires a compatible handler to be included in the package's primitive registries and a new, uniquely identified V1 suite to be built and reviewed. A recipient implementation must support that exact suite to decrypt the envelope. The built-in hash registry includes additional hash handlers; selecting one requires a custom suite registry and the low-level API, while the stock high-level facade and CLI continue to use the default suite.

The CLI uses the compiled default suite and does not currently accept per-command KEM, AEAD, KDF, or hash overrides. For the custom-suite extension workflow and its implementation requirements, see [API Reference — Cryptographic primitives and registries](./API_REFERENCE.md#6-cryptographic-primitives-and-registries).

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

