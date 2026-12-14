# Migrating from Majik Envelope 0.3.x to 0.4.0

Majik Envelope 0.4.0 is a breaking API and format-generation cutover. The package root now writes MJKMSG V1. It does not write the historical V3 format.

## V1 encryption

The old API accepted strings and a legacy recipient shape. The new API accepts bytes and normalized identity fields:

```ts
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikEnvelope } from "@majikah/majik-envelope";

const account = await MajikKey.fromJSON(accountJson);

const envelope = await MajikEnvelope.encrypt({
  recipients: [{
    identityFingerprint: account.fingerprint,
    identityPublicKey: account.publicKeyBase64,
    kemPublicKey: account.getPublicKey(KeyId.ML_KEM_768),
  }],
  plaintext: new TextEncoder().encode("Hello."),
  contentType: "text/plain",
  contentEncoding: "utf-8",
});

const bytes = envelope.toMJKMSG();
const scanner = envelope.toMJKMSGString();
```

For V1 decryption, provide the same account's identity fields and its unlocked ML-KEM private key:

```ts
const plaintext = await envelope.decryptText({
  identityFingerprint: account.fingerprint,
  identityPublicKey: account.publicKeyBase64,
  kemPublicKey: account.getPublicKey(KeyId.ML_KEM_768),
  kemSecretKey: account.getPrivateKey(KeyId.ML_KEM_768),
});
```

Use `decrypt()` for opaque bytes. `decryptText()` requires the authenticated envelope descriptor to declare UTF-8. Compression is now opt-in; do not set it for data that the application has already compressed.

## Serializer and scanner migration

| 0.3.x API | 0.4.0 API |
|---|---|
| `toBinary()` | `toMJKMSG()` |
| `fromBinary(bytes)` | `fromMJKMSG(bytes)` for V1; `parseMJKMSG(bytes)` when V3 is also possible |
| `toScannerString()` | `toMJKMSGString()` |
| `fromScannerString(value)` | `fromMJKMSGString(value)` for V1; `parseMJKMSGString(value)` for V1/V3 dispatch |
| `compress: true/false` | `compression: false` or an explicit compression options object |

V1 plaintext is a `Uint8Array`. UTF-8 strings must be encoded explicitly and set `contentEncoding: "utf-8"`. The native `.mjkmsg` file and scanner string carry exactly the same underlying MJKMSG bytes.

## Reading historical V3 envelopes

Use the dispatcher when input may contain either V1 or historical V3:

```ts
import { parseMJKMSG, parseMJKMSGString } from "@majikah/majik-envelope";

const parsed = parseMJKMSG(binary);

if (parsed.version === 1) {
  const plaintext = await parsed.envelope.decryptText(recipientV1Keys);
} else {
  const plaintext = await parsed.envelope.decrypt({
    fingerprint: account.fingerprint,
    mlKemSecretKey: account.getPrivateKey(KeyId.ML_KEM_768),
  });
}
```

Historical V3 JSON cache/chat objects can be restored with:

```ts
import { MajikEnvelopeV3 } from "@majikah/majik-envelope";

const legacy = MajikEnvelopeV3.fromJSON(JSON.parse(storedEnvelopeJson));
const plaintext = await legacy.decrypt({
  fingerprint: account.fingerprint,
  mlKemSecretKey: account.getPrivateKey(KeyId.ML_KEM_768),
});
```

The old JSON schema is `{ version: 3, fingerprint, payload, plaintext? }`. The optional `plaintext` field is ignored and never trusted or retained by the compatibility adapter. V3 is read-only from the package root; do not use internal legacy source paths as an application API.

## Dependency and release ordering

Update consumers to `@majikah/majik-envelope@^0.4.0` only after this package version has been published. The repository's tag-triggered publish workflow publishes the package when a `v0.4.0` tag is pushed after merge and release checks pass.

The consumer migration is intentionally a separate change so the package and its downstream lockfiles resolve to an actual published artifact.

## Security status

MJKMSG V1 defines authenticated content and recipient wrappers, but the sender metadata is not a signature, shared mode exposes the recipient list, and the format does not itself provide replay protection or forward secrecy against later compromise of a long-term recipient key. Passing CI and automated tests does not constitute an independent cryptographic audit.
