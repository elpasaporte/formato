# formato

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

"Formato" is Spanish for "format". This repository holds the shared test vectors for the passkey format of [gopass](https://github.com/gopasspw/gopass), so that every elpasaporte client tests against the same bytes.

gopass 1.17.6 stores a passkey as one `passkey: <json>` line in a secret below `passkeys/<rp-id>/<account>`, and acts as a WebAuthn authenticator with it. A client that reads or writes such a line must stay byte-compatible with gopass. The vectors here come from gopass's own `pkg/passkey`, so a client that matches them matches gopass.

Consumers:

- [pasaporte-android](https://github.com/elpasaporte/pasaporte-android), the Android client, reads the passkey line, makes the authenticator data and the attestation object, and signs assertions.
- [puente](https://github.com/elpasaporte/puente), the browser extension, turns the `PublicKeyCredential` JSON that gopass returns into the objects a page receives.

## The file

`vectors/gopass-<version>.json` has one object for each algorithm gopass supports: `ES256`, `EdDSA` and `RS256`. Every member is a string. Binary values are lower-case hex. JSON values are JSON text in a string. [`vectors/schema.json`](vectors/schema.json) is the JSON Schema of the file.

| Member | What it is |
| --- | --- |
| `line` | The fixed passkey: the JSON of a `passkey:` line. |
| `privateKey` | The PKCS#8 key of the fixed passkey. |
| `publicKey` | The SubjectPublicKeyInfo of the fixed passkey. |
| `secret` | The plaintext of a new secret that holds the fixed passkey, as gopass writes it. |
| `attestedAuthData` | The authenticator data of a registration of the fixed passkey, with the attested credential data. |
| `attestationObject` | The `none` attestation object around `attestedAuthData`. |
| `clientDataJSON` | The client data of the assertion, as gopass serializes it. |
| `assertAuthData` | The authenticator data of the assertion. |
| `signature` | The signature of `assertAuthData` and the SHA-256 of `clientDataJSON`. |
| `requestOptions` | The `PublicKeyCredentialRequestOptions` JSON of the authentication. |
| `authenticationResponse` | The `PublicKeyCredential` JSON gopass answers `requestOptions` with. |
| `creationOptions` | The `PublicKeyCredentialCreationOptions` JSON of the registration. |
| `registrationResponse` | The `PublicKeyCredential` JSON gopass answers `creationOptions` with. |
| `registrationLine` | The passkey that the registration made. |
| `registrationEntry` | The secret that the registration wrote, `passkeys/example.com/alice`. |
| `registrationSecret` | The plaintext of `registrationEntry`. |

Both ceremonies run from the origin `https://example.com` for the RP ID `example.com`. The account is `alice`, with the display name `Alice & Bob` and the user handle `user-handle-1`. The assertion challenge is the bytes of `challenge-bytes` and the registration challenge is the bytes of `registration-challenge`. The user is present and verified in every ceremony, and the passkeys are synced: the flags BE and BS are set and the counter is 0.

### What is fixed and what is random

The key and the credential ID of the fixed passkey come from SHA-256 of fixed labels (`internal/vectors/keys.go`), and its creation date is 2026-01-01. These keys are test keys that anyone can derive again. Never use them for anything else.

Most members are the same in every generation. Two things are random:

- ECDSA signatures: `signature` and the signature in `authenticationResponse` of `ES256`. Check them with `publicKey`.
- The registration: gopass makes a new key and credential ID for it. Check `registrationResponse` against `registrationLine`: decode the line, make its attested authenticator data, and compare.

Ed25519 and RSA PKCS#1 v1.5 signatures are deterministic, so a client must make the same bytes for `EdDSA` and `RS256`.

## Use the file

Pin the file to a commit, so that a new gopass release does not change your tests without a review.

As a git submodule:

```bash
git submodule add https://github.com/elpasaporte/formato third_party/formato
git -C third_party/formato checkout <commit>
```

Then read `third_party/formato/vectors/gopass-1.17.6.json` in the tests.

As a pinned raw URL, for a build that downloads its test data:

```text
https://raw.githubusercontent.com/elpasaporte/formato/<commit>/vectors/gopass-1.17.6.json
```

Check the SHA-256 of the download, and fail the build when it is different.

Both consumers keep a pinned copy of the full file with a `VECTORS_REF` file next to it that names the formato commit: pasaporte-android in `core/passkey/src/test/resources/` (`just vectors <checkout|commit>` updates it), and puente in `tests/vectors/` (`pnpm vectors <checkout|commit>`).

## The rule: regenerate, never edit

The vectors come from gopass. Never edit the file by hand. Regenerate it when gopass makes a release:

```bash
go get github.com/gopasspw/gopass@v<version>
go mod tidy
just generate
just ci
```

`just generate` writes `vectors/gopass-<version>.json` with the version in `go.mod`. Remove the file of the old version in the same commit; consumers that pinned a commit keep theirs. When gopass changes the format, update `vectors/schema.json` and the tests too.

The tests check the committed file:

- It is valid against the schema.
- Every deterministic member is the same as in a fresh generation.
- Every signature verifies with `publicKey`.
- The registration is what gopass makes for `registrationLine`.
- `line` decodes and encodes again to the same text, and `privateKey` is the key in it.

## Development

You need Go 1.27, [just](https://github.com/casey/just) and [golangci-lint](https://golangci-lint.run).

```bash
just generate   # write the vectors
just test       # go test -race
just lint       # golangci-lint
just ci         # lint, test, and a tidy go.mod
```

The generator keeps gopass away from the config of your machine: a setting such as `passkey.signcount` or `passkey.prefix` changes what a registration makes.

## License

MIT, see [LICENSE](LICENSE).
