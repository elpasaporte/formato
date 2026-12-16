# formato

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

"Formato" is Spanish for "format". This repository holds the shared test vectors for the passkey format of [gopass](https://github.com/gopasspw/gopass), so that every elpasaporte client tests against the same bytes.

gopass 1.17.8 stores a passkey as one `passkey: <json>` line and acts as a WebAuthn authenticator with it. The vectors come from gopass's own `pkg/passkey`, so a client that matches them matches gopass.

Consumers:

- [pasaporte-android](https://github.com/elpasaporte/pasaporte-android), the Android client, reads the passkey line, makes the authenticator data and the attestation object, and signs assertions.
- [puente](https://github.com/elpasaporte/puente), the browser extension, turns the `PublicKeyCredential` JSON that gopass returns into the objects a page receives.

`vectors/gopass-<version>.json` has one object for each of `ES256`, `EdDSA` and `RS256`, and [`vectors/schema.json`](vectors/schema.json) is its JSON Schema. [docs/format.md](docs/format.md) explains every member, what is fixed and what is random, and how the tests check the file.

## Use the file

Pin the file to a commit, so that a new gopass release does not change your tests without a review.

As a git submodule:

```bash
git submodule add https://github.com/elpasaporte/formato third_party/formato
git -C third_party/formato checkout <commit>
```

Then read `third_party/formato/vectors/gopass-1.17.8.json` in the tests.

As a pinned raw URL, for a build that downloads its test data:

```text
https://raw.githubusercontent.com/elpasaporte/formato/<commit>/vectors/gopass-1.17.8.json
```

Check the SHA-256 of the download, and fail the build when it is different.

Both consumers keep a pinned copy of the full file with a `VECTORS_REF` file next to it that names the formato commit: pasaporte-android in `core/passkey/src/test/resources/` (`just vectors <checkout|commit>` updates it), and puente in `tests/vectors/` (`pnpm vectors <checkout|commit>`).

## Development

You need Go 1.27, [just](https://github.com/casey/just) and [golangci-lint](https://golangci-lint.run).

```bash
just generate   # write the vectors
just test       # go test -race
just lint       # golangci-lint
just ci         # lint, test, and a tidy go.mod
```

Never edit the vectors by hand: regenerate them on each gopass release, as [docs/format.md](docs/format.md#regenerate-never-edit) describes.

## License

MIT, see [LICENSE](LICENSE).
