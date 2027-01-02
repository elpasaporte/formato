# formato

<p align="center">
  <img src=".github/assets/banner.webp" alt="formato: a panda measures a key against its template" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/formato/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/formato/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/gopasspw/gopass/releases/tag/v1.18.3"><img src="https://img.shields.io/badge/gopass-1.18.3-0891b2?style=flat-square" alt="gopass"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Formato* is Spanish for "format". formato holds the shared test data for the passkeys of [gopass](https://github.com/gopasspw/gopass), so that every app that reads them can test against the same bytes.

- 🧬 **Made by gopass itself**: the vectors come from its own `pkg/passkey`, so an app that matches them matches gopass.
- 🔐 **Every algorithm** that gopass supports: `ES256`, `EdDSA` and `RS256`.
- 📐 **With a JSON Schema**, [`vectors/schema.json`](vectors/schema.json).
- 🧪 **Throwaway keys only**: anybody can make them again, so never use them for anything else.

gopass 1.18.3 stores a passkey as one `passkey: <json>` line and acts as a WebAuthn authenticator with it. [docs/format.md](docs/format.md) explains every member of the file, what is fixed and what is random, and how the tests check it.

It is part of [El Pasaporte](https://github.com/elpasaporte), the tools around one gopass store.

## 👥 Who uses it

| App | What it tests | How it updates its copy |
| --- | --- | --- |
| [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) | The passkey line, the authenticator data, the attestation object and the signatures | `just vectors <checkout or commit>` |
| [pasaporte-mac](https://github.com/elpasaporte/pasaporte-mac) | The same, for the core that the Mac and the iPhone share | `just vectors <checkout or commit>` |
| [puente](https://github.com/elpasaporte/puente) | The objects that a web page receives | `pnpm vectors <checkout or commit>` |

Each app keeps a pinned copy of the file, with a `VECTORS_REF` file beside it that names the formato commit.

## 🚀 Use the file

Pin the file to a commit, so that a new gopass release does not change your tests without a review.

As a git submodule:

```bash
git submodule add https://github.com/elpasaporte/formato third_party/formato
git -C third_party/formato checkout <commit>
```

Then read `third_party/formato/vectors/gopass-1.18.3.json` in the tests.

As a pinned raw URL, for a build that downloads its test data:

```text
https://raw.githubusercontent.com/elpasaporte/formato/<commit>/vectors/gopass-1.18.3.json
```

Check the SHA-256 of the download, and fail the build when it is different.

## 🛠️ Development

You need Go 1.27, [just](https://github.com/casey/just) and [golangci-lint](https://golangci-lint.run).

```bash
just generate   # write the vectors
just test       # go test -race
just lint       # golangci-lint
just ci         # lint, test, and a tidy go.mod
```

Never edit the vectors by hand: regenerate them on each gopass release, as [docs/format.md](docs/format.md#regenerate-never-edit) describes.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
