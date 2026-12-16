# CLAUDE.md

Shared test vectors for gopass's passkey format. `cmd/generate` runs gopass's own `pkg/passkey` (the version in `go.mod`) and writes `vectors/gopass-<version>.json`; `vectors/schema.json` describes it. pasaporte-android and puente test against the file. `docs/format.md` explains every member.

## Commands

```bash
just generate   # write the vectors
just ci         # golangci-lint, go test -race, tidy go.mod
```

## Rules

- **Never edit the vectors by hand.** Change the generator and run `just generate`. Regenerate on a gopass release: `go get github.com/gopasspw/gopass@v<version>`, `just generate`, remove the old file, `just ci`.
- **Every member stays a string**, and the top level holds only the algorithm names. pasaporte-android's `GopassInteropTest` reads each member as a JSON string primitive and decodes every top-level object as a passkey. Add members, never rename or remove one without changing the consumers.
- **Keys are derived from fixed labels** (`internal/vectors/keys.go`), so a fresh generation gives the same bytes. Only ECDSA signatures and the registration are random; the tests verify those instead of comparing them.
- **gopass must not read a machine's config.** `ConfigEnv` points it at an empty home; keep it in `cmd/generate` and `TestMain`.
- **Public repository.** No real store, key, `.gpg-id`, email address or token; the keys here are throwaway test keys.
- golangci-lint runs with `default: all`; suppress one line with `//nolint:<linter> // <reason>`, never globally without a reason in `.golangci.yml`.
