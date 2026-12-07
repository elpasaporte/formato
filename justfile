default:
    @just --list

# write vectors/gopass-<version>.json with the gopass in go.mod
generate:
    go run ./cmd/generate

# check the committed vectors against gopass and the schema
test:
    go test -race ./...

lint:
    golangci-lint run -c .golangci.yml

# fail when go.mod or go.sum is not tidy
tidy:
    go mod tidy
    git diff --exit-code go.mod go.sum

ci: lint test tidy
