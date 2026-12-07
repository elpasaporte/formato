package vectors

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/secrets"
)

var errNotFound = errors.New("secret not found")

// memStore is a password store in memory: the plaintext of each secret by
// its name. It is what a registration writes the new passkey to.
type memStore struct {
	secrets map[string][]byte
}

func newMemStore() *memStore {
	return &memStore{secrets: map[string][]byte{}}
}

// List returns the names of all secrets.
func (m *memStore) List(context.Context) ([]string, error) {
	return slices.Sorted(maps.Keys(m.secrets)), nil
}

// Get parses the secret with the given name as gopass does.
//
//nolint:ireturn // passkey.SecretStore asks for the gopass.Secret interface
func (m *memStore) Get(_ context.Context, name, _ string) (gopass.Secret, error) {
	data, ok := m.secrets[name]
	if !ok {
		return nil, errNotFound
	}

	return secrets.ParseAKV(slices.Clone(data)), nil
}

// Set stores the plaintext of a secret.
func (m *memStore) Set(_ context.Context, name string, sec gopass.Byter) error {
	m.secrets[name] = slices.Clone(sec.Bytes())

	return nil
}
